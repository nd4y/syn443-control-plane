package deviceprovisioning

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusstore"
)

const maxSealedStatusAdmission = 65_564

const supportStatusReceiptLifetimeMs = 180_000

// supportStatusApprovalScope is the immutable correlation between the stored
// command, original protected receipt and its exact request ACL incarnation.
type supportStatusApprovalScope struct {
	Command                        supportstatus.Command
	RequestedBy, RequestID         string
	PayloadHash, SealedHash        string
	RequestGrantIncarnation        int64
	AdmittedAtMs, AdmissionUntilMs int64
}

func (supportStatusApprovalScope) String() string   { return "SupportStatusApprovalScope([redacted])" }
func (supportStatusApprovalScope) GoString() string { return "SupportStatusApprovalScope([redacted])" }

type verifiedSupportStatusAdmission struct {
	scope   supportStatusApprovalScope
	untilMs int64
}

// The fence runs under the publisher's existing transaction. It checks the same
// stored command/ciphertext, current key, account, external epoch and original
// grant incarnation. It returns the finite live authority deadline.
type supportStatusApprovalFence func(context.Context, *sql.Tx, supportStatusApprovalScope, time.Time) (int64, error)

// verifySupportStatusAdmission opens and authenticates the original control
// receipt before locking SQL rows. Issuer keys may need a bounded network read.
func (p *ConfigurationPublisher) verifySupportStatusAdmission(ctx context.Context,
	scope supportStatusApprovalScope, protected []byte, now time.Time) (*verifiedSupportStatusAdmission, error) {
	if p == nil || p.Store == nil || p.Verifier == nil || ctx == nil || ctx.Err() != nil ||
		len(protected) == 0 || len(protected) > maxSealedStatusAdmission || scope.Command.Validate() != nil ||
		scope.RequestGrantIncarnation < 1 || scope.RequestGrantIncarnation > supportstatus.MaxInteger ||
		scope.AdmittedAtMs < 1 || scope.AdmittedAtMs > supportstatus.MaxInteger ||
		scope.AdmittedAtMs > scope.Command.RequestedAtMs ||
		scope.Command.RequestedAtMs-scope.AdmittedAtMs >= supportStatusReceiptLifetimeMs ||
		now.UnixMilli() < scope.Command.RequestedAtMs ||
		scope.AdmissionUntilMs <= now.UnixMilli() || scope.AdmissionUntilMs > supportstatus.MaxInteger ||
		scope.AdmissionUntilMs-scope.AdmittedAtMs > supportStatusReceiptLifetimeMs {
		return nil, enrollment.ErrDenied
	}
	sealed := bytes.Clone(protected)
	defer clear(sealed)
	if identity.Hash(sealed) != scope.SealedHash {
		return nil, enrollment.ErrDenied
	}
	raw, err := p.Store.Open(sealed, supportStatusAdmissionAAD(scope.Command.CommandID))
	if err != nil {
		return nil, enrollment.ErrDenied
	}
	defer clear(raw)
	var original invitation.Receipt
	if identity.DecodeConfiguration(raw, &original) != nil ||
		len(original.Body) == 0 || len(original.Body) > maxSupportStatusOperatorBody {
		return nil, enrollment.ErrDenied
	}
	defer clear(original.Body)
	requester, envelope, until, err := verifyConfigurationReceipt(ctx, p.Verifier, original, p.Origin, p.AssuranceACR, now)
	if err != nil || requester != scope.RequestedBy || envelope.RequestID != scope.RequestID ||
		envelope.Action != supportstatus.RequestGrant || identity.Hash(envelope.Payload) != scope.PayloadHash ||
		original.AcceptedAt < 1 || original.AcceptedAt > supportstatus.MaxInteger/1000 ||
		original.AcceptedAt*1000 != scope.AdmittedAtMs || until < 1 || until > supportstatus.MaxInteger/1000 {
		return nil, enrollment.ErrDenied
	}
	id, err := supportstatusstore.CommandID(requester, envelope.RequestID)
	action, decodeErr := supportstatus.DecodeAdminAction(envelope.Action, envelope.Payload)
	if err != nil || decodeErr != nil || id != scope.Command.CommandID || action.TargetDevice != scope.Command.TargetDevice ||
		scope.Command.ExpiresAtMs-scope.Command.RequestedAtMs != int64(action.TTLSeconds)*1000 {
		return nil, enrollment.ErrDenied
	}
	deadline := min(until*1000, scope.AdmissionUntilMs, scope.Command.ExpiresAtMs)
	if ctx.Err() != nil || deadline <= now.UnixMilli() {
		return nil, enrollment.ErrDenied
	}
	return &verifiedSupportStatusAdmission{scope: scope, untilMs: deadline}, nil
}

// signVerifiedSupportStatusApproval seals the verified original admission using
// the CONFIG key. The caller keeps tx open for persistence and final checks.
func (p *ConfigurationPublisher) signVerifiedSupportStatusApproval(ctx context.Context, tx *sql.Tx,
	verified *verifiedSupportStatusAdmission, live supportStatusApprovalFence, current func() time.Time) (string, error) {
	if p == nil || p.Key == nil || verified == nil || tx == nil || live == nil || current == nil ||
		ctx == nil || ctx.Err() != nil {
		return "", enrollment.ErrDenied
	}
	root := p.Roots[p.KeyID]
	if root == nil || !p.Key.PublicKey.Equal(root) {
		return "", enrollment.ErrDenied
	}
	at := current()
	liveUntil, err := live(ctx, tx, verified.scope, at)
	if errors.Is(err, enrollment.ErrUnavailable) {
		return "", enrollment.ErrUnavailable
	}
	at = current()
	deadline := min(verified.untilMs, liveUntil, verified.scope.Command.ExpiresAtMs)
	if err != nil || deadline <= at.UnixMilli() || liveUntil > supportstatus.MaxInteger {
		return "", enrollment.ErrDenied
	}
	token, err := policy.IssueSupportStatusApproval(verified.scope.Command, verified.scope.RequestedBy,
		p.KeyID, p.Key, deadline, at)
	if err != nil {
		return "", enrollment.ErrUnavailable
	}
	again, err := live(ctx, tx, verified.scope, current())
	if errors.Is(err, enrollment.ErrUnavailable) {
		return "", enrollment.ErrUnavailable
	}
	if err != nil || again < deadline || again > supportstatus.MaxInteger || current().UnixMilli() >= deadline ||
		ctx.Err() != nil {
		return "", enrollment.ErrDenied
	}
	return token, nil
}
