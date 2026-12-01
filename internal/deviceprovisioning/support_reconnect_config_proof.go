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
)

type supportReconnectApprovalScope struct {
	Command                        supportstatus.ReconnectCommand
	RequestedBy, RequestID         string
	PayloadHash, SealedHash        string
	RequestGrantIncarnation        int64
	AdmittedAtMs, AdmissionUntilMs int64
}

func (supportReconnectApprovalScope) String() string {
	return "SupportReconnectApprovalScope([redacted])"
}
func (supportReconnectApprovalScope) GoString() string {
	return "SupportReconnectApprovalScope([redacted])"
}

type verifiedSupportReconnectAdmission struct {
	scope   supportReconnectApprovalScope
	untilMs int64
}

type supportReconnectApprovalFence func(context.Context, *sql.Tx, supportReconnectApprovalScope, time.Time) (supportstatus.ReconnectOperatorBinding, error)

// Reopen the original protected Control API receipt before taking SQL locks.
// The verifier may need to load the issuer's authoritative keys.
func (p *ConfigurationPublisher) verifySupportReconnectAdmission(ctx context.Context,
	scope supportReconnectApprovalScope, protected []byte, now time.Time) (*verifiedSupportReconnectAdmission, error) {
	if p == nil || p.Store == nil || p.Verifier == nil || ctx == nil || ctx.Err() != nil ||
		len(protected) == 0 || len(protected) > maxSealedStatusAdmission || scope.Command.Validate() != nil ||
		scope.RequestGrantIncarnation < 1 || scope.RequestGrantIncarnation > supportstatus.MaxInteger ||
		scope.AdmittedAtMs < 1 || scope.AdmittedAtMs > scope.Command.RequestedAtMs ||
		scope.Command.RequestedAtMs-scope.AdmittedAtMs >= supportStatusReceiptLifetimeMs ||
		now.UnixMilli() < scope.Command.RequestedAtMs || scope.AdmissionUntilMs <= now.UnixMilli() ||
		scope.AdmissionUntilMs > supportstatus.MaxInteger ||
		scope.AdmissionUntilMs-scope.AdmittedAtMs > supportStatusReceiptLifetimeMs {
		return nil, enrollment.ErrDenied
	}
	sealed := bytes.Clone(protected)
	defer clear(sealed)
	if identity.Hash(sealed) != scope.SealedHash {
		return nil, enrollment.ErrDenied
	}
	raw, err := p.Store.Open(sealed, supportReconnectAdmissionAAD(scope.Command.CommandID))
	if err != nil {
		return nil, enrollment.ErrDenied
	}
	defer clear(raw)
	var original invitation.Receipt
	if identity.DecodeConfiguration(raw, &original) != nil || len(original.Body) == 0 ||
		len(original.Body) > maxSupportStatusOperatorBody {
		return nil, enrollment.ErrDenied
	}
	defer clear(original.Body)
	actor, envelope, until, err := verifyConfigurationReceipt(ctx, p.Verifier, original, p.Origin, p.AssuranceACR, now)
	if err != nil || actor != scope.RequestedBy || envelope.RequestID != scope.RequestID ||
		envelope.Action != supportstatus.ReconnectRequestGrant || identity.Hash(envelope.Payload) != scope.PayloadHash ||
		original.AcceptedAt < 1 || original.AcceptedAt > supportstatus.MaxInteger/1000 ||
		original.AcceptedAt*1000 != scope.AdmittedAtMs || until < 1 || until > supportstatus.MaxInteger/1000 {
		return nil, enrollment.ErrDenied
	}
	commandID := identity.Hash([]byte(supportstatus.ReconnectRequestGrant + "\x00" + actor + "\x00" + envelope.RequestID))
	request, err := supportstatus.DecodeReconnectRequest(envelope.Payload)
	if err != nil || commandID != scope.Command.CommandID || request.TargetDevice != scope.Command.TargetDevice ||
		int64(request.TTLSeconds)*1000 != scope.Command.ExpiresAtMs-scope.Command.RequestedAtMs {
		return nil, enrollment.ErrDenied
	}
	cutoff := min(until*1000, scope.AdmissionUntilMs, scope.Command.ExpiresAtMs)
	if ctx.Err() != nil || cutoff <= now.UnixMilli() {
		return nil, enrollment.ErrDenied
	}
	return &verifiedSupportReconnectAdmission{scope: scope, untilMs: cutoff}, nil
}

// The caller owns the transaction and the live fence for the same command,
// ciphertext, holder, epoch and original grant throughout signing and storage.
func (p *ConfigurationPublisher) signVerifiedSupportReconnectApproval(ctx context.Context, tx *sql.Tx,
	verified *verifiedSupportReconnectAdmission, live supportReconnectApprovalFence, current func() time.Time) (string, error) {
	if p == nil || p.Key == nil || verified == nil || tx == nil || live == nil || current == nil ||
		ctx == nil || ctx.Err() != nil {
		return "", enrollment.ErrDenied
	}
	root := p.Roots[p.KeyID]
	if root == nil || root.X == nil || root.Y == nil || p.Key.X == nil || p.Key.Y == nil || p.Key.D == nil ||
		!p.Key.PublicKey.Equal(root) {
		return "", enrollment.ErrDenied
	}
	scope := verified.scope
	check := func(at time.Time) (supportstatus.ReconnectOperatorBinding, error) {
		binding, err := live(ctx, tx, scope, at)
		if errors.Is(err, enrollment.ErrUnavailable) {
			return supportstatus.ReconnectOperatorBinding{}, enrollment.ErrUnavailable
		}
		if err != nil || binding.RequesterHash != scope.RequestedBy ||
			binding.GrantIncarnation != scope.RequestGrantIncarnation || binding.UntilMs > supportstatus.MaxInteger ||
			binding.UntilMs <= at.UnixMilli() {
			return supportstatus.ReconnectOperatorBinding{}, enrollment.ErrDenied
		}
		return binding, nil
	}
	binding, err := check(current())
	if err != nil {
		return "", err
	}
	at := current()
	binding.UntilMs = min(binding.UntilMs, verified.untilMs)
	if binding.UntilMs <= at.UnixMilli() {
		return "", enrollment.ErrDenied
	}
	token, err := policy.IssueSupportReconnectApproval(scope.Command, binding, p.KeyID, p.Key, at)
	if err != nil {
		return "", enrollment.ErrUnavailable
	}
	after := current()
	again, err := check(after)
	if err != nil {
		return "", err
	}
	final := current()
	if ctx.Err() != nil || after.Before(at) || final.Before(after) ||
		again.UntilMs < binding.UntilMs || final.UnixMilli() >= binding.UntilMs {
		return "", enrollment.ErrDenied
	}
	return token, nil
}
