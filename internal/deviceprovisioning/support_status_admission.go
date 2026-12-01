package deviceprovisioning

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusstore"
)

const maxSupportStatusAdmissionBytes = 65564 // 64 KiB JSON + existing AEAD nonce/tag.

var supportStatusAdmissionDigest = regexp.MustCompile(`^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$`)
var supportStatusAdmissionDevice = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)

// SQLSupportStatusAdmission stages only original request admission in the
// operator adapter's existing runtime transaction. It opens no database, has no
// owner fallback, and is not automatically configured by a service constructor.
// Metadata/cancel/result/worker paths are deliberately unavailable in this slice.
type SQLSupportStatusAdmission struct {
	store *enrollment.Store
	head  supportstatusauthority.EpochHead
}

var _ SupportStatusOperatorBackend = (*SQLSupportStatusAdmission)(nil)

func (*SQLSupportStatusAdmission) String() string   { return "SupportStatusSQLAdmission([redacted])" }
func (*SQLSupportStatusAdmission) GoString() string { return "SupportStatusSQLAdmission([redacted])" }

func NewSupportStatusAdmission(store *enrollment.Store, head supportstatusauthority.EpochHead) (*SQLSupportStatusAdmission, error) {
	if store == nil || store.DB == nil || head == nil {
		return nil, enrollment.ErrDenied
	}
	return &SQLSupportStatusAdmission{store: store, head: head}, nil
}

func validSupportStatusAdmissionScope(scope SupportStatusOperatorScope) bool {
	if scope.Grant != supportstatus.RequestGrant || !supportStatusAdmissionDigest.MatchString(scope.Actor) ||
		!configurationRequestID.MatchString(scope.RequestID) || !supportStatusAdmissionDevice.MatchString(scope.TargetDevice) ||
		!supportStatusAdmissionDigest.MatchString(scope.PayloadHash) || scope.TTLSeconds < supportstatus.MinTTLSeconds ||
		scope.TTLSeconds > supportstatus.MaxTTLSeconds || scope.AcceptedAtMs < 1 || scope.AcceptedAtMs%1000 != 0 ||
		scope.AcceptedAtMs > supportstatus.MaxInteger-180000 || scope.ObservedAtMs < scope.AcceptedAtMs ||
		scope.ObservedAtMs >= scope.AcceptedAtMs+180000 || scope.UntilMs <= scope.ObservedAtMs || scope.UntilMs > scope.AcceptedAtMs+180000 {
		return false
	}
	id, err := supportstatusstore.CommandID(scope.Actor, scope.RequestID)
	return err == nil && id == scope.CommandID
}

func supportStatusAdmissionError(err error) error {
	var state interface{ SQLState() string }
	if errors.As(err, &state) {
		switch state.SQLState() {
		case "42501":
			return enrollment.ErrDenied
		case "23505":
			return enrollment.ErrConflict
		}
	}
	return enrollment.ErrUnavailable
}

func (b *SQLSupportStatusAdmission) epoch(ctx context.Context) (int64, error) {
	if b == nil || b.head == nil || ctx == nil || ctx.Err() != nil {
		return 0, enrollment.ErrDenied
	}
	epoch, err := b.head(ctx)
	if err != nil || epoch < 1 || epoch > supportstatus.MaxInteger || ctx.Err() != nil {
		return 0, enrollment.ErrDenied
	}
	return epoch, nil
}

func (b *SQLSupportStatusAdmission) Request(ctx context.Context, tx *sql.Tx, scope SupportStatusOperatorScope, sealed []byte) (supportstatus.Metadata, error) {
	started := time.Now()
	if b == nil || b.store == nil || ctx == nil || tx == nil || !validSupportStatusAdmissionScope(scope) || len(sealed) < 29 || len(sealed) > maxSupportStatusAdmissionBytes {
		return supportstatus.Metadata{}, enrollment.ErrDenied
	}
	// Refuse owner/other-role and SET ROLE transactions before reopening input.
	var role bool
	if err := tx.QueryRowContext(ctx, `SELECT current_user='syn443_control_api' AND session_user='syn443_control_api'`).Scan(&role); err != nil {
		return supportstatus.Metadata{}, enrollment.ErrUnavailable
	}
	if !role {
		return supportstatus.Metadata{}, enrollment.ErrDenied
	}
	sealed = append([]byte(nil), sealed...)
	defer clear(sealed)
	raw, err := b.store.Open(sealed, supportStatusAdmissionAAD(scope.CommandID))
	if err != nil || len(raw) == 0 || len(raw) > maxSupportStatusAdmissionBytes-28 {
		clear(raw)
		return supportstatus.Metadata{}, enrollment.ErrDenied
	}
	defer clear(raw)
	var original invitation.Receipt
	var envelope invitation.Envelope
	if identity.DecodeConfiguration(raw, &original) != nil || len(original.Body) > maxSupportStatusOperatorBody ||
		original.AcceptedAt < 1 || original.AcceptedAt > supportstatus.MaxInteger/1000 || original.AcceptedAt*1000 != scope.AcceptedAtMs ||
		identity.DecodeConfiguration(original.Body, &envelope) != nil || envelope.Version != 1 ||
		envelope.Action != supportstatus.RequestGrant || envelope.RequestID != scope.RequestID || identity.Hash(envelope.Payload) != scope.PayloadHash {
		return supportstatus.Metadata{}, enrollment.ErrDenied
	}
	defer clear(original.Body)
	action, err := supportstatus.DecodeAdminAction(envelope.Action, envelope.Payload)
	if err != nil || action.TargetDevice != scope.TargetDevice || action.TTLSeconds != scope.TTLSeconds {
		return supportstatus.Metadata{}, enrollment.ErrDenied
	}
	// AEAD integrity/scope is checked here. Independent CONFIG verification of
	// OIDC/DPoP/MFA at the original accepted time remains a separate mandatory step.
	epoch, err := b.epoch(ctx)
	if err != nil {
		return supportstatus.Metadata{}, err
	}
	at := scope.ObservedAtMs + time.Since(started).Milliseconds()
	var view supportstatus.Metadata
	err = tx.QueryRowContext(ctx, `SELECT schema_version,target_device,command_id,state,requested_at_ms,expires_at_ms
	 FROM public.managed_support_status_admit($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, scope.Actor, scope.RequestID, scope.TargetDevice,
		scope.PayloadHash, scope.TTLSeconds, scope.AcceptedAtMs, scope.UntilMs, sealed, epoch, at).
		Scan(&view.SchemaVersion, &view.TargetDevice, &view.CommandID, &view.State, &view.RequestedAtMs, &view.ExpiresAtMs)
	if err != nil {
		return supportstatus.Metadata{}, supportStatusAdmissionError(err)
	}
	if !validSupportStatusRequestMetadata(view, scope) {
		return supportstatus.Metadata{}, enrollment.ErrDenied
	}
	return view, nil
}

func (b *SQLSupportStatusAdmission) RevalidateOriginal(ctx context.Context, tx *sql.Tx, scope SupportStatusOperatorScope, now time.Time) error {
	started := time.Now()
	if tx == nil || !validSupportStatusAdmissionScope(scope) || now.UnixMilli() < scope.ObservedAtMs || now.UnixMilli() >= scope.UntilMs {
		return enrollment.ErrDenied
	}
	epoch, err := b.epoch(ctx)
	if err != nil {
		return err
	}
	var valid bool
	err = tx.QueryRowContext(ctx, `SELECT public.managed_support_status_admission_revalidate($1,$2,$3,$4,$5,$6,$7)`,
		scope.Actor, scope.RequestID, scope.TargetDevice, scope.PayloadHash, scope.TTLSeconds, epoch, now.Add(time.Since(started)).UnixMilli()).Scan(&valid)
	if err != nil {
		return supportStatusAdmissionError(err)
	}
	if !valid {
		return enrollment.ErrDenied
	}
	return nil
}

func (*SQLSupportStatusAdmission) Metadata(context.Context, *sql.Tx, SupportStatusOperatorScope) (supportstatus.Command, supportstatus.Receipt, error) {
	return supportstatus.Command{}, supportstatus.Receipt{}, enrollment.ErrDenied
}
func (*SQLSupportStatusAdmission) Cancel(context.Context, *sql.Tx, SupportStatusOperatorScope) (supportstatus.Command, supportstatus.Receipt, error) {
	return supportstatus.Command{}, supportstatus.Receipt{}, enrollment.ErrDenied
}
func (*SQLSupportStatusAdmission) Result(context.Context, *sql.Tx, SupportStatusOperatorScope) (supportstatus.Command, supportstatus.Receipt, supportstatus.Result, error) {
	return supportstatus.Command{}, supportstatus.Receipt{}, supportstatus.Result{}, enrollment.ErrDenied
}
