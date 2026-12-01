package deviceprovisioning

import (
	"context"
	"database/sql"
	_ "embed"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/supportreconnectstore"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

//go:embed support_reconnect_admission_schema.sql
var reconnectAdmissionSchema string

//go:embed support_reconnect_admission_roles.sql
var reconnectAdmissionRoles string

// ReconnectAdmissionScope contains the previously authenticated Control API
// action fields. Only a caller-owned runtime transaction can use them here.
type ReconnectAdmissionScope struct {
	Actor, RequestID, TargetDevice, CommandID, PayloadHash string
	TTLSeconds                                             int
	UntilMs, AcceptedAtMs, ObservedAtMs                    int64
}

func (ReconnectAdmissionScope) String() string   { return "ReconnectAdmissionScope([redacted])" }
func (ReconnectAdmissionScope) GoString() string { return "ReconnectAdmissionScope([redacted])" }

// SQLReconnectAdmission persists only the original suggestion admission. The
// outer Control API owns the transaction and audit. No database is opened
// here, and approval plus signed device delivery require separate verification.
type SQLReconnectAdmission struct {
	store *enrollment.Store
	head  supportstatusauthority.EpochHead
}

func (*SQLReconnectAdmission) String() string   { return "ReconnectSQLAdmission([redacted])" }
func (*SQLReconnectAdmission) GoString() string { return "ReconnectSQLAdmission([redacted])" }

func NewReconnectAdmission(store *enrollment.Store, head supportstatusauthority.EpochHead) (*SQLReconnectAdmission, error) {
	if store == nil || store.DB == nil || head == nil {
		return nil, enrollment.ErrDenied
	}
	return &SQLReconnectAdmission{store: store, head: head}, nil
}

func reconnectAdmissionAAD(commandID string) string {
	return supportReconnectAdmissionAAD(commandID)
}

func validReconnectAdmissionScope(scope ReconnectAdmissionScope) bool {
	id, err := supportreconnectstore.CommandID(scope.Actor, scope.RequestID)
	return err == nil && id == scope.CommandID && configurationRequestID.MatchString(scope.RequestID) &&
		supportStatusAdmissionDevice.MatchString(scope.TargetDevice) && supportStatusAdmissionDigest.MatchString(scope.PayloadHash) &&
		scope.TTLSeconds >= supportstatus.MinTTLSeconds && scope.TTLSeconds <= supportstatus.MaxTTLSeconds &&
		scope.AcceptedAtMs > 0 && scope.AcceptedAtMs%1000 == 0 && scope.AcceptedAtMs <= supportstatus.MaxInteger-180_000 &&
		scope.ObservedAtMs >= scope.AcceptedAtMs && scope.ObservedAtMs < scope.UntilMs && scope.UntilMs <= scope.AcceptedAtMs+180_000
}

func (a *SQLReconnectAdmission) epoch(ctx context.Context) (int64, error) {
	if a == nil || a.head == nil || ctx == nil || ctx.Err() != nil {
		return 0, enrollment.ErrDenied
	}
	head, err := a.head(ctx)
	if err != nil || head < 1 || head > supportstatus.MaxInteger || ctx.Err() != nil {
		return 0, enrollment.ErrDenied
	}
	return head, nil
}

func (a *SQLReconnectAdmission) Request(ctx context.Context, tx *sql.Tx, scope ReconnectAdmissionScope, sealed []byte) (supportstatus.Metadata, error) {
	started := time.Now()
	if a == nil || a.store == nil || ctx == nil || tx == nil || !validReconnectAdmissionScope(scope) ||
		len(sealed) < 29 || len(sealed) > maxSupportStatusAdmissionBytes {
		return supportstatus.Metadata{}, enrollment.ErrDenied
	}
	var role bool
	if err := tx.QueryRowContext(ctx, `SELECT current_user='syn443_control_api' AND SESSION_USER='syn443_control_api'`).Scan(&role); err != nil {
		return supportstatus.Metadata{}, enrollment.ErrUnavailable
	}
	if !role {
		return supportstatus.Metadata{}, enrollment.ErrDenied
	}
	sealed = append([]byte(nil), sealed...)
	defer clear(sealed)
	raw, err := a.store.Open(sealed, reconnectAdmissionAAD(scope.CommandID))
	defer clear(raw)
	if err != nil || len(raw) == 0 || len(raw) > maxSupportStatusAdmissionBytes-28 {
		return supportstatus.Metadata{}, enrollment.ErrDenied
	}
	var original invitation.Receipt
	if identity.DecodeConfiguration(raw, &original) != nil {
		clear(original.Body)
		return supportstatus.Metadata{}, enrollment.ErrDenied
	}
	defer clear(original.Body)
	var envelope invitation.Envelope
	if len(original.Body) > maxSupportStatusOperatorBody ||
		original.AcceptedAt != scope.AcceptedAtMs/1000 ||
		identity.DecodeConfiguration(original.Body, &envelope) != nil || envelope.Version != 1 ||
		envelope.Action != supportstatus.ReconnectRequestGrant || envelope.RequestID != scope.RequestID ||
		identity.Hash(envelope.Payload) != scope.PayloadHash {
		return supportstatus.Metadata{}, enrollment.ErrDenied
	}
	request, err := supportstatus.DecodeReconnectRequest(envelope.Payload)
	if err != nil || request.TargetDevice != scope.TargetDevice || request.TTLSeconds != scope.TTLSeconds {
		return supportstatus.Metadata{}, enrollment.ErrDenied
	}
	// The current Control API checked OIDC/MFA/DPoP before sealing. CONFIG
	// must separately verify that same original proof before it signs.
	head, err := a.epoch(ctx)
	if err != nil {
		return supportstatus.Metadata{}, err
	}
	at := scope.ObservedAtMs + time.Since(started).Milliseconds()
	var view supportstatus.Metadata
	err = tx.QueryRowContext(ctx, `SELECT schema_version,target_device,command_id,state,requested_at_ms,expires_at_ms
	 FROM public.managed_support_reconnect_admit($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, scope.Actor, scope.RequestID,
		scope.TargetDevice, scope.PayloadHash, scope.TTLSeconds, scope.AcceptedAtMs, scope.UntilMs, sealed, []byte(envelope.Payload), head, at).
		Scan(&view.SchemaVersion, &view.TargetDevice, &view.CommandID, &view.State, &view.RequestedAtMs, &view.ExpiresAtMs)
	if err != nil {
		return supportstatus.Metadata{}, supportStatusAdmissionError(err)
	}
	if !validSupportStatusRequestMetadata(view, SupportStatusOperatorScope{
		CommandID: scope.CommandID, TargetDevice: scope.TargetDevice, TTLSeconds: scope.TTLSeconds,
	}) {
		return supportstatus.Metadata{}, enrollment.ErrDenied
	}
	return view, nil
}

// RevalidateOriginal must run after mandatory operator audit and immediately
// before commit. The live external epoch is sampled again under the same scope.
func (a *SQLReconnectAdmission) RevalidateOriginal(ctx context.Context, tx *sql.Tx, scope ReconnectAdmissionScope, now time.Time) error {
	started := time.Now()
	if tx == nil || !validReconnectAdmissionScope(scope) || now.UnixMilli() < scope.ObservedAtMs || now.UnixMilli() >= scope.UntilMs {
		return enrollment.ErrDenied
	}
	head, err := a.epoch(ctx)
	if err != nil {
		return err
	}
	var valid bool
	err = tx.QueryRowContext(ctx, `SELECT public.managed_support_reconnect_admission_revalidate($1,$2,$3,$4,$5,$6,$7)`,
		scope.Actor, scope.RequestID, scope.TargetDevice, scope.PayloadHash, scope.TTLSeconds, head, now.Add(time.Since(started)).UnixMilli()).Scan(&valid)
	if err != nil {
		return supportStatusAdmissionError(err)
	}
	if !valid {
		return enrollment.ErrDenied
	}
	return nil
}
