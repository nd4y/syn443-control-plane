package deviceprovisioning

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

// ReconnectOperatorScope restricts the backend to the exact authenticated
// suggestion and caller-locked target. It is not a device permit.
type ReconnectOperatorScope struct {
	Actor, RequestID, TargetDevice, CommandID, PayloadHash string
	TTLSeconds                                             int
	UntilMs, AcceptedAtMs, ObservedAtMs                    int64
}

func (ReconnectOperatorScope) String() string   { return "ReconnectOperatorScope([redacted])" }
func (ReconnectOperatorScope) GoString() string { return "ReconnectOperatorScope([redacted])" }

// ReconnectOperatorMetadata has no response disposition, keys, proof or
// grant information. A completed request retry still exposes metadata only.
type ReconnectOperatorMetadata struct {
	SchemaVersion int    `json:"schemaVersion"`
	Action        string `json:"action"`
	TargetDevice  string `json:"targetDevice"`
	CommandID     string `json:"commandId"`
	State         string `json:"state"`
	RequestedAtMs int64  `json:"requestedAtMs"`
	ExpiresAtMs   int64  `json:"expiresAtMs"`
}

func (ReconnectOperatorMetadata) String() string   { return "ReconnectOperatorMetadata([redacted])" }
func (ReconnectOperatorMetadata) GoString() string { return "ReconnectOperatorMetadata([redacted])" }

// ReconnectOperatorBackend is an opt-in private, caller-transaction boundary.
// It must establish the exact original authority before effects or retry
// readback and recheck it after audit. Request receives the sealed original
// OIDC/DPoP receipt for independent verification by CONFIG. The backend must
// never retain the caller's transaction or input buffer.
type ReconnectOperatorBackend interface {
	Request(context.Context, *sql.Tx, ReconnectOperatorScope, []byte) (ReconnectOperatorMetadata, error)
	RevalidateOriginal(context.Context, *sql.Tx, ReconnectOperatorScope, time.Time) error
}

type reconnectOperatorEpochFence interface {
	reconnectEpoch(context.Context) (int64, error)
}

func supportReconnectAdmissionAAD(commandID string) string {
	return "support-reconnect/admission/v1/" + commandID
}

func (c *ConfigurationControl) supportReconnectOperator(ctx context.Context, actor string, envelope invitation.Envelope,
	sessionUntil int64, current func() time.Time, receipt invitation.Receipt, authenticated bool) (any, error) {
	if c.SupportReconnect == nil || len(receipt.Body) > maxSupportStatusOperatorBody {
		return nil, enrollment.ErrDenied
	}
	request, err := supportstatus.DecodeReconnectRequest(envelope.Payload)
	if err != nil {
		return nil, enrollment.ErrDenied
	}
	scope := ReconnectOperatorScope{
		Actor: actor, RequestID: envelope.RequestID, TargetDevice: request.TargetDevice, TTLSeconds: request.TTLSeconds,
		CommandID:   identity.Hash([]byte(supportstatus.ReconnectRequestGrant + "\x00" + actor + "\x00" + envelope.RequestID)),
		PayloadHash: identity.Hash(envelope.Payload), AcceptedAtMs: receipt.AcceptedAt * 1000,
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := c.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	action := supportstatus.AdminAction{Grant: supportstatus.ReconnectRequestGrant, TargetDevice: request.TargetDevice}
	aclUntil, err := lockSupportStatusOperator(ctx, tx, actor, action)
	if err != nil && !errors.Is(err, enrollment.ErrDenied) {
		return nil, enrollment.ErrUnavailable
	}
	until := min(sessionUntil, aclUntil)
	if err != nil || until <= current().Unix() || until > supportstatus.MaxInteger/1000 {
		return nil, c.finishSupportReconnectOperator(ctx, tx, scope, current, "denied", enrollment.ErrDenied)
	}
	scope.UntilMs = until * 1000
	if !authenticated {
		return nil, c.finishSupportReconnectOperator(ctx, tx, scope, current, "denied", errConfigurationReauthentication)
	}

	raw, err := json.Marshal(receipt)
	if err != nil {
		return nil, enrollment.ErrUnavailable
	}
	defer clear(raw)
	sealed := c.Store.Seal(raw, supportReconnectAdmissionAAD(scope.CommandID))
	defer clear(sealed)
	if _, err := tx.ExecContext(ctx, `SAVEPOINT support_reconnect_operator_effect`); err != nil {
		return nil, enrollment.ErrUnavailable
	}
	scope.ObservedAtMs = current().UnixMilli()
	if scope.ObservedAtMs >= scope.UntilMs {
		return nil, enrollment.ErrDenied
	}
	fence, guarded := c.SupportReconnect.(reconnectOperatorEpochFence)
	var epoch int64
	if guarded {
		var err error
		epoch, err = fence.reconnectEpoch(ctx)
		if err != nil {
			return nil, enrollment.ErrUnavailable
		}
	}
	view, err := c.SupportReconnect.Request(ctx, tx, scope, sealed)
	if err == nil && !validSupportReconnectMetadata(view, scope) {
		err = enrollment.ErrDenied
	}
	if err == nil {
		if err := c.finishSupportReconnectOperator(ctx, tx, scope, current, "allowed", nil); err != nil {
			return nil, err
		}
		if guarded {
			after, err := fence.reconnectEpoch(ctx)
			if err != nil || after != epoch || current().UnixMilli() >= scope.UntilMs || ctx.Err() != nil {
				return nil, enrollment.ErrUnavailable
			}
		}
		return view, nil
	}
	if _, rollback := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT support_reconnect_operator_effect`); rollback != nil {
		return nil, enrollment.ErrUnavailable
	}
	switch {
	case errors.Is(err, enrollment.ErrDenied), errors.Is(err, supportstatus.ErrInvalid), errors.Is(err, sql.ErrNoRows):
		return nil, c.finishSupportReconnectOperator(ctx, tx, scope, current, "denied", enrollment.ErrDenied)
	case errors.Is(err, enrollment.ErrConflict), errors.Is(err, supportstatus.ErrConflict):
		return nil, c.finishSupportReconnectOperator(ctx, tx, scope, current, "conflict", enrollment.ErrConflict)
	default:
		return nil, enrollment.ErrUnavailable
	}
}

func (c *ConfigurationControl) finishSupportReconnectOperator(ctx context.Context, tx *sql.Tx, scope ReconnectOperatorScope,
	current func() time.Time, outcome string, decision error) error {
	live := func() bool { return scope.UntilMs == 0 || current().UnixMilli() < scope.UntilMs }
	if !live() {
		return enrollment.ErrDenied
	}
	command := ""
	if outcome == "allowed" {
		command = scope.CommandID
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
	 VALUES($1,$2,$3,$4,$5,'',$6,$7)`, scope.Actor, supportstatus.ReconnectRequestGrant, scope.TargetDevice, scope.RequestID,
		current().Unix(), command, outcome); err != nil {
		return enrollment.ErrUnavailable
	}
	if !live() {
		return enrollment.ErrDenied
	}
	if outcome == "allowed" {
		if err := c.SupportReconnect.RevalidateOriginal(ctx, tx, scope, current()); err != nil {
			if errors.Is(err, enrollment.ErrDenied) {
				return enrollment.ErrDenied
			}
			return enrollment.ErrUnavailable
		}
	}
	if !live() {
		return enrollment.ErrDenied
	}
	if tx.Commit() != nil {
		return enrollment.ErrUnavailable
	}
	if !live() {
		if outcome == "allowed" {
			// The mutation committed but its authorized response window closed.
			// The caller must treat delivery as unknown and replay exactly.
			return enrollment.ErrUnavailable
		}
		return enrollment.ErrDenied
	}
	return decision
}

func validSupportReconnectMetadata(view ReconnectOperatorMetadata, scope ReconnectOperatorScope) bool {
	if view.SchemaVersion != 1 || view.Action != supportstatus.ReconnectAction ||
		view.CommandID != scope.CommandID || view.TargetDevice != scope.TargetDevice ||
		view.RequestedAtMs < 1 || view.ExpiresAtMs <= view.RequestedAtMs || view.ExpiresAtMs > supportstatus.MaxInteger ||
		view.ExpiresAtMs-view.RequestedAtMs != int64(scope.TTLSeconds)*1000 {
		return false
	}
	switch view.State {
	case "requested", "completed", "canceled", "expired":
		return true
	default:
		return false
	}
}
