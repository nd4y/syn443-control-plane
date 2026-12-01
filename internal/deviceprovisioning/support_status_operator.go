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
	"github.com/nd4y/syn443-control-plane/internal/supportstatusstore"
)

const maxSupportStatusOperatorBody = 4096

// SupportStatusOperatorScope was authenticated and locked in the supplied
// transaction. The deadline bounds this operation's caller authority.
type SupportStatusOperatorScope struct {
	Actor, RequestID, Grant, TargetDevice, CommandID string
	PayloadHash                                      string
	TTLSeconds                                       int
	UntilMs                                          int64
	AcceptedAtMs, ObservedAtMs                       int64
}

func (SupportStatusOperatorScope) String() string   { return "SupportStatusOperatorScope([redacted])" }
func (SupportStatusOperatorScope) GoString() string { return "SupportStatusOperatorScope([redacted])" }

// SupportStatusOperatorBackend is private to the control boundary. It must
// validate the original command's binding, incarnation and retention in tx
// and may perform only bounded SQL and cryptographic work. Only Request gets
// the encrypted original admission. It must not retain the tx or input buffer.
// Metadata and cancellation do not return a result. RevalidateOriginal runs
// after the audit and before commit, with current server time and the same
// locks. The backend must establish all original authority before effects too.
type SupportStatusOperatorBackend interface {
	Request(context.Context, *sql.Tx, SupportStatusOperatorScope, []byte) (supportstatus.Metadata, error)
	Metadata(context.Context, *sql.Tx, SupportStatusOperatorScope) (supportstatus.Command, supportstatus.Receipt, error)
	Cancel(context.Context, *sql.Tx, SupportStatusOperatorScope) (supportstatus.Command, supportstatus.Receipt, error)
	Result(context.Context, *sql.Tx, SupportStatusOperatorScope) (supportstatus.Command, supportstatus.Receipt, supportstatus.Result, error)
	RevalidateOriginal(context.Context, *sql.Tx, SupportStatusOperatorScope, time.Time) error
}

// Existing-command backends may have an earlier original-request or result
// publication deadline than the current operator's own action/session window.
// The adapter retains that fixed cutoff across audit, commit and projection.
type supportStatusOperatorScopeLimiter interface {
	ConstrainScope(context.Context, *sql.Tx, SupportStatusOperatorScope, time.Time) (int64, error)
}

func (c *ConfigurationControl) constrainSupportStatusScope(ctx context.Context, tx *sql.Tx, scope SupportStatusOperatorScope, now time.Time) (SupportStatusOperatorScope, error) {
	if limiter, ok := c.SupportStatus.(supportStatusOperatorScopeLimiter); ok && scope.Grant != supportstatus.RequestGrant {
		until, err := limiter.ConstrainScope(ctx, tx, scope, now)
		if err != nil {
			return scope, err
		}
		if until <= now.UnixMilli() || until > supportstatus.MaxInteger {
			return scope, enrollment.ErrDenied
		}
		scope.UntilMs = min(scope.UntilMs, until)
	}
	return scope, nil
}

func supportStatusAdmissionAAD(commandID string) string {
	return "support-status/admission/v1/" + commandID
}

// Lock in account, device, exact actor ACL order. The account read in the
// device locator provides no authority until the locked device confirms it.
func lockSupportStatusOperator(ctx context.Context, tx *sql.Tx, actor string, action supportstatus.AdminAction) (int64, error) {
	var account string
	err := tx.QueryRowContext(ctx, `SELECT owner FROM public.identity_devices WHERE id=$1`, action.TargetDevice).Scan(&account)
	if err != nil {
		return 0, supportStatusOperatorQueryError(err)
	}
	var enabled bool
	var accountUntil int64
	err = tx.QueryRowContext(ctx, `SELECT enabled,valid_until FROM public.identity_accounts WHERE owner=$1 FOR SHARE`, account).
		Scan(&enabled, &accountUntil)
	if err != nil {
		return 0, supportStatusOperatorQueryError(err)
	}
	var owner string
	var active, approved bool
	err = tx.QueryRowContext(ctx, `SELECT owner,active,approved FROM public.identity_devices WHERE id=$1 FOR SHARE`, action.TargetDevice).
		Scan(&owner, &active, &approved)
	if err != nil {
		return 0, supportStatusOperatorQueryError(err)
	}
	if !enabled || !active || !approved || owner != account {
		return 0, enrollment.ErrDenied
	}
	var aclUntil int64
	err = tx.QueryRowContext(ctx, `SELECT expires FROM public.catalog_acl
	 WHERE actor=$1 AND action=$2 AND target_kind='device' AND target_id=$3 FOR SHARE`, actor, action.Grant, action.TargetDevice).
		Scan(&aclUntil)
	if err != nil {
		return 0, supportStatusOperatorQueryError(err)
	}
	return min(accountUntil, aclUntil), nil
}

func supportStatusOperatorQueryError(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return enrollment.ErrDenied
	}
	return enrollment.ErrUnavailable
}

func (c *ConfigurationControl) supportStatusOperator(ctx context.Context, actor string, envelope invitation.Envelope,
	sessionUntil int64, current func() time.Time, receipt invitation.Receipt, authenticated bool) (any, error) {
	if c.SupportStatus == nil || len(receipt.Body) > maxSupportStatusOperatorBody {
		return nil, enrollment.ErrDenied
	}
	action, err := supportstatus.DecodeAdminAction(envelope.Action, envelope.Payload)
	if err != nil {
		return nil, enrollment.ErrDenied
	}
	scope := SupportStatusOperatorScope{
		Actor: actor, RequestID: envelope.RequestID, Grant: action.Grant, TargetDevice: action.TargetDevice,
		CommandID: action.CommandID, TTLSeconds: action.TTLSeconds,
		PayloadHash: identity.Hash(envelope.Payload), AcceptedAtMs: receipt.AcceptedAt * 1000,
	}
	if action.Grant == supportstatus.RequestGrant {
		scope.CommandID, err = supportstatusstore.CommandID(actor, envelope.RequestID)
		if err != nil {
			return nil, enrollment.ErrDenied
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := c.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	aclUntil, err := lockSupportStatusOperator(ctx, tx, actor, action)
	if err != nil && !errors.Is(err, enrollment.ErrDenied) {
		return nil, enrollment.ErrUnavailable
	}
	if err != nil || min(sessionUntil, aclUntil) <= current().Unix() {
		return nil, c.finishSupportStatusOperator(ctx, tx, scope, current, 0, "denied", enrollment.ErrDenied)
	}
	scope.UntilMs = min(sessionUntil, aclUntil) * 1000
	if !authenticated {
		// Challenge based only on the live exact device ACL. No command
		// existence, state, body or backend lookup precedes fresh MFA.
		return nil, c.finishSupportStatusOperator(ctx, tx, scope, current, scope.UntilMs, "denied", errConfigurationReauthentication)
	}
	if _, err = tx.ExecContext(ctx, `SAVEPOINT support_status_operator_effect`); err != nil {
		return nil, enrollment.ErrUnavailable
	}
	scope.ObservedAtMs = current().UnixMilli()
	scope, err = c.constrainSupportStatusScope(ctx, tx, scope, current())
	var value any
	if err == nil {
		if scope.Grant != supportstatus.RequestGrant {
			// Include time spent waiting for the scope's authority/command locks
			// in the action's own deadline check, not only its final fence.
			scope.ObservedAtMs = current().UnixMilli()
		}
		value, err = c.applySupportStatusOperator(ctx, tx, scope, receipt)
	}
	if err == nil {
		if err = c.finishSupportStatusOperator(ctx, tx, scope, current, scope.UntilMs, "allowed", nil); err != nil {
			return nil, err
		}
		return value, nil
	}
	if _, rollback := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT support_status_operator_effect`); rollback != nil {
		return nil, enrollment.ErrUnavailable
	}
	switch {
	case errors.Is(err, enrollment.ErrDenied), errors.Is(err, sql.ErrNoRows):
		return nil, c.finishSupportStatusOperator(ctx, tx, scope, current, scope.UntilMs, "denied", enrollment.ErrDenied)
	case errors.Is(err, enrollment.ErrConflict), errors.Is(err, supportstatus.ErrConflict):
		return nil, c.finishSupportStatusOperator(ctx, tx, scope, current, scope.UntilMs, "conflict", enrollment.ErrConflict)
	default:
		return nil, enrollment.ErrUnavailable
	}
}

func (c *ConfigurationControl) finishSupportStatusOperator(ctx context.Context, tx *sql.Tx, scope SupportStatusOperatorScope,
	current func() time.Time, untilMs int64, outcome string, decision error) error {
	live := func() bool { return untilMs == 0 || current().UnixMilli() < untilMs }
	if !live() {
		return enrollment.ErrDenied
	}
	command := ""
	if outcome == "allowed" {
		command = scope.CommandID
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
	 VALUES($1,$2,$3,$4,$5,'',$6,$7)`, scope.Actor, scope.Grant, scope.TargetDevice, scope.RequestID, current().Unix(), command, outcome); err != nil {
		return enrollment.ErrUnavailable
	}
	if !live() {
		return enrollment.ErrDenied
	}
	if outcome == "allowed" {
		var err error
		scope, err = c.constrainSupportStatusScope(ctx, tx, scope, current())
		if err != nil {
			if errors.Is(err, enrollment.ErrDenied) {
				return enrollment.ErrDenied
			}
			return enrollment.ErrUnavailable
		}
		untilMs = min(untilMs, scope.UntilMs)
		if err := c.SupportStatus.RevalidateOriginal(ctx, tx, scope, current()); err != nil {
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
		if outcome == "allowed" && (scope.Grant == supportstatus.RequestGrant || scope.Grant == supportstatus.CancelGrant) {
			// The mutation/audit committed, but its authorized projection cannot
			// be disclosed now. Preserve an ambiguous outcome for exact retry.
			return enrollment.ErrUnavailable
		}
		return enrollment.ErrDenied
	}
	return decision
}

func (c *ConfigurationControl) applySupportStatusOperator(ctx context.Context, tx *sql.Tx, scope SupportStatusOperatorScope,
	original invitation.Receipt) (any, error) {
	if scope.Grant == supportstatus.RequestGrant {
		raw, err := json.Marshal(original)
		if err != nil {
			return nil, enrollment.ErrUnavailable
		}
		defer clear(raw)
		sealed := c.Store.Seal(raw, supportStatusAdmissionAAD(scope.CommandID))
		defer clear(sealed)
		view, err := c.SupportStatus.Request(ctx, tx, scope, sealed)
		if err != nil {
			return nil, err
		}
		if !validSupportStatusRequestMetadata(view, scope) {
			return nil, enrollment.ErrDenied
		}
		return view, nil
	}
	if scope.Grant == supportstatus.ReadResultGrant {
		command, receipt, result, err := c.SupportStatus.Result(ctx, tx, scope)
		if err != nil {
			return nil, err
		}
		if command.CommandID != scope.CommandID || command.TargetDevice != scope.TargetDevice {
			return nil, enrollment.ErrDenied
		}
		view, err := supportstatus.ProjectAdminResult(command, receipt, result)
		if err != nil {
			return nil, enrollment.ErrDenied
		}
		return view, nil
	}

	var command supportstatus.Command
	var receipt supportstatus.Receipt
	var err error
	switch scope.Grant {
	case supportstatus.GetGrant:
		command, receipt, err = c.SupportStatus.Metadata(ctx, tx, scope)
	case supportstatus.CancelGrant:
		command, receipt, err = c.SupportStatus.Cancel(ctx, tx, scope)
	default:
		return nil, enrollment.ErrDenied
	}
	if err != nil {
		return nil, err
	}
	if command.CommandID != scope.CommandID || command.TargetDevice != scope.TargetDevice ||
		scope.Grant == supportstatus.CancelGrant && receipt.State != "canceled" {
		return nil, enrollment.ErrDenied
	}
	view, err := supportstatus.ProjectMetadata(command, receipt)
	if err != nil {
		return nil, enrollment.ErrDenied
	}
	return view, nil
}

func validSupportStatusRequestMetadata(view supportstatus.Metadata, scope SupportStatusOperatorScope) bool {
	if view.SchemaVersion != 1 || view.CommandID != scope.CommandID || view.TargetDevice != scope.TargetDevice ||
		view.RequestedAtMs < 1 || view.RequestedAtMs > supportstatus.MaxInteger ||
		view.ExpiresAtMs <= view.RequestedAtMs || view.ExpiresAtMs > supportstatus.MaxInteger ||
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
