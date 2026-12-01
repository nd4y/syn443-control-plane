package deviceprovisioning

import (
	"context"
	"database/sql"
	_ "embed"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

// Owner migration fragments. Integration must explicitly append these after
// admission schema/roles; merely constructing this backend applies no grants.
//
//go:embed support_status_runtime_schema.sql
var supportStatusRuntimeSchema string

//go:embed support_status_runtime_roles.sql
var supportStatusRuntimeRoles string

// SQLSupportStatusOperator implements the four closed operator actions in the
// caller's existing restricted transaction. It adds no service configuration,
// owner connection, device delivery or result acceptance endpoint.
type SQLSupportStatusOperator struct{ *SQLSupportStatusAdmission }

var _ SupportStatusOperatorBackend = (*SQLSupportStatusOperator)(nil)

func (*SQLSupportStatusOperator) String() string   { return "SupportStatusSQLOperator([redacted])" }
func (*SQLSupportStatusOperator) GoString() string { return "SupportStatusSQLOperator([redacted])" }

func NewSupportStatusOperator(store *enrollment.Store, head supportstatusauthority.EpochHead) (*SQLSupportStatusOperator, error) {
	admission, err := NewSupportStatusAdmission(store, head)
	if err != nil {
		return nil, err
	}
	return &SQLSupportStatusOperator{admission}, nil
}

func validSupportStatusExistingScope(scope SupportStatusOperatorScope, grant string) bool {
	return scope.Grant == grant && (grant == supportstatus.GetGrant || grant == supportstatus.CancelGrant || grant == supportstatus.ReadResultGrant) &&
		supportStatusAdmissionDigest.MatchString(scope.Actor) && configurationRequestID.MatchString(scope.RequestID) &&
		supportStatusAdmissionDevice.MatchString(scope.TargetDevice) && supportStatusAdmissionDigest.MatchString(scope.CommandID) &&
		scope.ObservedAtMs > 0 && scope.ObservedAtMs <= supportstatus.MaxInteger &&
		scope.UntilMs > scope.ObservedAtMs && scope.UntilMs <= supportstatus.MaxInteger
}

func (b *SQLSupportStatusOperator) read(ctx context.Context, tx *sql.Tx, scope SupportStatusOperatorScope, grant string) (supportstatus.Command, supportstatus.Receipt, supportstatus.Result, error) {
	var command supportstatus.Command
	var receipt supportstatus.Receipt
	var result supportstatus.Result
	started := time.Now()
	if b == nil || b.SQLSupportStatusAdmission == nil || ctx == nil || tx == nil || !validSupportStatusExistingScope(scope, grant) {
		return command, receipt, result, enrollment.ErrDenied
	}
	epoch, err := b.epoch(ctx)
	if err != nil {
		return command, receipt, result, err
	}
	// Only these compile-time function names are interpolated. Each SQL entry
	// fixes its own action and checks the restricted session role independently.
	function := "managed_support_status_get"
	if grant == supportstatus.CancelGrant {
		function = "managed_support_status_cancel"
	} else if grant == supportstatus.ReadResultGrant {
		function = "managed_support_status_result_read"
	}
	var raw, rawResult []byte
	var permitHash string
	columns := "command,request_hash,state,result_hash,accepted_at_ms"
	args := []any{&raw, &receipt.RequestHash, &receipt.State, &receipt.ResultHash, &receipt.AcceptedAtMs}
	if grant == supportstatus.ReadResultGrant {
		columns += ",result,permit_hash"
		args = append(args, &rawResult, &permitHash)
	}
	at := scope.ObservedAtMs + time.Since(started).Milliseconds()
	err = tx.QueryRowContext(ctx, "SELECT "+columns+" FROM public."+function+"($1,$2,$3,$4,$5)", scope.Actor, scope.TargetDevice, scope.CommandID, epoch, at).Scan(args...)
	defer clear(raw)
	defer clear(rawResult)
	if err != nil {
		return command, receipt, result, supportStatusAdmissionError(err)
	}
	command, err = supportstatus.DecodeCommand(raw)
	if err != nil || command.CommandID != scope.CommandID || command.TargetDevice != scope.TargetDevice {
		return supportstatus.Command{}, supportstatus.Receipt{}, result, enrollment.ErrDenied
	}
	receipt.SchemaVersion, receipt.CommandID = 1, command.CommandID
	if _, err = supportstatus.ProjectMetadata(command, receipt); err != nil {
		return supportstatus.Command{}, supportstatus.Receipt{}, result, enrollment.ErrDenied
	}
	if grant == supportstatus.ReadResultGrant {
		result, err = supportstatus.DecodeResult(rawResult)
		if err != nil || result.PermitHash != permitHash {
			return supportstatus.Command{}, supportstatus.Receipt{}, supportstatus.Result{}, enrollment.ErrDenied
		}
		if _, err = supportstatus.ProjectAdminResult(command, receipt, result); err != nil {
			return supportstatus.Command{}, supportstatus.Receipt{}, supportstatus.Result{}, enrollment.ErrDenied
		}
	}
	return command, receipt, result, nil
}

func (b *SQLSupportStatusOperator) Metadata(ctx context.Context, tx *sql.Tx, scope SupportStatusOperatorScope) (supportstatus.Command, supportstatus.Receipt, error) {
	command, receipt, _, err := b.read(ctx, tx, scope, supportstatus.GetGrant)
	return command, receipt, err
}

func (b *SQLSupportStatusOperator) Cancel(ctx context.Context, tx *sql.Tx, scope SupportStatusOperatorScope) (supportstatus.Command, supportstatus.Receipt, error) {
	command, receipt, _, err := b.read(ctx, tx, scope, supportstatus.CancelGrant)
	return command, receipt, err
}

func (b *SQLSupportStatusOperator) Result(ctx context.Context, tx *sql.Tx, scope SupportStatusOperatorScope) (supportstatus.Command, supportstatus.Receipt, supportstatus.Result, error) {
	return b.read(ctx, tx, scope, supportstatus.ReadResultGrant)
}

func (b *SQLSupportStatusOperator) ConstrainScope(ctx context.Context, tx *sql.Tx, scope SupportStatusOperatorScope, now time.Time) (int64, error) {
	started := time.Now()
	if b == nil || b.SQLSupportStatusAdmission == nil || ctx == nil || tx == nil ||
		!validSupportStatusExistingScope(scope, scope.Grant) || now.UnixMilli() < scope.ObservedAtMs || now.UnixMilli() >= scope.UntilMs {
		return 0, enrollment.ErrDenied
	}
	epoch, err := b.epoch(ctx)
	if err != nil {
		return 0, err
	}
	var until int64
	err = tx.QueryRowContext(ctx, `SELECT public.managed_support_status_operator_until($1,$2,$3,$4,$5,$6)`,
		scope.Actor, scope.Grant, scope.TargetDevice, scope.CommandID, epoch, now.Add(time.Since(started)).UnixMilli()).Scan(&until)
	if err != nil {
		return 0, supportStatusAdmissionError(err)
	}
	if until <= now.Add(time.Since(started)).UnixMilli() || until > supportstatus.MaxInteger {
		return 0, enrollment.ErrDenied
	}
	return min(until, scope.UntilMs), nil
}

func (b *SQLSupportStatusOperator) RevalidateOriginal(ctx context.Context, tx *sql.Tx, scope SupportStatusOperatorScope, now time.Time) error {
	if b == nil || b.SQLSupportStatusAdmission == nil {
		return enrollment.ErrDenied
	}
	if scope.Grant == supportstatus.RequestGrant {
		return b.SQLSupportStatusAdmission.RevalidateOriginal(ctx, tx, scope, now)
	}
	started := time.Now()
	if ctx == nil || tx == nil || !validSupportStatusExistingScope(scope, scope.Grant) || now.UnixMilli() < scope.ObservedAtMs || now.UnixMilli() >= scope.UntilMs {
		return enrollment.ErrDenied
	}
	epoch, err := b.epoch(ctx)
	if err != nil {
		return err
	}
	var valid bool
	err = tx.QueryRowContext(ctx, `SELECT public.managed_support_status_operator_revalidate($1,$2,$3,$4,$5,$6)`,
		scope.Actor, scope.Grant, scope.TargetDevice, scope.CommandID, epoch, now.Add(time.Since(started)).UnixMilli()).Scan(&valid)
	if err != nil {
		return supportStatusAdmissionError(err)
	}
	if !valid {
		return enrollment.ErrDenied
	}
	return nil
}
