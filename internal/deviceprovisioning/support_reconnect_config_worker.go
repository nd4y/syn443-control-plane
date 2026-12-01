package deviceprovisioning

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

//go:embed support_reconnect_config_schema.sql
var reconnectConfigSchema string

//go:embed support_reconnect_config_roles.sql
var reconnectConfigRoles string

const reconnectConfigCandidates = `SELECT command,request_hash,requested_by,request_id,input_hash,receipt_hash,
 request_grant_incarnation,admitted_at_ms,admission_until_ms,receipt
 FROM public.managed_support_reconnect_config_candidates($1,$2)`

type reconnectConfigCandidate struct {
	scope       supportReconnectApprovalScope
	requestHash string
	protected   []byte
}

func (reconnectConfigCandidate) String() string   { return "ReconnectConfigCandidate([redacted])" }
func (reconnectConfigCandidate) GoString() string { return "ReconnectConfigCandidate([redacted])" }

func readReconnectConfigCandidate(rows *sql.Rows) (reconnectConfigCandidate, error) {
	var candidate reconnectConfigCandidate
	var raw []byte
	scope := &candidate.scope
	if err := rows.Scan(&raw, &candidate.requestHash, &scope.RequestedBy, &scope.RequestID, &scope.PayloadHash, &scope.SealedHash,
		&scope.RequestGrantIncarnation, &scope.AdmittedAtMs, &scope.AdmissionUntilMs, &candidate.protected); err != nil {
		clear(candidate.protected)
		return reconnectConfigCandidate{}, enrollment.ErrUnavailable
	}
	command, err := supportstatus.DecodeReconnectCommand(raw)
	hash, hashErr := supportstatus.ReconnectRequestHash(command)
	if err != nil || hashErr != nil || hash != candidate.requestHash || identity.Hash(candidate.protected) != scope.SealedHash {
		clear(candidate.protected)
		return reconnectConfigCandidate{}, enrollment.ErrDenied
	}
	scope.Command = command
	return candidate, nil
}

func (c reconnectConfigCandidate) lockedArgs(epoch int64, at time.Time) []any {
	s := c.scope
	return []any{s.Command.CommandID, s.Command.TargetDevice, s.RequestedBy, s.RequestID, c.requestHash,
		s.PayloadHash, s.SealedHash, s.RequestGrantIncarnation, s.AdmittedAtMs, s.AdmissionUntilMs, epoch, at.UnixMilli()}
}

// runSupportReconnectApproval is one bounded, explicit CONFIG step. The
// caller supplies the trusted clock and independently anchored live epoch.
func (p *ConfigurationPublisher) runSupportReconnectApproval(ctx context.Context, now time.Time, head supportstatusauthority.EpochHead) error {
	if p == nil || p.Store == nil || p.Store.DB == nil || p.Verifier == nil || ctx == nil || ctx.Err() != nil || now.IsZero() {
		return enrollment.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	started := time.Now()
	current := func() time.Time { return now.Add(time.Since(started)) }
	epoch, err := readSupportStatusEpoch(ctx, head)
	if err != nil {
		return err
	}
	if _, err := p.Store.DB.ExecContext(ctx, `SELECT public.managed_support_reconnect_config_prune($1)`, current().UnixMilli()); err != nil {
		return supportStatusConfigSQLError(err)
	}
	rows, err := p.Store.DB.QueryContext(ctx, reconnectConfigCandidates, epoch, current().UnixMilli())
	if err != nil {
		return supportStatusConfigSQLError(err)
	}
	defer rows.Close()
	var candidates []reconnectConfigCandidate
	defer func() {
		for _, candidate := range candidates {
			clear(candidate.protected)
		}
	}()
	for count := 0; rows.Next(); count++ {
		if count >= 4 {
			return enrollment.ErrUnavailable
		}
		candidate, err := readReconnectConfigCandidate(rows)
		if errors.Is(err, enrollment.ErrDenied) {
			continue
		}
		if err != nil {
			return err
		}
		candidates = append(candidates, candidate)
	}
	if err = rows.Err(); rows.Close() != nil || err != nil {
		return enrollment.ErrUnavailable
	}
	for _, candidate := range candidates {
		err := p.approveSupportReconnectCandidate(ctx, candidate, current, head)
		if err != nil && !errors.Is(err, enrollment.ErrDenied) {
			return err
		}
	}
	return nil
}

func (p *ConfigurationPublisher) approveSupportReconnectCandidate(ctx context.Context, candidate reconnectConfigCandidate,
	current func() time.Time, head supportstatusauthority.EpochHead) error {
	// OIDC/DPoP verification may access the issuer's keys. Do it before locks.
	verified, err := p.verifySupportReconnectAdmission(ctx, candidate.scope, candidate.protected, current())
	if err != nil {
		return err
	}
	tx, err := p.Store.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return enrollment.ErrUnavailable
	}
	defer tx.Rollback()

	scope := verified.scope
	live := func(ctx context.Context, tx *sql.Tx, currentScope supportReconnectApprovalScope, at time.Time) (supportstatus.ReconnectOperatorBinding, error) {
		epoch, err := readSupportStatusEpoch(ctx, head)
		if err != nil || currentScope != scope || epoch != scope.Command.SecurityEpoch {
			return supportstatus.ReconnectOperatorBinding{}, enrollment.ErrDenied
		}
		binding := supportstatus.ReconnectOperatorBinding{RequesterHash: scope.RequestedBy, GrantIncarnation: scope.RequestGrantIncarnation}
		err = tx.QueryRowContext(ctx, `SELECT public.managed_support_reconnect_config_fence($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
			candidate.lockedArgs(epoch, at)...).Scan(&binding.UntilMs)
		return binding, supportStatusConfigSQLError(err)
	}
	compact, err := p.signVerifiedSupportReconnectApproval(ctx, tx, verified, live, current)
	if err != nil {
		return err
	}
	epoch, err := readSupportStatusEpoch(ctx, head)
	if err != nil || epoch != scope.Command.SecurityEpoch {
		return enrollment.ErrDenied
	}
	at := current()
	claims, err := policy.VerifySupportReconnectApproval(compact, scope.Command, supportstatus.ReconnectOperatorBinding{
		RequesterHash: scope.RequestedBy, GrantIncarnation: scope.RequestGrantIncarnation, UntilMs: verified.untilMs,
	}, p.Roots, at)
	if err != nil {
		return enrollment.ErrDenied
	}
	var saved bool
	args := append(candidate.lockedArgs(epoch, current()), claims.ExpiresAtMs, []byte(compact))
	err = tx.QueryRowContext(ctx, `SELECT public.managed_support_reconnect_config_record($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
		args...).Scan(&saved)
	if err := supportStatusConfigSQLError(err); err != nil {
		return err
	}
	finalEpoch, err := readSupportStatusEpoch(ctx, head)
	if !saved || err != nil || finalEpoch != epoch || current().UnixMilli() >= claims.ExpiresAtMs || ctx.Err() != nil {
		return enrollment.ErrDenied
	}
	if tx.Commit() != nil {
		return enrollment.ErrUnavailable
	}
	return nil
}
