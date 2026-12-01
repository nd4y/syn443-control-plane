package deviceprovisioning

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

const supportStatusConfigCandidates = `SELECT command,request_hash,requested_by,request_id,
 payload_hash,receipt_hash,request_grant_incarnation,admitted_at_ms,admission_until_ms,receipt
 FROM public.managed_support_status_config_candidates($1,$2)`

type supportStatusConfigCandidate struct {
	scope     supportStatusApprovalScope
	protected []byte
}

func (supportStatusConfigCandidate) String() string {
	return "SupportStatusConfigCandidate([redacted])"
}
func (supportStatusConfigCandidate) GoString() string {
	return "SupportStatusConfigCandidate([redacted])"
}

func readSupportStatusConfigCandidate(row interface{ Scan(...any) error }) (supportStatusConfigCandidate, error) {
	var candidate supportStatusConfigCandidate
	var raw []byte
	var requestHash string
	scope := &candidate.scope
	err := row.Scan(&raw, &requestHash, &scope.RequestedBy, &scope.RequestID, &scope.PayloadHash,
		&scope.SealedHash, &scope.RequestGrantIncarnation, &scope.AdmittedAtMs, &scope.AdmissionUntilMs, &candidate.protected)
	if err != nil {
		clear(candidate.protected)
		return supportStatusConfigCandidate{}, enrollment.ErrUnavailable
	}
	command, err := supportstatus.DecodeCommand(raw)
	computed, hashErr := supportstatus.RequestHash(command)
	if err != nil || hashErr != nil || requestHash != computed || identity.Hash(candidate.protected) != scope.SealedHash {
		clear(candidate.protected)
		return supportStatusConfigCandidate{}, enrollment.ErrDenied
	}
	scope.Command = command
	return candidate, nil
}

func readSupportStatusEpoch(ctx context.Context, head supportstatusauthority.EpochHead) (int64, error) {
	if head == nil || ctx == nil || ctx.Err() != nil {
		return 0, enrollment.ErrDenied
	}
	epoch, err := head(ctx)
	if err != nil || epoch < 1 || epoch > supportstatus.MaxInteger || ctx.Err() != nil {
		return 0, enrollment.ErrDenied
	}
	return epoch, nil
}

func (p *ConfigurationPublisher) runSupportStatusApproval(ctx context.Context, now time.Time, head supportstatusauthority.EpochHead) error {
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
	if _, err := p.Store.DB.ExecContext(ctx, `SELECT public.managed_support_status_prune_proofs($1)`, current().UnixMilli()); err != nil {
		return enrollment.ErrUnavailable
	}
	rows, err := p.Store.DB.QueryContext(ctx, supportStatusConfigCandidates, epoch, current().UnixMilli())
	if err != nil {
		return enrollment.ErrUnavailable
	}
	var candidates []supportStatusConfigCandidate
	defer func() {
		for _, candidate := range candidates {
			clear(candidate.protected)
		}
	}()
	for count := 0; rows.Next(); count++ {
		if count >= 4 {
			_ = rows.Close()
			return enrollment.ErrUnavailable
		}
		candidate, err := readSupportStatusConfigCandidate(rows)
		if errors.Is(err, enrollment.ErrDenied) {
			continue
		}
		if err != nil {
			_ = rows.Close()
			clear(candidate.protected)
			return enrollment.ErrUnavailable
		}
		candidates = append(candidates, candidate)
	}
	if err = rows.Err(); rows.Close() != nil || err != nil {
		return enrollment.ErrUnavailable
	}
	for _, candidate := range candidates {
		if err := p.approveSupportStatusCandidate(ctx, candidate, current, head); err != nil {
			return err
		}
	}
	return nil
}

func (p *ConfigurationPublisher) approveSupportStatusCandidate(ctx context.Context, candidate supportStatusConfigCandidate,
	current func() time.Time, head supportstatusauthority.EpochHead) error {
	verified, err := p.verifySupportStatusAdmission(ctx, candidate.scope, candidate.protected, current())
	if errors.Is(err, enrollment.ErrDenied) {
		return nil
	}
	if err != nil {
		return err
	}
	tx, err := p.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	const lockQuery = `SELECT public.managed_support_status_config_fence($1,$2,$3,$4,$5,$6,$7,$8)`
	requestHash, err := supportstatus.RequestHash(verified.scope.Command)
	if err != nil {
		return enrollment.ErrDenied
	}
	fence := func(ctx context.Context, tx *sql.Tx, scope supportStatusApprovalScope, at time.Time) (int64, error) {
		epoch, err := readSupportStatusEpoch(ctx, head)
		if err != nil || scope.Command.SecurityEpoch != epoch {
			return 0, enrollment.ErrDenied
		}
		var live int64
		err = tx.QueryRowContext(ctx, lockQuery, scope.Command.CommandID, scope.Command.TargetDevice,
			scope.RequestedBy, requestHash, scope.SealedHash, scope.RequestGrantIncarnation, epoch, at.UnixMilli()).Scan(&live)
		return live, supportStatusConfigSQLError(err)
	}
	compact, err := p.signVerifiedSupportStatusApproval(ctx, tx, verified, fence, current)
	if errors.Is(err, enrollment.ErrDenied) {
		return nil
	}
	if err != nil {
		return err
	}
	scope := verified.scope
	at := current()
	claims, err := policy.VerifySupportStatusApproval(compact, scope.Command, scope.RequestedBy, p.Roots, at)
	if err != nil || claims.ExpiresAtMs <= at.UnixMilli() {
		return nil
	}
	epoch, err := readSupportStatusEpoch(ctx, head)
	if err != nil || epoch != scope.Command.SecurityEpoch {
		return nil
	}
	var saved bool
	err = tx.QueryRowContext(ctx, `SELECT public.managed_support_status_config_record($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		scope.Command.CommandID, scope.Command.TargetDevice, scope.RequestedBy, requestHash, scope.SealedHash,
		scope.RequestGrantIncarnation, epoch, current().UnixMilli(), claims.ExpiresAtMs, []byte(compact)).Scan(&saved)
	if err := supportStatusConfigSQLError(err); errors.Is(err, enrollment.ErrDenied) {
		return nil
	} else if err != nil {
		return err
	}
	finalEpoch, err := readSupportStatusEpoch(ctx, head)
	if !saved || err != nil || finalEpoch != epoch || current().UnixMilli() >= claims.ExpiresAtMs || ctx.Err() != nil {
		return nil
	}
	if tx.Commit() != nil {
		return enrollment.ErrUnavailable
	}
	return nil
}

func supportStatusConfigSQLError(err error) error {
	if err == nil {
		return nil
	}
	var state interface{ SQLState() string }
	if errors.Is(err, sql.ErrNoRows) || errors.As(err, &state) && state.SQLState() == "42501" {
		return enrollment.ErrDenied
	}
	return enrollment.ErrUnavailable
}
