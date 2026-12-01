package deviceprovisioning

import (
	"bytes"
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportarchive"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

// Explicit owner prerequisite after the existing archive admission, Control
// and approval schemas. No startup, constructor or worker installs this SQL.
//
//go:embed support_archive_config_worker.sql
var archiveConfigWorkerSchema string

func (r archiveConfigurationRecord) configArgs(epoch int64, at time.Time) []any {
	return []any{r.actor, r.device, r.requestID, r.inputHash, r.requestHash, r.bodyHash, r.receiptHash,
		r.incarnation, r.accepted, r.until, epoch, at.UnixMilli()}
}

func readArchiveConfigCandidate(rows *sql.Rows) (archiveConfigurationRecord, error) {
	var r archiveConfigurationRecord
	err := rows.Scan(&r.command, &r.input, &r.device, &r.actor, &r.requestID, &r.inputHash, &r.requestHash,
		&r.incarnation, &r.requested, &r.expires, &r.bodyHash, &r.receiptHash, &r.accepted, &r.until, &r.proof)
	if err != nil {
		r.clear()
		return archiveConfigurationRecord{}, enrollment.ErrUnavailable
	}
	_, _, err = r.decode(archiveCommandID(r.actor, r.requestID))
	if err != nil || len(r.proof) < 29 || len(r.proof) > maxSealedStatusAdmission || identity.Hash(r.proof) != r.receiptHash {
		r.clear()
		return archiveConfigurationRecord{}, enrollment.ErrDenied
	}
	return r, nil
}

// One explicit bounded CONFIG step. It neither schedules itself nor prunes
// stale pending proofs; retained lineage and owner maintenance are unchanged.
func (p *ConfigurationPublisher) runSupportArchiveApproval(ctx context.Context, now time.Time, head supportstatusauthority.EpochHead) error {
	if p == nil || p.Store == nil || p.Store.DB == nil || p.Verifier == nil || ctx == nil || ctx.Err() != nil ||
		now.Before(time.UnixMilli(1)) || now.After(time.UnixMilli(supportstatus.MaxInteger-900000)) {
		return enrollment.ErrDenied
	}
	step, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	started := time.Now()
	current := func() time.Time { return now.Add(time.Since(started)) }
	if err := ConfigurationRuntimeRole(step, p.Store.DB, true); err != nil {
		return err
	}
	epoch, err := readSupportStatusEpoch(step, head)
	if err != nil {
		return err
	}
	rows, err := p.Store.DB.QueryContext(step, `SELECT command,input,device,actor,request_id,input_hash,request_hash,
 request_grant_incarnation,requested_at_ms,expires_at_ms,body_hash,receipt_hash,admitted_at_ms,admission_until_ms,receipt
 FROM public.managed_support_archive_config_candidates($1,$2)`, epoch, current().UnixMilli())
	if err != nil {
		return supportStatusConfigSQLError(err)
	}
	defer rows.Close()
	var candidates []archiveConfigurationRecord
	defer func() {
		for i := range candidates {
			candidates[i].clear()
		}
	}()
	for count := 0; rows.Next(); count++ {
		if count >= 4 {
			return enrollment.ErrUnavailable
		}
		candidate, err := readArchiveConfigCandidate(rows)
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
		if _, err := p.approveSupportArchiveCandidate(step, candidate, current, head); err != nil && !errors.Is(err, enrollment.ErrDenied) {
			return err
		}
	}
	return nil
}

type archiveConfigFence struct {
	until, approved, expires int64
	compact                  []byte
	hash                     string
}

func (p *ConfigurationPublisher) approveSupportArchiveCandidate(ctx context.Context, candidate archiveConfigurationRecord,
	current func() time.Time, head supportstatusauthority.EpochHead) (ArchiveConfigurationView, error) {
	zero := ArchiveConfigurationView{}
	if p == nil || p.Store == nil || p.Store.DB == nil || p.Key == nil || len(p.Roots) == 0 || current == nil || ctx == nil || ctx.Err() != nil {
		return zero, enrollment.ErrDenied
	}
	id := archiveCommandID(candidate.actor, candidate.requestID)
	command, _, err := candidate.decode(id)
	if err != nil {
		return zero, err
	}
	// This operation may contact OIDC keys. No SQL transaction or lock exists.
	v, err := verifyArchiveAdmission(ctx, p.Store, p.Verifier, p.Origin, p.AssuranceACR, id, candidate.proof, current())
	if err != nil {
		return zero, err
	}
	defer v.clear()
	if v.actor != candidate.actor || v.requestID != candidate.requestID || v.bodyHash != candidate.bodyHash || v.sealedHash != candidate.receiptHash ||
		v.acceptedMs != candidate.accepted || !bytes.Equal(v.input, candidate.input) || candidate.until > v.untilMs {
		return zero, enrollment.ErrDenied
	}
	tx, err := p.Store.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return zero, enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	// PostgreSQL counts elapsed time from this transaction's start. Take one
	// caller sample after BEGIN returns so a wait cannot make SQL's projected
	// time lag a first approval committed by another worker.
	sqlAnchor := current()
	fence := func() (archiveConfigFence, error) {
		epoch, err := readSupportStatusEpoch(ctx, head)
		if err != nil || epoch != command.SecurityEpoch {
			return archiveConfigFence{}, enrollment.ErrDenied
		}
		var f archiveConfigFence
		err = tx.QueryRowContext(ctx, `SELECT authority_until_ms,approval,approval_hash,approved_at_ms,expires_at_ms
 FROM public.managed_support_archive_config_fence($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, candidate.configArgs(epoch, sqlAnchor)...).
			Scan(&f.until, &f.compact, &f.hash, &f.approved, &f.expires)
		if err != nil {
			clear(f.compact)
			return archiveConfigFence{}, supportStatusConfigSQLError(err)
		}
		return f, nil
	}
	first, err := fence()
	defer clear(first.compact)
	if err != nil {
		return zero, err
	}
	cutoff := min(first.until, v.untilMs, candidate.until, command.ExpiresAtMs)
	operator := supportarchive.OperatorBinding{RequesterHash: candidate.actor, GrantIncarnation: candidate.incarnation, UntilMs: cutoff}
	compact := string(first.compact)
	created := compact == ""
	if created {
		compact, err = policy.IssueSupportArchiveApproval(command, operator, p.KeyID, p.Key, current())
		if err != nil {
			return zero, enrollment.ErrDenied
		}
	}
	claims, err := policy.VerifySupportArchiveApproval(compact, command, operator, p.Roots, current())
	if err != nil {
		return zero, enrollment.ErrDenied
	}
	view := ArchiveConfigurationView{identity.Hash([]byte(compact)), claims.ApprovedAtMs, claims.ExpiresAtMs}
	if !created && (view.ApprovalHash != first.hash || view.ApprovedAtMs != first.approved || view.ExpiresAtMs != first.expires) {
		return zero, enrollment.ErrDenied
	}
	if created {
		epoch, err := readSupportStatusEpoch(ctx, head)
		if err != nil || epoch != command.SecurityEpoch {
			return zero, enrollment.ErrDenied
		}
		args := append(candidate.configArgs(epoch, sqlAnchor), view.ApprovedAtMs, view.ExpiresAtMs, []byte(compact))
		var saved bool
		if err = tx.QueryRowContext(ctx, `SELECT public.managed_support_archive_config_record($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`, args...).Scan(&saved); err != nil {
			return zero, supportStatusConfigSQLError(err)
		}
		if !saved {
			return zero, enrollment.ErrUnavailable
		}
	}
	final, err := fence()
	defer clear(final.compact)
	if err != nil {
		return zero, err
	}
	if final.until < cutoff || final.hash != view.ApprovalHash || !bytes.Equal(final.compact, []byte(compact)) ||
		final.approved != view.ApprovedAtMs || final.expires != view.ExpiresAtMs || current().UnixMilli() >= min(cutoff, view.ExpiresAtMs) || ctx.Err() != nil {
		return zero, enrollment.ErrDenied
	}
	if tx.Commit() != nil {
		return zero, enrollment.ErrUnavailable
	}
	epoch, err := readSupportStatusEpoch(ctx, head)
	if err != nil || epoch != command.SecurityEpoch || current().UnixMilli() >= min(cutoff, view.ExpiresAtMs) || ctx.Err() != nil {
		return zero, enrollment.ErrUnavailable
	}
	return view, nil
}
