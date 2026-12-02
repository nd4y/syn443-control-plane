package localtrial

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

const (
	MinAdmissionRetention        = 24 * time.Hour
	MaxAdmissionRetention        = 30 * 24 * time.Hour
	MaxAdmissionMaintenanceBatch = 64
)

var (
	ErrMaintenanceDenied      = errors.New("local_trial_maintenance_denied")
	ErrMaintenanceUnavailable = errors.New("local_trial_maintenance_unavailable")
)

// AdmissionMaintenanceSummary reports only compacted row counts. Tombstones and
// original audits remain; this is not finite-lifetime tombstone or CONFIG GC.
type AdmissionMaintenanceSummary struct {
	Witnesses  int `json:"witnesses"`
	Admissions int `json:"admissions"`
}

// PurgeExpiredAdmissionProofs removes only expired ciphertext using the
// database clock. It takes proof locks alone, independently of compaction
// and its audits, so an unrelated damaged admission cannot prevent purging.
func PurgeExpiredAdmissionProofs(ctx context.Context, db *sql.DB, batch int) (int64, error) {
	if batch < 1 || batch > MaxAdmissionMaintenanceBatch {
		return 0, ErrInvalid
	}
	if ctx == nil || db == nil {
		return 0, ErrMaintenanceDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return 0, ErrMaintenanceUnavailable
	}
	defer tx.Rollback()
	var owner bool
	err = tx.QueryRowContext(ctx, `SELECT current_user=session_user
	 AND current_user=(SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname=current_database())
	 AND current_user=(SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid='public.managed_local_trial_admission_proofs'::regclass)`).Scan(&owner)
	if err != nil || !owner {
		return 0, ErrMaintenanceDenied
	}
	result, err := tx.ExecContext(ctx, `WITH due AS (
	 SELECT admission_id FROM public.managed_local_trial_admission_proofs
	 WHERE expires_at_ms<=floor(extract(epoch FROM statement_timestamp())*1000)::bigint
	 ORDER BY expires_at_ms,admission_id LIMIT $1 FOR UPDATE SKIP LOCKED)
	 DELETE FROM public.managed_local_trial_admission_proofs p USING due
	 WHERE p.admission_id=due.admission_id`, batch)
	if err != nil {
		return 0, ErrMaintenanceUnavailable
	}
	count, err := result.RowsAffected()
	if err != nil || count < 0 || count > int64(batch) || tx.Commit() != nil {
		return 0, ErrMaintenanceUnavailable
	}
	return count, nil
}

// MaintainAdmissions is an explicit owner-only operation with no default caller.
// It locks expired witness rows, then their at-most-one admission, never acquiring
// authority/device/advisory locks afterwards. CONFIG-linked trials are excluded.
// The runtime first-row lookup followed by the tombstone lookup closes the
// concurrent DELETE/reinsertion window at READ COMMITTED without a table lock.
func MaintainAdmissions(ctx context.Context, db *sql.DB, now time.Time, retention time.Duration, batch int) (AdmissionMaintenanceSummary, error) {
	var empty AdmissionMaintenanceSummary
	if now.Before(time.UnixMilli(1)) || now.After(time.UnixMilli(MaxInteger)) ||
		!now.Equal(time.UnixMilli(now.UnixMilli())) || retention < MinAdmissionRetention || retention > MaxAdmissionRetention ||
		retention%time.Millisecond != 0 || batch < 1 || batch > MaxAdmissionMaintenanceBatch {
		return empty, ErrInvalid
	}
	if ctx == nil || db == nil {
		return empty, ErrMaintenanceDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return empty, ErrMaintenanceUnavailable
	}
	defer tx.Rollback()
	var owner bool
	err = tx.QueryRowContext(ctx, `SELECT current_user=session_user
	 AND current_user=(SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname=current_database())
	 AND (SELECT count(*)=4 AND bool_and(current_user=pg_get_userbyid(relowner)) FROM pg_class
	 WHERE oid IN ('public.managed_local_trial_witnesses'::regclass,'public.managed_local_trial_admissions'::regclass,
	 'public.managed_local_trial_witness_tombstones'::regclass,'public.managed_local_trial_admission_tombstones'::regclass))`).Scan(&owner)
	if err != nil || !owner {
		return empty, ErrMaintenanceDenied
	}
	cutoff := now.UnixMilli() - retention.Milliseconds()
	rows, err := tx.QueryContext(ctx, `SELECT w.id,w.trial_id,w.owner,w.device,w.body_hash,w.intent_hash,w.until_ms,w.audit_id,w.envelope_hash
	 FROM public.managed_local_trial_witnesses w WHERE w.until_ms<=$1
	 AND NOT EXISTS(SELECT 1 FROM public.managed_local_trial_config_retentions c WHERE c.trial_id=w.trial_id)
	 ORDER BY w.until_ms,w.id LIMIT $2 FOR UPDATE OF w SKIP LOCKED`, cutoff, batch)
	if err != nil {
		return empty, ErrMaintenanceUnavailable
	}
	type witness struct {
		id, trial, owner, device, body, intent, envelope string
		until, audit                                     int64
	}
	var selected []witness
	for rows.Next() {
		var w witness
		if rows.Scan(&w.id, &w.trial, &w.owner, &w.device, &w.body, &w.intent, &w.until, &w.audit, &w.envelope) != nil ||
			!digest(w.id) || !digest(w.trial) || !digest(w.body) || !digest(w.intent) || !digest(w.owner) || !digest(w.envelope) || w.until < 1 || w.until > MaxInteger || w.audit < 1 {
			_ = rows.Close()
			return empty, ErrMaintenanceUnavailable
		}
		selected = append(selected, w)
	}
	readErr := rows.Err()
	closeErr := rows.Close()
	if readErr != nil || closeErr != nil {
		return empty, ErrMaintenanceUnavailable
	}
	var summary AdmissionMaintenanceSummary
	for _, w := range selected {
		var id, actor, request, body, originalLineage string
		var until, audit int64
		err = tx.QueryRowContext(ctx, `SELECT id,actor,request_id,body_hash,until_ms,audit_id,COALESCE(admission_lineage_hash,'')
		 FROM public.managed_local_trial_admissions WHERE witness_id=$1 FOR UPDATE`, w.id).Scan(&id, &actor, &request, &body, &until, &audit, &originalLineage)
		paired := err == nil
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return empty, ErrMaintenanceUnavailable
		}
		if paired && (until > cutoff || until < 1 || !digest(id) || !digest(body) || !digest(actor) || !admissionRequestID.MatchString(request) || audit < 1) {
			return empty, ErrMaintenanceUnavailable
		}
		// A child-row wait may outlive the candidate query's snapshot. Recheck
		// committed custody after both first rows are locked, without acquiring
		// CONFIG/authority locks or opening its bytes. Current first-retention
		// authorization is already expired by this explicit retention cutoff.
		var linked bool
		if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM public.managed_local_trial_config_retentions WHERE trial_id=$1)`, w.trial).Scan(&linked); err != nil {
			return empty, ErrMaintenanceUnavailable
		}
		if linked {
			continue
		}
		var intact bool
		err = tx.QueryRowContext(ctx, `SELECT count(*)=1 AND bool_and(id=$1 AND actor=$2 AND target=$3
		 AND before_hash=$4 AND after_hash=$5 AND outcome='accepted' AND service_actor=current_user)
		 FROM public.catalog_audit WHERE action='configuration.local-trial.witness' AND request_id=$6`, w.audit, w.owner, w.device, w.envelope, w.body, w.id).Scan(&intact)
		if err != nil || !intact {
			return empty, ErrMaintenanceUnavailable
		}
		if paired {
			err = tx.QueryRowContext(ctx, `SELECT count(*)=1 AND bool_and(id=$1 AND target=$2 AND before_hash=$3
			 AND after_hash=$4 AND outcome='accepted' AND service_actor=current_user)
			 FROM public.catalog_audit WHERE actor=$5 AND action='configuration.local-trial.v1' AND request_id=$6`, audit, w.device, w.id, body, actor, request).Scan(&intact)
			if err != nil || !intact {
				return empty, ErrMaintenanceUnavailable
			}
			// Old proofless rows remain removable, but never gain authenticated
			// lineage. New lineage and its original audit must survive as a
			// commitment in the tombstone before the first row is removed.
			if originalLineage != "" {
				if err = tx.QueryRowContext(ctx, `SELECT public.managed_local_trial_admission_lineage_valid($1,$2)`, id, w.device).Scan(&intact); err != nil || !intact {
					return empty, ErrMaintenanceUnavailable
				}
			}
			lineage := admissionCompactionHash("admission", id, w.id, body, originalLineage, until, audit)
			purge, err := recordAdmissionCompaction(ctx, tx, "configuration.local-trial.admission.compact", w.device, id, body, lineage, now.Unix())
			if err != nil {
				return empty, err
			}
			_, err = tx.ExecContext(ctx, `INSERT INTO public.managed_local_trial_admission_tombstones
			 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, id, actor, request, w.id, body, until, audit, lineage, purge)
			if err != nil {
				return empty, ErrMaintenanceUnavailable
			}
			if err = deleteAdmissionCompaction(ctx, tx, `DELETE FROM public.managed_local_trial_admissions WHERE id=$1 AND until_ms<=$2`, id, cutoff); err != nil {
				return empty, err
			}
			summary.Admissions++
		}
		lineage := admissionCompactionHash("witness", w.id, w.trial, w.body, w.intent, w.until, w.audit)
		purge, err := recordAdmissionCompaction(ctx, tx, "configuration.local-trial.witness.compact", w.device, w.id, w.body, lineage, now.Unix())
		if err != nil {
			return empty, err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO public.managed_local_trial_witness_tombstones VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, w.id, w.trial, w.body, w.intent, w.until, w.audit, lineage, purge)
		if err != nil {
			return empty, ErrMaintenanceUnavailable
		}
		if err = deleteAdmissionCompaction(ctx, tx, `DELETE FROM public.managed_local_trial_witnesses WHERE id=$1 AND until_ms<=$2`, w.id, cutoff); err != nil {
			return empty, err
		}
		summary.Witnesses++
	}
	if tx.Commit() != nil {
		return empty, ErrMaintenanceUnavailable
	}
	return summary, nil
}

func admissionCompactionHash(kind, id, parent, body, intent string, until, audit int64) string {
	raw, _ := json.Marshal(map[string]any{"domain": "syn443.local-trial-compaction/v1", "kind": kind, "id": id,
		"parent": parent, "bodyHash": body, "intentHash": intent, "untilMs": until, "sourceAudit": audit})
	return identity.Hash(raw)
}

func recordAdmissionCompaction(ctx context.Context, tx *sql.Tx, action, device, id, before, after string, at int64) (int64, error) {
	var audit int64
	err := tx.QueryRowContext(ctx, `INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
	 VALUES('',$1,$2,$3,$4,$5,$6,'compacted') RETURNING id`, action, device, id, at, before, after).Scan(&audit)
	if err != nil || audit < 1 {
		return 0, ErrMaintenanceUnavailable
	}
	return audit, nil
}

func deleteAdmissionCompaction(ctx context.Context, tx *sql.Tx, query, id string, cutoff int64) error {
	r, err := tx.ExecContext(ctx, query, id, cutoff)
	if err != nil {
		return ErrMaintenanceUnavailable
	}
	n, err := r.RowsAffected()
	if err != nil || n != 1 {
		return ErrMaintenanceUnavailable
	}
	return nil
}
