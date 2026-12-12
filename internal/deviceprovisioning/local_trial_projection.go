package deviceprovisioning

import (
	"context"
	"database/sql"
	_ "embed"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

//go:embed local_trial_projection.sql
var localTrialProjectionSchema string

// LocalTrialProjectionOwnerDefinitions requires an existing CONFIG custody
// installation. It has no automatic startup path or POLICY grants.
func LocalTrialProjectionOwnerDefinitions() []string { return []string{localTrialProjectionSchema} }

func localTrialProjectionAvailable(ctx context.Context, db *sql.DB) bool {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var permitted bool
	err := db.QueryRowContext(ctx, `SELECT
 has_function_privilege(current_user,'public.managed_local_trial_project(bytea,text,text,text,text,bigint,boolean,bigint)','EXECUTE')
 AND NOT has_table_privilege(current_user,'public.managed_local_trial_approval_projections','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
 AND NOT has_any_column_privilege(current_user,'public.managed_local_trial_approval_projections','SELECT,INSERT,UPDATE,REFERENCES')`).Scan(&permitted)
	return err == nil && permitted
}

// Called only with the exact verified first compact. On the initial pass the
// definer records both approval and projection. All other calls are checks,
// including the independent post-commit transaction.
func projectLocalTrialApproval(ctx context.Context, tx *sql.Tx, a LocalTrialConfigAdmission, trial localtrial.Trial, row LocalTrialFirstCompact, until int64, create bool, anchor time.Time) error {
	raw, at, err := localTrialRetentionInput(ctx, tx, a, anchor)
	if err != nil || !row.valid(row.AuditBefore) || !archiveAdmissionDigest(row.AuditBefore) ||
		a.trial(trial.CandidateContentHash) != trial || until <= a.CreatedAtMs || until > a.TrialUntilMs {
		return enrollment.ErrDenied
	}
	hash, err := localtrial.TrialHash(trial)
	if err != nil {
		return enrollment.ErrDenied
	}
	var verified bool
	err = tx.QueryRowContext(ctx, `SELECT public.managed_local_trial_project($1,$2,$3,$4,$5,$6,$7,$8)`,
		raw, row.Compact, row.AuditBefore, trial.CandidateContentHash, hash, until, create, at).Scan(&verified)
	if err != nil || !verified || ctx.Err() != nil {
		return enrollment.ErrUnavailable
	}
	return nil
}
