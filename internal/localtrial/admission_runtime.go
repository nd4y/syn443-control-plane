package localtrial

import (
	"context"
	"database/sql"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

// AdmissionPreflight checks existing capabilities; it neither installs schema
// nor grants access. Only the two fixed service owners are accepted.
func AdmissionPreflight(ctx context.Context, db *sql.DB, device bool) error {
	if ctx == nil || ctx.Err() != nil || db == nil {
		return ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	role := "syn443_control_api"
	if device {
		role = "syn443_identity_api"
	}
	var allowed bool
	err := db.QueryRowContext(ctx, `SELECT current_user=session_user AND r.rolname=$1
 AND NOT(r.rolsuper OR r.rolinherit OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole)
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid)
 AND has_function_privilege(current_user,'public.managed_local_trial_witness_record(bytea,text,bigint)','EXECUTE')=$2
 AND has_function_privilege(current_user,'public.managed_local_trial_witness_fence(text,text,text,bigint,bigint)','EXECUTE')=$2
 AND has_function_privilege(current_user,'public.managed_local_trial_admission_record(bytea,bigint)','EXECUTE')=NOT $2
 AND has_function_privilege(current_user,'public.managed_local_trial_admission_record_custodied(bytea,bigint,bytea)','EXECUTE')=NOT $2
 AND has_function_privilege(current_user,'public.managed_local_trial_admission_fence(text,text,bigint,bigint)','EXECUTE')=NOT $2
 AND NOT EXISTS(SELECT 1 FROM (VALUES('managed_local_trial_witnesses'),('managed_local_trial_admissions'),
 ('managed_local_trial_witness_tombstones'),('managed_local_trial_admission_tombstones'),('managed_local_trial_admission_proofs')) t(name)
  WHERE has_table_privilege(current_user,'public.'||t.name,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
  OR has_any_column_privilege(current_user,'public.'||t.name,'SELECT,INSERT,UPDATE,REFERENCES'))
 AND NOT EXISTS(SELECT 1 FROM (VALUES('managed_local_trial_admission_clock(bigint)'),('managed_local_trial_admission_role(text)'),
  ('managed_local_trial_admission_lineage_hash(public.managed_local_trial_admissions)'),('managed_local_trial_admission_lineage_valid(text,text)'),
  ('managed_local_trial_admission_record_inner(bytea,bigint,bytea)'),('managed_local_trial_admission_fence_inner(text,text,bigint,bigint)'),
  ('managed_local_trial_admission_proof(text,bigint,bigint)'),
  ('managed_local_trial_admission_metadata(text,bigint,bigint)'),
  ('managed_local_trial_admission_holder(text,text,text,bigint,bigint)'),('managed_local_trial_witness_current(text,text,bigint,bigint)')) f(name)
  WHERE has_function_privilege(current_user,'public.'||f.name,'EXECUTE'))
 FROM pg_catalog.pg_roles r WHERE r.rolname=session_user`, role, device).Scan(&allowed)
	if err != nil || !allowed {
		return ErrInvalid
	}
	return nil
}

// AdmissionEpoch is a bounded independent local head read, never a database or
// request fallback. Adapters must honor cancellation and avoid SQL row locks.
func AdmissionEpoch(ctx context.Context, head supportstatusauthority.EpochHead) (int64, error) {
	if ctx == nil || ctx.Err() != nil || head == nil {
		return 0, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	epoch, err := head(ctx)
	if err != nil || ctx.Err() != nil || epoch < 1 || epoch > MaxInteger {
		return 0, ErrInvalid
	}
	return epoch, nil
}
