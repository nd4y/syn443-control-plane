package deviceprovisioning

import (
	"context"
	"database/sql"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
)

// LocalTrialPublisherPreflight checks the actual publisher login before opening
// a listener. It neither creates trial state nor replaces live authority checks.
func LocalTrialPublisherPreflight(ctx context.Context, db *sql.DB, role string) error {
	if ctx == nil || ctx.Err() != nil || db == nil {
		return enrollment.ErrDenied
	}
	switch role {
	case "config", "policy":
	case "reader":
		// Delivery verifies the existing policy projection, clock and permit.
		// It never establishes the CONFIG clock or retains an approval.
		role = "policy"
	default:
		return enrollment.ErrDenied
	}
	step, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if checkLocalTrialBootstrapOwner(step, db) != nil {
		return enrollment.ErrDenied
	}
	var allowed bool
	if db.QueryRowContext(step, localTrialPublisherFunctions, role).Scan(&allowed) != nil || !allowed {
		return enrollment.ErrDenied
	}
	custody := localTrialPolicyRoleCheck
	if role == "config" {
		if !localTrialProjectionAvailable(step, db) {
			return enrollment.ErrDenied
		}
		custody = localTrialConfigStorageRestricted
	}
	if db.QueryRowContext(step, custody).Scan(&allowed) != nil || !allowed || step.Err() != nil {
		return enrollment.ErrDenied
	}
	return nil
}

// An effective EXECUTE alone can come from the default PUBLIC grant. Require
// the exact owner-installed definer and a direct, non-delegable publisher ACL
// for every signature used by this stage, without invoking any of them.
const localTrialPublisherFunctions = `WITH required(stage,signature) AS (VALUES
 ('both','public.managed_local_trial_admission_proof(text,bigint,bigint)'),
 ('both','public.managed_local_trial_admission_metadata(text,bigint,bigint)'),
 ('both','public.managed_local_trial_config_bootstrap_fence(text,text,text,text,text,text,bigint,bigint,bigint,bigint)'),
 ('config','public.managed_local_trial_clock_first(bytea,bytea,text,bigint,bigint)'),
 ('config','public.managed_local_trial_config_retain(bytea,bytea,bigint)'),
 ('config','public.managed_local_trial_config_load(bytea,bigint)'),
 ('config','public.managed_local_trial_config_record(bytea,text,text,bigint)'),
 ('config','public.managed_local_trial_project(bytea,text,text,text,text,bigint,boolean,bigint)'),
 ('policy','public.managed_local_trial_policy_clock(text,bigint,bigint,text,text,bigint)'),
 ('policy','public.managed_local_trial_policy_projection(bytea,bigint)'),
 ('policy','public.managed_local_trial_policy_permit(bytea,bigint,text,text)'))
 SELECT current_user=session_user AND current_user='syn443_identity_publisher'
 AND has_schema_privilege(current_user,'public','USAGE')
 AND NOT EXISTS (SELECT 1 FROM required r WHERE r.stage IN ('both',$1::text)
  AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_proc p
   WHERE p.oid=pg_catalog.to_regprocedure(r.signature) AND p.prokind='f' AND p.prosecdef
    AND p.proowner=(SELECT datdba FROM pg_catalog.pg_database WHERE datname=current_database())
    AND EXISTS (SELECT 1 FROM unnest(p.proconfig) s(v) WHERE replace(v,' ','')='search_path=pg_catalog,pg_temp')
    AND p.proacl IS NOT NULL AND has_function_privilege(current_user,p.oid,'EXECUTE')
    AND EXISTS (SELECT 1 FROM pg_catalog.aclexplode(p.proacl) g
     WHERE g.grantee='syn443_identity_publisher'::regrole::oid AND g.privilege_type='EXECUTE' AND NOT g.is_grantable)
    AND NOT EXISTS (SELECT 1 FROM pg_catalog.aclexplode(p.proacl) g
     WHERE g.grantee<>p.proowner AND (g.grantee<>'syn443_identity_publisher'::regrole::oid OR g.is_grantable))))
 AND NOT EXISTS (SELECT 1 FROM (VALUES('managed_local_trial_admissions'),('managed_local_trial_admission_proofs'),
  ('managed_local_trial_admission_tombstones'),('managed_local_trial_witness_tombstones'),('managed_local_trial_clocks')) t(name)
  WHERE has_table_privilege(current_user,'public.'||t.name,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
   OR has_any_column_privilege(current_user,'public.'||t.name,'SELECT,INSERT,UPDATE,REFERENCES'))`

// CONFIG may be installed before the optional POLICY storage exists.
const localTrialConfigStorageRestricted = `SELECT
 NOT has_function_privilege(current_user,'public.managed_local_trial_config_lock(bytea,bigint)','EXECUTE')
 AND NOT has_sequence_privilege(current_user,'public.managed_local_trial_config_incarnation_sequence','USAGE,SELECT,UPDATE')
 AND NOT EXISTS (SELECT 1 FROM (VALUES('retentions'),('approvals'),('incarnations')) t(name)
  WHERE has_table_privilege(current_user,'public.managed_local_trial_config_'||t.name,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
   OR has_any_column_privilege(current_user,'public.managed_local_trial_config_'||t.name,'SELECT,INSERT,UPDATE,REFERENCES'))`
