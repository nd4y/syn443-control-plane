//go:build postgres

package main

import (
	"database/sql"
	"errors"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
)

func TestLocalTrialPolicyOwnerUpgradeIsAtomicRepeatableAndNarrow(t *testing.T) {
	const database = "syn443_ci_trial_policy_upgrade"
	db, ordinary := newControlPlaneUpgradeFixture(t, database)
	upgrade := func() error { return runArguments([]string{"upgrade-local-trial-policy"}, nil, nil) }
	install := func(command string) {
		t.Helper()
		if err := runArguments([]string{command}, nil, nil); err != nil {
			t.Fatal("install explicit prerequisite", command, err)
		}
	}
	check := func(want bool) {
		t.Helper()
		var permits, projection, permit, clock bool
		err := db.QueryRow(`SELECT to_regclass('public.managed_local_trial_policy_permits') IS NOT NULL,
 to_regprocedure('public.managed_local_trial_policy_projection(bytea,bigint)') IS NOT NULL,
 to_regprocedure('public.managed_local_trial_policy_permit(bytea,bigint,text,text)') IS NOT NULL,
 to_regprocedure('public.managed_local_trial_policy_clock(text,bigint,bigint,text,text,bigint)') IS NOT NULL`).
			Scan(&permits, &projection, &permit, &clock)
		if err != nil || permits != want || projection != want || permit != want || clock != want {
			t.Fatal("partial or unexpected POLICY installation", err)
		}
	}
	if err := upgrade(); err == nil {
		t.Fatal("unrecognized owner database accepted")
	}
	for _, definition := range []string{enrollment.Schema, catalog.Schema, invitation.Schema, deviceprovisioning.ConfigurationSchema} {
		if _, err := db.Exec(definition); err != nil {
			t.Fatal("initialize ordinary tables", err)
		}
	}
	if err := ordinary(); err != nil {
		t.Fatal(err)
	}
	check(false)
	install("upgrade-local-trial-config")
	var pg *pgconn.PgError
	if err := upgrade(); !errors.As(err, &pg) || pg.Code != "42501" || pg.Message != "local trial projection owner required" {
		t.Fatal("accepted missing CONFIG projection", err)
	}
	check(false)
	install("upgrade-local-trial-projection")
	// The store DDL can now succeed. Failure in the clock DDL must roll
	// back the permits table and both preceding functions in this same call.
	if err := upgrade(); !errors.As(err, &pg) || pg.Code != "42501" || pg.Message != "local trial clock owner required" {
		t.Fatal("expected second-stage rejection without admission and clock", err)
	}
	check(false)
	install("upgrade-local-trial-admission")
	install("upgrade-local-trial-config-bootstrap-fence")
	check(false)

	// A privileged fixture login still does not own this dedicated database.
	dsn, err := url.Parse(os.Getenv("SYN443_TEST_DATABASE"))
	if err != nil {
		t.Fatal("invalid fixture address")
	}
	dsn.Path = "/" + database
	other, err := sql.Open("pgx", dsn.String())
	if err != nil {
		t.Fatal("open non-owner fixture")
	}
	defer other.Close()
	definitions := append(deviceprovisioning.LocalTrialPolicyStoreOwnerDefinitions(), deviceprovisioning.LocalTrialPolicyClockOwnerDefinitions()...)
	if err = upgradeControlPlaneDefinitions(t.Context(), other, definitions); err == nil || err.Error() != "existing control plane and its database owner required" {
		t.Fatal("database owner requirement missing")
	}
	check(false)
	blocker, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback()
	if _, err = blocker.Exec(`SELECT pg_advisory_xact_lock(hashtextextended('syn443/control-plane-upgrade/v1',0))`); err != nil {
		t.Fatal(err)
	}
	if err = upgrade(); err == nil || err.Error() != "control plane upgrade already in progress" {
		t.Fatal("concurrent installation bypassed the owner lock")
	}
	if err = blocker.Rollback(); err != nil {
		t.Fatal(err)
	}
	check(false)

	seedTrialPolicyUpgradeHistory(t, db)
	before := trialPolicyUpgradeHistory(t, db, false)
	if err = upgrade(); err != nil {
		t.Fatal("first installation", err)
	}
	check(true)
	checkTrialPolicyUpgradeGrants(t, db)
	if trialPolicyUpgradeHistory(t, db, false) != before {
		t.Fatal("installation changed the existing history")
	}
	var empty bool
	if err = db.QueryRow(`SELECT NOT EXISTS(SELECT 1 FROM managed_local_trial_policy_permits)`).Scan(&empty); err != nil || !empty {
		t.Fatal("installation backfilled a permit", err)
	}
	// Only the fixture owner seeds a historical record. The upgrader cannot
	// issue, replace, extend, or repair a permit.
	if _, err = db.Exec(`WITH event AS (
 INSERT INTO catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
 VALUES('actor','configuration.local-trial.issue','device',repeat('A',43),3,repeat('A',43),repeat('E',43),'issued')
 RETURNING id)
 INSERT INTO managed_local_trial_policy_permits(id,approval_hash,compact,compact_hash,audit_id)
 SELECT repeat('A',43),repeat('A',43),'synthetic-first-permit',repeat('E',43),id FROM event`); err != nil {
		t.Fatal("seed retained permit", err)
	}
	issued := trialPolicyUpgradeHistory(t, db, true)
	if err = upgrade(); err != nil {
		t.Fatal("repeated POLICY installation", err)
	}
	check(true)
	checkTrialPolicyUpgradeGrants(t, db)
	if trialPolicyUpgradeHistory(t, db, true) != issued {
		t.Fatal("reinstall changed first permit, authority, clock or audits")
	}
	if _, err = db.Exec(`UPDATE managed_local_trial_policy_permits SET compact='replacement'`); !errors.As(err, &pg) || pg.Code != "23505" {
		t.Fatal("first permit lost its immutability guard", err)
	}
}

// Synthetic historical rows exercise the actual foreign keys, including the
// unbound legacy admission allowed by the forward-only lineage migration.
func seedTrialPolicyUpgradeHistory(t *testing.T, db *sql.DB) {
	t.Helper()
	_, err := db.Exec(`INSERT INTO identity_accounts(owner,issuer,subject,enabled,device_limit,valid_until,grant_hash)
 VALUES('owner','issuer','subject',true,1,300,'grant');
 INSERT INTO identity_devices(id,owner,jkt,approved,request_body,receipt,publication,revision,refresh_after,offline_until,publication_grant_hash)
 VALUES('device','owner','fixture-key',true,'request','receipt','baseline',7,100,200,'grant');
 INSERT INTO identity_sessions(id,device,access_hash,refresh_hash,access_until,refresh_until,generation,nonce,active)
 VALUES('session','device','access-hash','refresh-hash',100,200,2,'nonce',true);
 INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires)
 VALUES('actor','configuration.local-trial.v1','device','device',200);
 INSERT INTO managed_configuration_previews(id,actor,request_id,body_hash,body,ticket,issued_at_ms,expires_at_ms)
 VALUES('preview','actor','preview-request','preview-body',repeat('x',29)::bytea,repeat('y',128),1,100000);
 INSERT INTO catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
 SELECT 'actor','configuration.local-trial.'||kind,'device',repeat('A',43),1,'before','after','fixture'
 FROM (VALUES('witness'),('v1'),('retain'),('approve'),('project')) AS event(kind);
 INSERT INTO managed_local_trial_witnesses(id,trial_id,device,owner,session,session_generation,key_thumbprint,grant_hash,
  body_hash,intent_hash,revision,envelope_hash,activation_generation,content_hash,baseline_not_before_ms,
  baseline_offline_until_ms,security_epoch,policy_epoch,policy_floor,account_floor,device_floor,requested_at_ms,until_ms,audit_id)
 VALUES(repeat('B',43),'trial','device','owner','session',2,'fixture-key','grant','body','intent',7,'envelope',2,'content',
  1,200000,1,1,0,1,1,1000,100000,(SELECT id FROM catalog_audit WHERE action='configuration.local-trial.witness'));
 INSERT INTO managed_local_trial_admissions(id,actor,request_id,body_hash,intent_hash,witness_id,preview_id,preview_hash,
  incarnation,requested_at_ms,until_ms,audit_id)
 SELECT repeat('A',43),'actor','admission-request','body','intent',repeat('B',43),'preview','preview-hash',incarnation,
  2000,100000,(SELECT id FROM catalog_audit WHERE action='configuration.local-trial.v1')
 FROM managed_local_trial_config_incarnations WHERE actor='actor';
 INSERT INTO managed_local_trial_clocks(admission_id,snapshot,policy,policy_hash,snapshot_hash,created_ms,trial_until_ms,
  restore_until_ms,trial_authority_ms,account_until_ms,offline_until_ms)
 VALUES(repeat('A',43),'snapshot','policy','policy-hash','snapshot-hash',2000,32000,92000,100000,300000,200000);
 INSERT INTO managed_local_trial_config_retentions(id,trial_id,actor,owner,device,incarnation,scope,scope_hash,ciphertext,
  ciphertext_hash,created_at_ms,trial_until_ms,restore_until_ms,authority_until_ms,retained_at_ms,audit_id)
 SELECT id,'trial',actor,'owner','device',incarnation,'scope','scope-hash',repeat('x',29)::bytea,'artifact-hash',
  2000,32000,92000,32000,2100,(SELECT id FROM catalog_audit WHERE action='configuration.local-trial.retain')
 FROM managed_local_trial_admissions;
 INSERT INTO managed_local_trial_config_approvals(id,compact,compact_hash,artifact_hash,audit_id)
 VALUES(repeat('A',43),'synthetic-first-approval',repeat('A',43),repeat('A',43),
  (SELECT id FROM catalog_audit WHERE action='configuration.local-trial.approve'));
 INSERT INTO managed_local_trial_approval_projections(id,candidate_hash,trial_hash,compact_hash,artifact_hash,approval_until_ms,audit_id)
 VALUES(repeat('A',43),repeat('c',64),repeat('A',43),repeat('A',43),repeat('A',43),32000,
  (SELECT id FROM catalog_audit WHERE action='configuration.local-trial.project'))`)
	if err != nil {
		t.Fatal("seed immutable historical rows", err)
	}
}

func trialPolicyUpgradeHistory(t *testing.T, db *sql.DB, issued bool) string {
	t.Helper()
	tables := []string{"identity_accounts", "identity_devices", "identity_sessions", "catalog_acl", "catalog_audit",
		"managed_configuration_previews", "managed_local_trial_config_incarnations", "managed_local_trial_witnesses",
		"managed_local_trial_admissions", "managed_local_trial_clocks", "managed_local_trial_config_retentions",
		"managed_local_trial_config_approvals", "managed_local_trial_approval_projections"}
	if issued {
		tables = append(tables, "managed_local_trial_policy_permits")
	}
	var result strings.Builder
	for _, name := range tables {
		var rows string
		if err := db.QueryRow(`SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r))::text FROM public.` + name + ` r`).Scan(&rows); err != nil {
			t.Fatal("missing or unreadable historical fixture", name, err)
		}
		result.WriteString(rows)
	}
	return result.String()
}

func checkTrialPolicyUpgradeGrants(t *testing.T, db *sql.DB) {
	t.Helper()
	for _, role := range []string{"syn443_identity_api", "syn443_control_api", "syn443_identity_publisher", "syn443_source_worker"} {
		var calls int
		var raw bool
		err := db.QueryRow(`SELECT
 (SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
  WHERE n.nspname='public' AND p.proname IN('managed_local_trial_policy_projection','managed_local_trial_policy_permit','managed_local_trial_policy_clock')
  AND p.prosecdef AND pg_get_userbyid(p.proowner)=current_user AND has_function_privilege($1::name,p.oid,'EXECUTE')),
 has_function_privilege($1::name,'public.managed_local_trial_config_lock(bytea,bigint)','EXECUTE') OR
 EXISTS(SELECT 1 FROM (VALUES('policy_permits'),('clocks'),('witnesses'),('admissions'),('admission_proofs'),
  ('config_retentions'),('config_approvals'),('approval_projections')) AS t(part)
  WHERE has_table_privilege($1::name,'public.managed_local_trial_'||part,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
  OR has_any_column_privilege($1::name,'public.managed_local_trial_'||part,'SELECT,INSERT,UPDATE,REFERENCES'))`, role).Scan(&calls, &raw)
		want := 0
		if role == "syn443_identity_publisher" {
			want = 3
		}
		if err != nil || calls != want || raw {
			t.Fatal("unexpected POLICY role privileges", role, err)
		}
	}
}
