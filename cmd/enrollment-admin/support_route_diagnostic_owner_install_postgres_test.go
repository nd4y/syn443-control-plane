//go:build postgres

package main

import (
	"database/sql"
	"errors"
	"net/url"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
)

func TestRouteDiagnosticOwnerUpgradePreservesRowsAndRollsBackLateDDL(t *testing.T) {
	const database = "syn443_ci_route_owner_upgrade"
	db, ordinary := newControlPlaneUpgradeFixture(t, database)
	upgrade := func() error { return runArguments([]string{"upgrade-support-route-diagnostic"}, nil, nil) }
	if err := upgrade(); err == nil {
		t.Fatal("unrecognized database accepted route schema")
	}
	for _, definition := range []string{enrollment.Schema, catalog.Schema, invitation.Schema, deviceprovisioning.ConfigurationSchema} {
		if _, err := db.Exec(definition); err != nil {
			t.Fatal("ordinary schema prerequisite", err)
		}
	}
	if err := ordinary(); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO identity_accounts(owner,issuer,subject,enabled,device_limit,valid_until,grant_hash)
 VALUES('fixture-route-owner','fixture-issuer','fixture-subject',false,1,1,'historical');
 INSERT INTO identity_devices(id,owner,jkt,active,approved,request_body,receipt,publication,revision,refresh_after,offline_until,retry_after,publication_error)
 VALUES('fixture-route-device','fixture-route-owner','fixture-route-key',false,false,'old-request','old-receipt','old-publication',7,20,30,25,'fixture-retry');
 INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires)
 VALUES('fixture-route-actor','support.route-diagnostic.request','device','fixture-route-device',1),
 ('fixture-route-actor','control.open','control','panel',1)`); err != nil {
		t.Fatal("seed revoked historical authority", err)
	}
	snapshot := func() string {
		t.Helper()
		var value string
		if err := db.QueryRow(`SELECT jsonb_build_array(to_jsonb(a),to_jsonb(d),
 (SELECT jsonb_agg(to_jsonb(g) ORDER BY g.action) FROM catalog_acl g WHERE g.actor='fixture-route-actor'))::text
 FROM identity_accounts a JOIN identity_devices d USING(owner) WHERE d.id='fixture-route-device'`).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	original := snapshot()
	check := func(installed bool) {
		t.Helper()
		var count int
		if err := db.QueryRow(`SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='public' AND c.relkind='r' AND c.relname IN('managed_support_route_diagnostic_commands',
 'managed_support_route_diagnostic_approvals','managed_support_route_diagnostic_permits','managed_support_route_diagnostic_deliveries',
 'managed_support_route_diagnostic_results','managed_support_route_diagnostic_incarnations',
 'managed_support_route_diagnostic_admissions','managed_support_route_diagnostic_proofs')`).Scan(&count); err != nil {
			t.Fatal(err)
		}
		want := 0
		if installed {
			want = 8
		}
		if count != want || snapshot() != original {
			t.Fatal("owner upgrade changed revoked bindings or publication schedule", count)
		}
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
		t.Fatal("route installer bypassed the common upgrade lock", err)
	}
	check(false)
	if err = blocker.Rollback(); err != nil {
		t.Fatal(err)
	}
	late := append(deviceprovisioning.SupportRouteDiagnosticOwnerDefinitions(), `SELECT syn443_synthetic_missing_route_upgrade_tail()`)
	var pgErr *pgconn.PgError
	if err = upgradeControlPlaneDefinitions(t.Context(), db, late); !errors.As(err, &pgErr) || pgErr.Code != "42883" {
		t.Fatal("expected late disposable DDL failure", err)
	}
	check(false)
	var firstIncarnation int64
	for range 2 {
		if err = upgrade(); err != nil {
			t.Fatal("explicit owner route upgrade", err)
		}
		check(true)
		var incarnation int64
		if err = db.QueryRow(`SELECT incarnation FROM managed_support_route_diagnostic_incarnations WHERE actor='fixture-route-actor'
 AND action='support.route-diagnostic.request' AND target_kind='device' AND target_id='fixture-route-device'`).Scan(&incarnation); err != nil || incarnation < 1 {
			t.Fatal("missing original grant incarnation", err)
		}
		if firstIncarnation == 0 {
			firstIncarnation = incarnation
		} else if incarnation != firstIncarnation {
			t.Fatal("repeat upgrade adopted a new grant incarnation")
		}
	}
	if err = upgradeControlPlaneDefinitions(t.Context(), db, late); !errors.As(err, &pgErr) || pgErr.Code != "42883" {
		t.Fatal("installed upgrade did not roll back its failing tail", err)
	}
	check(true)
	var retainedIncarnation int64
	if err = db.QueryRow(`SELECT incarnation FROM managed_support_route_diagnostic_incarnations WHERE actor='fixture-route-actor'
 AND action='support.route-diagnostic.request' AND target_kind='device' AND target_id='fixture-route-device'`).Scan(&retainedIncarnation); err != nil || retainedIncarnation != firstIncarnation {
		t.Fatal("late rollback changed original incarnation", err)
	}
	checkRouteOwnerUpgradeRoles(t, db, database)
}

func checkRouteOwnerUpgradeRoles(t *testing.T, owner *sql.DB, database string) {
	t.Helper()
	var fixed, raw bool
	if err := owner.QueryRow(`SELECT
 (SELECT count(*)=3 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public'
  AND p.proname LIKE 'managed_support_route_control_%' AND has_function_privilege('syn443_control_api',p.oid,'EXECUTE'))
 AND (SELECT count(*)=2 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public'
  AND p.proname IN('managed_support_route_result_read','managed_support_route_result_fence') AND has_function_privilege('syn443_control_api',p.oid,'EXECUTE'))
 AND (SELECT count(*)=3 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public'
  AND p.proname LIKE 'managed_support_route_config_%' AND has_function_privilege('syn443_identity_publisher',p.oid,'EXECUTE'))
 AND (SELECT count(*)=3 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public'
  AND p.proname LIKE 'managed_support_route_policy_%' AND has_function_privilege('syn443_identity_publisher',p.oid,'EXECUTE'))
 AND (SELECT count(*)=4 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public'
  AND p.proname LIKE 'managed_support_route_device_%' AND has_function_privilege('syn443_identity_api',p.oid,'EXECUTE'))
 AND (SELECT count(*)=1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public'
  AND p.proname='managed_support_route_activation_read' AND has_function_privilege('syn443_identity_api',p.oid,'EXECUTE'))
 AND NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace,
  (VALUES('syn443_control_api'),('syn443_identity_api'),('syn443_identity_publisher'),('syn443_source_worker')) roles(name)
  WHERE n.nspname='public' AND p.proname LIKE 'managed_support_route_%' AND has_function_privilege(roles.name,p.oid,'EXECUTE')
   AND NOT(roles.name='syn443_control_api' AND p.proname IN('managed_support_route_control_candidate_projection','managed_support_route_control_admit','managed_support_route_control_fence_projection','managed_support_route_result_read','managed_support_route_result_fence'))
   AND NOT(roles.name='syn443_identity_publisher' AND p.proname IN('managed_support_route_config_candidates','managed_support_route_config_fence','managed_support_route_config_record',
    'managed_support_route_policy_candidate','managed_support_route_policy_fence','managed_support_route_policy_record'))
   AND NOT(roles.name='syn443_identity_api' AND p.proname IN('managed_support_route_device_candidate','managed_support_route_device_lock','managed_support_route_device_deliver','managed_support_route_device_complete','managed_support_route_activation_read'))),
 EXISTS(SELECT 1 FROM (VALUES('syn443_control_api'),('syn443_identity_api'),('syn443_identity_publisher'),('syn443_source_worker')) roles(name)
  CROSS JOIN (VALUES('commands'),('approvals'),('permits'),('deliveries'),('results'),('incarnations'),('admissions'),('proofs')) part(name)
  WHERE has_table_privilege(roles.name,'public.managed_support_route_diagnostic_'||part.name,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
   OR has_any_column_privilege(roles.name,'public.managed_support_route_diagnostic_'||part.name,'SELECT,INSERT,UPDATE,REFERENCES')
   OR has_sequence_privilege(roles.name,'public.managed_support_route_diagnostic_incarnation_sequence','USAGE,SELECT,UPDATE'))`).Scan(&fixed, &raw); err != nil || !fixed || raw {
		t.Fatal("route owner upgrade changed restricted capability boundary", err)
	}
	// Existing disposable fixture convention: exercise PostgreSQL session and
	// current role together, without changing shared role passwords/grants.
	// This tests SQL authorization, not a separate runtime LOGIN handshake.
	dsn, err := url.Parse(os.Getenv("SYN443_TEST_DATABASE"))
	if err != nil {
		t.Fatal(err)
	}
	dsn.Path = "/" + database
	runtime, err := sql.Open("pgx", dsn.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { runtime.Close() })
	for _, role := range []string{"syn443_control_api", "syn443_identity_api", "syn443_identity_publisher", "syn443_source_worker"} {
		queries := []string{deviceprovisioning.SupportRouteDiagnosticOwnerDefinitions()[0],
			`SELECT receipt FROM managed_support_route_diagnostic_proofs`,
			`SELECT * FROM managed_support_route_result_readers`,
			`SELECT nextval('public.managed_support_route_result_reader_sequence')`,
			`SELECT * FROM managed_support_route_result_locked(NULL,NULL,NULL,1,1,2)`,
			`SELECT nextval('public.managed_support_route_diagnostic_incarnation_sequence')`,
			`SELECT * FROM public.managed_support_route_control_authority(NULL,NULL,1,1,1)`,
			`SELECT * FROM public.managed_support_route_control_candidate(NULL,NULL,NULL,NULL,NULL,1,2,1,1)`,
			`SELECT * FROM public.managed_support_route_control_fence(NULL,NULL,NULL,NULL,NULL,1,2,1,1)`}
		if role != "syn443_control_api" {
			queries = append(queries,
				`SELECT * FROM public.managed_support_route_control_candidate_projection(NULL,NULL,NULL,NULL,NULL,1,2,1,1)`,
				`SELECT * FROM public.managed_support_route_control_fence_projection(NULL,NULL,NULL,NULL,NULL,1,2,1,1)`)
		}
		for _, query := range queries {
			tx, err := runtime.BeginTx(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = tx.Exec("SET LOCAL SESSION AUTHORIZATION " + pgx.Identifier{role}.Sanitize()); err != nil {
				_ = tx.Rollback()
				t.Fatal(err)
			}
			var current, session string
			if err = tx.QueryRow(`SELECT current_user,session_user`).Scan(&current, &session); err != nil || current != role || session != role {
				_ = tx.Rollback()
				t.Fatal("unexpected fixture role", err)
			}
			_, err = tx.Exec(query)
			_ = tx.Rollback()
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
				t.Fatal("runtime role reached owner-only or private route data", role, err)
			}
		}
	}
}
