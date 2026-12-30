//go:build postgres

package main

import (
	"database/sql"
	"net/url"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestDiagnosticOwnerUpgradeKeepsOrdinaryRoleAccess(t *testing.T) {
	baseline := loadOwnerUpgradeBaseline(t, "SYN443_TEST_RECENT_OWNER_UPGRADE_SQL")
	const database = "syn443_ci_recent_owner_upgrade"
	db, upgrade := newControlPlaneUpgradeFixture(t, database)
	if _, err := db.Exec(baseline); err != nil {
		t.Fatal("initialize historical owner schema", err)
	}
	if _, err := db.Exec(`
		INSERT INTO identity_accounts(owner,issuer,subject,enabled,device_limit,valid_until,grant_hash)
		VALUES('fixture-owner','fixture-issuer','fixture-subject',true,2,4000,'fixture-grant');
		INSERT INTO identity_devices(id,owner,jkt,active,approved,request_body,receipt,publication,revision,
			refresh_after,offline_until,publication_grant_hash)
		VALUES('fixture-device','fixture-owner',repeat('k',43),true,true,'fixture-request','fixture-receipt',
			'fixture-envelope',7,2000,3000,'fixture-grant');
		INSERT INTO identity_sessions(id,device,access_hash,refresh_hash,access_until,refresh_until,generation,nonce,active)
		VALUES('fixture-session','fixture-device','fixture-access-hash','fixture-refresh-hash',2000,3000,2,'fixture-nonce',true);
		INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires)
		VALUES('fixture-actor','control.open','control','panel',500);`); err != nil {
		t.Fatal("seed historical rows", err)
	}
	var originalSchema bool
	if err := db.QueryRow(`SELECT to_regclass('public.managed_diagnostic_windows') IS NULL
		AND to_regprocedure('public.diagnostic_window_support_result(bigint,text,text,text)') IS NULL
		AND to_regclass('public.managed_device_revocation_receipts') IS NULL
		AND to_regprocedure('public.managed_device_revocation_apply(bigint,text,bigint)') IS NULL`).
		Scan(&originalSchema); err != nil || !originalSchema {
		t.Fatal("expected a baseline without diagnostic or revocation objects", err)
	}
	snapshot := func(t *testing.T) string {
		t.Helper()
		var rows string
		err := db.QueryRow(`SELECT jsonb_build_array(to_jsonb(a),to_jsonb(d)-'managed_configuration_required'-'publication_subscription_expiry',to_jsonb(s),to_jsonb(g))::text
			FROM identity_accounts a JOIN identity_devices d USING(owner) JOIN identity_sessions s ON s.device=d.id,
				catalog_acl g
			WHERE a.owner='fixture-owner' AND d.id='fixture-device' AND s.id='fixture-session'
			AND g.actor='fixture-actor' AND g.action='control.open' AND g.target_kind='control' AND g.target_id='panel'`).Scan(&rows)
		if err != nil {
			t.Fatal("snapshot historical rows", err)
		}
		return rows
	}
	before := snapshot(t)
	// Use the same hosted fixture's PostgreSQL connection. LOCAL SESSION
	// AUTHORIZATION exercises exact role checks without changing any grants.
	dsn, err := url.Parse(os.Getenv("SYN443_TEST_DATABASE"))
	if err != nil {
		t.Fatal("invalid hosted fixture configuration")
	}
	dsn.Path = "/" + database
	runtime, err := sql.Open("pgx", dsn.String())
	if err != nil {
		t.Fatal("open hosted fixture role connection")
	}
	t.Cleanup(func() { runtime.Close() })
	checkPriorUpgradeRoles(t, runtime)
	installedOnce := false
	for _, name := range []string{"first_upgrade", "idempotent_upgrade"} {
		t.Run(name, func(t *testing.T) {
			if name == "idempotent_upgrade" {
				// A focused -run may have skipped first_upgrade.
				if !installedOnce {
					if err := upgrade(); err != nil {
						t.Fatal(err)
					}
				}
				// Simulate stale grants in this disposable database. CREATE OR REPLACE
				// alone would preserve the extra executor and the column grant.
				if _, err := db.Exec(`GRANT SELECT(device) ON public.managed_device_revocation_receipts TO syn443_control_api;
					GRANT EXECUTE ON FUNCTION public.managed_device_revocation_apply(bigint,text,bigint) TO syn443_identity_api`); err != nil {
					t.Fatal("seed stale revocation grants", err)
				}
			}
			if err := upgrade(); err != nil {
				t.Fatal(err)
			}
			installedOnce = true
			if snapshot(t) != before {
				t.Fatal("historical identity, publication, session or grant changed")
			}
			var promoted, expiryMissing bool
			if err := db.QueryRow(`SELECT managed_configuration_required, publication_subscription_expiry IS NULL
				FROM identity_devices WHERE id='fixture-device'`).Scan(&promoted, &expiryMissing); err != nil || promoted || !expiryMissing {
				t.Fatal("owner upgrade promoted a historical device or assigned an expiry", err)
			}
			checkPriorUpgradeRoles(t, runtime)
			checkRevocationUpgradeRoles(t, db)
			var installed, isolated bool
			err := db.QueryRow(`SELECT
				(SELECT count(*) FROM information_schema.tables WHERE table_schema='public' AND table_name IN (
					'managed_diagnostic_windows','managed_diagnostic_window_admissions','managed_diagnostic_window_approvals',
					'managed_diagnostic_window_permits','managed_diagnostic_window_results'))=5,
				has_function_privilege('syn443_control_api','public.diagnostic_window_support_result(bigint,text,text,text)','EXECUTE')
				AND NOT has_function_privilege('syn443_identity_api','public.diagnostic_window_support_result(bigint,text,text,text)','EXECUTE')
				AND NOT has_any_column_privilege('syn443_control_api','public.managed_diagnostic_window_results','SELECT')
				AND NOT has_any_column_privilege('syn443_identity_api','public.managed_diagnostic_window_results','SELECT')
				AND NOT has_any_column_privilege('syn443_identity_publisher','public.managed_diagnostic_window_results','SELECT')`).
				Scan(&installed, &isolated)
			if err != nil || !installed || !isolated {
				t.Fatal("diagnostic schema or role boundaries are incomplete", installed, isolated, err)
			}
			var statusInstalled, statusIsolated bool
			err = db.QueryRow(`SELECT
				to_regclass('public.managed_support_status_commands') IS NOT NULL
				 AND to_regclass('public.managed_support_status_permits') IS NOT NULL
				 AND to_regclass('public.managed_support_status_results') IS NOT NULL,
				NOT EXISTS(SELECT 1 FROM (VALUES('syn443_control_api'),('syn443_identity_api'),('syn443_identity_publisher'),('syn443_source_worker')) roles(name)
				 CROSS JOIN (VALUES('managed_support_status_commands'),('managed_support_status_permits'),('managed_support_status_results')) tables(name)
				 WHERE has_table_privilege(roles.name,tables.name,'SELECT,INSERT,UPDATE,DELETE')
				 OR has_any_column_privilege(roles.name,tables.name,'SELECT,INSERT,UPDATE,REFERENCES'))`).Scan(&statusInstalled, &statusIsolated)
			if err != nil || !statusInstalled || !statusIsolated {
				t.Fatal("owner status storage missing or exposed to runtime roles", err)
			}
		})
	}
}

func checkRevocationUpgradeRoles(t *testing.T, db *sql.DB) {
	t.Helper()
	// Check direct grants, including PUBLIC and column-only access, as well
	// as effective privileges for every service role present in this fixture.
	var installed, private, execution bool
	err := db.QueryRow(`SELECT
		c.relkind='r' AND c.relowner=d.datdba AND p.proowner=d.datdba
		 AND p.prosecdef AND p.proretset AND p.prorettype='record'::regtype
		 AND EXISTS(SELECT 1 FROM unnest(p.proconfig) s(v) WHERE replace(v,' ','')='search_path=pg_catalog,pg_temp')
		 AND NOT EXISTS(SELECT 1 FROM public.managed_device_revocation_receipts),
		NOT EXISTS(SELECT 1 FROM aclexplode(c.relacl) g WHERE g.grantee<>c.relowner)
		 AND NOT EXISTS(SELECT 1 FROM pg_attribute a CROSS JOIN LATERAL aclexplode(a.attacl) g
		  WHERE a.attrelid=c.oid AND g.grantee<>c.relowner)
		 AND NOT EXISTS(SELECT 1 FROM pg_roles r WHERE r.rolname ~ '^syn443_' AND
		  (has_table_privilege(r.oid,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
		   OR has_any_column_privilege(r.oid,c.oid,'SELECT,INSERT,UPDATE,REFERENCES'))),
		p.proacl IS NOT NULL AND has_function_privilege(p.proowner,p.oid,'EXECUTE')
		 AND has_function_privilege('syn443_control_api',p.oid,'EXECUTE')
		 AND NOT EXISTS(SELECT 1 FROM aclexplode(p.proacl) g WHERE g.grantee<>p.proowner
		  AND (g.grantee<>'syn443_control_api'::regrole::oid OR g.is_grantable))
		 AND NOT EXISTS(SELECT 1 FROM pg_roles r WHERE r.rolname ~ '^syn443_'
		  AND r.rolname<>'syn443_control_api' AND has_function_privilege(r.oid,p.oid,'EXECUTE'))
		FROM pg_database d, pg_class c, pg_proc p
		WHERE d.datname=current_database() AND c.oid='public.managed_device_revocation_receipts'::regclass
		 AND p.oid='public.managed_device_revocation_apply(bigint,text,bigint)'::regprocedure`).
		Scan(&installed, &private, &execution)
	if err != nil || !installed || !private || !execution {
		t.Fatal("revocation installation, receipt privacy or execution grants differ", installed, private, execution, err)
	}
}

func checkPriorUpgradeRoles(t *testing.T, db *sql.DB) {
	t.Helper()
	ordinary := []struct{ role, query string }{
		{"syn443_identity_api", `WITH refreshed AS (
			UPDATE identity_sessions SET access_hash='refreshed-access',refresh_hash='refreshed-token',
				access_until=2200,generation=generation+1,nonce='refreshed-nonce'
			WHERE id='fixture-session' AND active RETURNING generation,nonce)
			SELECT EXISTS(SELECT 1 FROM identity_devices WHERE id='fixture-device' AND active AND approved
				AND revision=7 AND publication='fixture-envelope'::bytea)
				AND public.catalog_control_panel_expiry('fixture-actor',499)=500
				AND EXISTS(SELECT 1 FROM refreshed WHERE generation=3 AND nonce='refreshed-nonce')`},
		{"syn443_identity_publisher", `WITH delayed AS (
			UPDATE identity_devices SET publication_error='fixture-retry',retry_after=2100
			WHERE id='fixture-device' AND revision=7 AND active RETURNING retry_after,revision,publication)
			SELECT EXISTS(SELECT 1 FROM delayed WHERE retry_after=2100 AND revision=7 AND publication='fixture-envelope'::bytea)`},
		{"syn443_control_api", `WITH proof AS (
			INSERT INTO catalog_proofs(actor,jkt,jti,expires) VALUES('fixture-actor',repeat('k',43),'fixture-proof',500)
			RETURNING expires)
			SELECT EXISTS(SELECT 1 FROM catalog_acl WHERE actor='fixture-actor' AND action='control.open'
				AND target_kind='control' AND target_id='panel' AND expires=500)
				AND EXISTS(SELECT 1 FROM proof WHERE expires=500)`},
	}
	for _, check := range ordinary {
		t.Run(check.role, func(t *testing.T) {
			tx, err := db.BeginTx(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if _, err = tx.Exec("SET LOCAL SESSION AUTHORIZATION " + pgx.Identifier{check.role}.Sanitize()); err != nil {
				t.Fatal("enter hosted fixture runtime role", err)
			}
			var effective, session string
			if err = tx.QueryRow(`SELECT current_user,session_user`).Scan(&effective, &session); err != nil || effective != check.role || session != check.role {
				t.Fatal("ordinary query would use unexpected authority", err)
			}
			var allowed bool
			if err = tx.QueryRow(check.query).Scan(&allowed); err != nil || !allowed {
				t.Fatal("prior ordinary role access failed", err)
			}
		})
	}
}
