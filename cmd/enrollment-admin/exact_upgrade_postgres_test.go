//go:build postgres

package main

import (
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

func TestExactPublicBaselineOwnerUpgradePreservesRowsAndScopedGrants(t *testing.T) {
	baseline := loadOwnerUpgradeBaseline(t, "SYN443_TEST_PREVIOUS_OWNER_UPGRADE_SQL")
	db, upgrade := newControlPlaneUpgradeFixture(t, "syn443_ci_exact_baseline_upgrade")
	execute := func(statement string) {
		t.Helper()
		if _, err := db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	execute(baseline)
	execute(`INSERT INTO identity_accounts(owner,issuer,subject,enabled,device_limit,valid_until,grant_hash)
		VALUES('fixture-owner','fixture-issuer','fixture-subject',true,2,4000,'fixture-grant');
		INSERT INTO identity_devices(id,owner,jkt,active,approved,request_body,receipt,publication,revision,
			refresh_after,offline_until,publication_grant_hash,publication_source_policy_revision,
			publication_source_revision,publication_source_hash,publication_view)
		VALUES('fixture-device','fixture-owner',repeat('k',43),true,true,'fixture-request','fixture-receipt',
			'fixture-envelope',7,2000,3000,'fixture-grant',7,4,repeat('a',64),
			jsonb_build_object('settings',jsonb_build_object('revision',7),
				'envelopeHash',encode(sha256('fixture-envelope'::bytea),'hex')));
		INSERT INTO identity_sessions(id,device,access_hash,refresh_hash,access_until,refresh_until,generation,nonce,active)
		VALUES('fixture-session','fixture-device','fixture-access-hash','fixture-refresh-hash',2000,3000,2,'fixture-nonce',true);
		INSERT INTO identity_runtime_observations(device,key_thumbprint,sequence,report_hash,build,phase,policy_revision,
			engine_known,engine_active,network,sampled_at_ms,received_at_ms)
		VALUES('fixture-device',repeat('k',43),8,repeat('r',43),1,'online',7,true,true,'wifi',100000,100001);
		INSERT INTO managed_configuration_previews(id,actor,request_id,body_hash,body,ticket,issued_at_ms,expires_at_ms)
		VALUES('fixture-preview','fixture-actor','fixture-preview-request','fixture-preview-hash',
			repeat('p',29)::bytea,repeat('t',128),100000,280000);
		INSERT INTO managed_invitations(id,owner,service_id,bootstrap_revision,grant_hash,actor,request_id,
			body_hash,code_hash,issue_receipt,issue_reply,created_at,expires,claim_jkt,claimed_at)
		VALUES('fixture-invitation','fixture-owner','fixture-service',1,'fixture-grant','fixture-actor',
			'fixture-invitation-request','fixture-invitation-hash','fixture-code-hash','fixture-issue',
			'fixture-reply',100,500,repeat('q',43),120);
		INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires)
		VALUES('fixture-actor','control.open','control','panel',500);`)

	const newColumns = `FROM information_schema.columns WHERE table_schema='public' AND
		(table_name,column_name) IN (('identity_devices','publication_measurement_scope'),
		('identity_devices','publication_subscription_expiry'),
		('identity_devices','managed_configuration_required'),
		('identity_runtime_observations','selected_route'),('managed_configuration_previews','review'),
		('managed_invitations','pair_failure_requests'))`
	var originalSchema bool
	if err := db.QueryRow(`SELECT to_regclass('public.identity_restore_session_retirements') IS NULL AND
		NOT EXISTS (SELECT 1 ` + newColumns + `)`).Scan(&originalSchema); err != nil || !originalSchema {
		t.Fatal("expected the pre-upgrade schema", err)
	}

	// Compare every old column, including the encrypted publication bytes, the
	// matching credential-free view, device key binding and active session.
	snapshot := func(t *testing.T) string {
		t.Helper()
		var rows string
		err := db.QueryRow(`SELECT jsonb_build_array(to_jsonb(a),to_jsonb(d)-'publication_measurement_scope'-'publication_subscription_expiry'-'managed_configuration_required',
			to_jsonb(s),to_jsonb(o)-'selected_route',to_jsonb(p)-'review',
			to_jsonb(i)-'pair_failure_requests',to_jsonb(g))::text
			FROM identity_accounts a, identity_devices d, identity_sessions s,
				identity_runtime_observations o, managed_configuration_previews p, managed_invitations i, catalog_acl g
			WHERE a.owner='fixture-owner' AND d.id='fixture-device' AND d.owner=a.owner
				AND s.id='fixture-session' AND s.device=d.id AND o.device=d.id AND o.key_thumbprint=d.jkt
				AND p.id='fixture-preview' AND i.id='fixture-invitation' AND i.owner=a.owner
				AND g.actor='fixture-actor' AND g.action='control.open' AND g.target_kind='control' AND g.target_id='panel'`).Scan(&rows)
		if err != nil {
			t.Fatal("read original rows", err)
		}
		return rows
	}
	before := snapshot(t)
	for _, name := range []string{"first_upgrade", "idempotent_upgrade"} {
		t.Run(name, func(t *testing.T) {
			if err := upgrade(); err != nil {
				t.Fatal(err)
			}
			if snapshot(t) != before {
				t.Fatal("an original row changed")
			}

			var shape, missingValues, grantScope, ownerOnly bool
			err := db.QueryRow(`SELECT (SELECT count(*) `+newColumns+` AND
					(column_name,data_type,is_nullable) IN (('publication_measurement_scope','bytea','YES'),
					('publication_subscription_expiry','bytea','YES'),
					('managed_configuration_required','boolean','NO'),('selected_route','jsonb','YES'),
					('review','bytea','YES'),('pair_failure_requests','ARRAY','NO')))=6,
				(SELECT publication_measurement_scope IS NULL AND publication_subscription_expiry IS NULL AND NOT managed_configuration_required
				 FROM identity_devices WHERE id='fixture-device')
					AND (SELECT selected_route IS NULL FROM identity_runtime_observations WHERE device='fixture-device')
					AND (SELECT review IS NULL FROM managed_configuration_previews WHERE id='fixture-preview')
					AND (SELECT pair_failure_requests='{}'::text[] FROM managed_invitations WHERE id='fixture-invitation')
					AND NOT EXISTS (SELECT 1 FROM identity_restore_session_retirements),
				catalog_control_panel_expiry('fixture-actor',499)=500 AND
					catalog_control_panel_expiry('fixture-actor',500)=0 AND
					catalog_control_panel_expiry('other-fixture-actor',499)=0,
				NOT EXISTS (SELECT 1
					FROM unnest(ARRAY['syn443_control_api','syn443_identity_api','syn443_identity_publisher','syn443_source_worker']) AS r(name)
					WHERE has_table_privilege(r.name::name,'public.identity_restore_session_retirements',
						'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'))`).Scan(&shape, &missingValues, &grantScope, &ownerOnly)
			if err != nil || !shape || !missingValues || !grantScope || !ownerOnly {
				t.Fatalf("schema=%v defaults=%v scoped grant=%v owner-only ledger=%v: %v",
					shape, missingValues, grantScope, ownerOnly, err)
			}

			for _, grant := range []struct {
				role, table, column, privilege string
				allowed                        bool
			}{
				{"syn443_identity_publisher", "identity_devices", "publication_subscription_expiry", "UPDATE", true},
				{"syn443_identity_api", "identity_devices", "publication_subscription_expiry", "UPDATE", false},
				{"syn443_identity_api", "identity_devices", "publication_subscription_expiry", "INSERT", false},
				{"syn443_control_api", "identity_devices", "publication_subscription_expiry", "SELECT", true},
				{"syn443_control_api", "identity_devices", "publication_subscription_expiry", "INSERT", false},
				{"syn443_control_api", "identity_devices", "publication_subscription_expiry", "UPDATE", false},
				{"syn443_source_worker", "identity_devices", "publication_subscription_expiry", "SELECT", false},
				{"syn443_identity_publisher", "identity_devices", "publication_measurement_scope", "UPDATE", true},
				{"syn443_identity_api", "identity_devices", "publication_measurement_scope", "UPDATE", false},
				{"syn443_control_api", "identity_devices", "publication_measurement_scope", "UPDATE", false},
				{"syn443_source_worker", "identity_devices", "publication_measurement_scope", "SELECT", false},
				{"syn443_identity_publisher", "identity_devices", "managed_configuration_required", "UPDATE", false},
				{"syn443_identity_api", "identity_devices", "managed_configuration_required", "UPDATE", false},
				{"syn443_control_api", "identity_devices", "managed_configuration_required", "UPDATE", false},
				{"syn443_identity_api", "identity_runtime_observations", "selected_route", "SELECT", true},
				{"syn443_identity_api", "identity_runtime_observations", "selected_route", "INSERT", true},
				{"syn443_identity_api", "identity_runtime_observations", "selected_route", "UPDATE", true},
				{"syn443_control_api", "identity_runtime_observations", "selected_route", "SELECT", true},
				{"syn443_control_api", "identity_runtime_observations", "selected_route", "UPDATE", false},
				{"syn443_control_api", "identity_runtime_observations", "report_hash", "SELECT", false},
				{"syn443_identity_publisher", "identity_runtime_observations", "selected_route", "SELECT", false},
				{"syn443_identity_publisher", "managed_configuration_previews", "review", "INSERT", true},
				{"syn443_identity_publisher", "managed_configuration_previews", "review", "UPDATE", false},
				{"syn443_control_api", "managed_configuration_previews", "review", "SELECT", true},
				{"syn443_control_api", "managed_configuration_previews", "review", "INSERT", false},
				{"syn443_identity_api", "managed_configuration_previews", "review", "SELECT", false},
				{"syn443_control_api", "managed_invitations", "pair_failure_requests", "UPDATE", true},
				{"syn443_identity_api", "managed_invitations", "pair_failure_requests", "UPDATE", false},
				{"syn443_identity_publisher", "managed_invitations", "pair_failure_requests", "UPDATE", false},
			} {
				var allowed bool
				err := db.QueryRow(`SELECT has_column_privilege($1::name,'public.'||$2::text,$3::text,$4::text)`,
					grant.role, grant.table, grant.column, grant.privilege).Scan(&allowed)
				if err != nil || allowed != grant.allowed {
					t.Errorf("%s %s %s.%s = %v, want %v: %v",
						grant.role, grant.privilege, grant.table, grant.column, allowed, grant.allowed, err)
				}
			}
		})
	}
	t.Run("historical_identity_ddl_retains_managed_guard", func(t *testing.T) {
		if _, err := db.Exec(`UPDATE identity_devices SET managed_configuration_required=true WHERE id='fixture-device'`); err != nil {
			t.Fatal("promote disposable device", err)
		}
		const definition = "CREATE OR REPLACE FUNCTION identity_device_invariants()"
		const next = "CREATE INDEX IF NOT EXISTS identity_device_search_prefix"
		_, old, found := strings.Cut(baseline, definition)
		body, _, ended := strings.Cut(old, next)
		if !found || !ended || !strings.Contains(body, "CREATE TRIGGER identity_device_guard") {
			t.Fatal("missing preceding identity trigger DDL in the historical fixture")
		}
		if _, err := db.Exec(definition + body); err != nil {
			t.Fatal("reinstall historical identity trigger", err)
		}
		_, err := db.Exec(`UPDATE identity_devices SET publication='fixture-old-writer',revision=revision+1
		 WHERE id='fixture-device'`)
		var state interface{ SQLState() string }
		if !errors.As(err, &state) || state.SQLState() != "42501" ||
			!strings.Contains(err.Error(), "managed configuration publication required") {
			t.Fatal("historical identity DDL allowed a flat publication", err)
		}
		if _, err := db.Exec(`UPDATE identity_devices SET active=false WHERE id='fixture-device'`); err != nil {
			t.Fatal("revoke the promoted device", err)
		}
		var promoted, active bool
		var revision int
		if err := db.QueryRow(`SELECT managed_configuration_required,active,revision FROM identity_devices
		 WHERE id='fixture-device'`).Scan(&promoted, &active, &revision); err != nil || !promoted || active || revision != 7 {
			t.Fatal("revocation did not preserve the managed latch and last publication", err)
		}
	})
}

func loadOwnerUpgradeBaseline(t *testing.T, variable string) string {
	t.Helper()
	path := os.Getenv(variable)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal("historical owner upgrade fixture required")
	}
	const maxBytes = 256 * 1024
	if !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > maxBytes {
		t.Fatal("historical owner upgrade fixture must be a bounded regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal("open historical owner upgrade fixture", err)
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > maxBytes {
		t.Fatal("read historical owner upgrade fixture", err)
	}
	return string(raw)
}
