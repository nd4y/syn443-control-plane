//go:build postgres

package main

import (
	"database/sql"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
)

func TestArchiveOwnerUpgradePreservesBindingsAndRollsBackLateDDL(t *testing.T) {
	db, ordinary := newControlPlaneUpgradeFixture(t, "syn443_ci_archive_owner_upgrade")
	archive := func() error { return runArguments([]string{"upgrade-support-archive"}, nil, nil) }
	if err := archive(); err == nil {
		t.Fatal("unrecognized database accepted archive schema")
	}
	for _, definition := range []string{enrollment.Schema, catalog.Schema, invitation.Schema, deviceprovisioning.ConfigurationSchema} {
		if _, err := db.Exec(definition); err != nil {
			t.Fatal(err)
		}
	}
	if err := ordinary(); err != nil {
		t.Fatal("ordinary schema prerequisite", err)
	}
	if _, err := db.Exec(`
		INSERT INTO identity_accounts(owner,issuer,subject,enabled,device_limit,valid_until,grant_hash)
		VALUES('fixture-owner','fixture-issuer','fixture-subject',false,1,1,'historical');
		INSERT INTO identity_devices(id,owner,jkt,active,approved,request_body,receipt)
		VALUES('fixture-device','fixture-owner','fixture-key',false,false,'old-request','old-receipt');
		INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires)
		VALUES('fixture-actor','control.open','control','panel',1);`); err != nil {
		t.Fatal(err)
	}
	check := func(installed bool) {
		t.Helper()
		var count int
		var preserved bool
		err := db.QueryRow(`SELECT
			(SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
			  WHERE n.nspname='public' AND c.relkind='r' AND c.relname IN
			  ('managed_support_archive_commands','managed_support_archive_incarnations','managed_support_archive_admissions',
			   'managed_support_archive_admission_proofs','managed_support_archive_approvals','managed_support_archive_permits',
			   'managed_support_archive_receipts','managed_support_archive_ciphertexts','managed_support_archive_upload_receipts')),
			EXISTS(SELECT 1 FROM public.identity_devices d JOIN public.identity_accounts a USING(owner)
			 WHERE d.id='fixture-device' AND d.jkt='fixture-key' AND NOT d.active AND NOT d.approved AND NOT a.enabled
			  AND a.valid_until=1 AND d.request_body='old-request'::bytea AND d.receipt='old-receipt'::bytea)
			  AND EXISTS(SELECT 1 FROM public.catalog_acl WHERE actor='fixture-actor' AND action='control.open' AND expires=1)`).
			Scan(&count, &preserved)
		want := 0
		if installed {
			want = 9
		}
		if err != nil || count != want || !preserved {
			t.Fatalf("archive tables=%d preserved binding=%v: %v", count, preserved, err)
		}
	}
	check(false)
	blocker, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback()
	if _, err := blocker.Exec(`SELECT pg_advisory_xact_lock(hashtextextended('syn443/control-plane-upgrade/v1',0))`); err != nil {
		t.Fatal(err)
	}
	if err := archive(); err == nil || err.Error() != "control plane upgrade already in progress" {
		t.Fatal("archive installer did not share the owner upgrade lock", err)
	}
	if err := blocker.Rollback(); err != nil {
		t.Fatal(err)
	}
	late := append(deviceprovisioning.SupportArchiveOwnerDefinitions(), `SELECT syn443_synthetic_missing_final_definition()`)
	var pgErr *pgconn.PgError
	if err := upgradeControlPlaneDefinitions(t.Context(), db, late); !errors.As(err, &pgErr) || pgErr.Code != "42883" {
		t.Fatal("expected the late disposable failure", err)
	}
	check(false)
	for range 2 {
		if err := archive(); err != nil {
			t.Fatal("archive upgrade", err)
		}
		check(true)
	}
	checkArchiveUpgradeRoleFence(t, db)
}

func checkArchiveUpgradeRoleFence(t *testing.T, db *sql.DB) {
	t.Helper()
	var fixed, raw bool
	if err := db.QueryRow(`SELECT
		COALESCE(has_function_privilege('syn443_control_api',to_regprocedure(
		 'public.managed_support_archive_control_admit(text,text,text,text,text,integer,bigint,bigint,bytea,bytea,bigint,bigint)'),'EXECUTE'),false)
		AND COALESCE(has_function_privilege('syn443_control_api',to_regprocedure(
		 'public.managed_support_archive_control_get(text,text,text,text,text,bigint,bigint,bigint,bigint)'),'EXECUTE'),false)
		AND NOT COALESCE(has_function_privilege('syn443_identity_api',to_regprocedure(
		 'public.managed_support_archive_control_get(text,text,text,text,text,bigint,bigint,bigint,bigint)'),'EXECUTE'),true)
		AND NOT COALESCE(has_function_privilege('syn443_identity_publisher',to_regprocedure(
		 'public.managed_support_archive_control_get(text,text,text,text,text,bigint,bigint,bigint,bigint)'),'EXECUTE'),true)
		AND COALESCE(has_function_privilege('syn443_identity_publisher',to_regprocedure(
		 'public.managed_support_archive_config_candidates(bigint,bigint)'),'EXECUTE'),false)
		AND COALESCE(has_function_privilege('syn443_identity_publisher',to_regprocedure(
		 'public.managed_support_archive_policy_candidate(bigint,bigint)'),'EXECUTE'),false)
		AND COALESCE(has_function_privilege('syn443_identity_api',to_regprocedure(
		 'public.managed_support_archive_device_offer(text,text,text,text,bigint,bigint,bigint)'),'EXECUTE'),false),
		has_any_column_privilege('syn443_identity_api','public.managed_support_archive_ciphertexts','SELECT')
		OR has_any_column_privilege('syn443_control_api','public.managed_support_archive_admission_proofs','SELECT')
		OR has_any_column_privilege('syn443_identity_publisher','public.managed_support_archive_admission_proofs','SELECT')`).
		Scan(&fixed, &raw); err != nil || !fixed || raw {
		t.Fatal("archive upgrade widened the role boundary or missed a required entry point", err)
	}
}
