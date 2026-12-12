//go:build postgres

package main

import (
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
)

func TestLocalTrialConfigOwnerUpgradePreservesAuthorityAndRollsBackLateDDL(t *testing.T) {
	db, ordinary := newControlPlaneUpgradeFixture(t, "syn443_ci_trial_owner_upgrade")
	upgrade := func() error { return runArguments([]string{"upgrade-local-trial-config"}, nil, nil) }
	project := func() error { return runArguments([]string{"upgrade-local-trial-projection"}, nil, nil) }
	if err := upgrade(); err == nil {
		t.Fatal("unrecognized database installed trial custody")
	}
	for _, definition := range []string{enrollment.Schema, catalog.Schema, invitation.Schema, deviceprovisioning.ConfigurationSchema} {
		if _, err := db.Exec(definition); err != nil {
			t.Fatal(err)
		}
	}
	if err := ordinary(); err != nil {
		t.Fatal(err)
	}
	if err := project(); err == nil {
		t.Fatal("projection installation before CONFIG custody")
	}
	if _, err := db.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires)
 VALUES('fixture-trial-actor','configuration.local-trial.v1','device','fixture-trial-device',1)`); err != nil {
		t.Fatal(err)
	}
	check := func(want bool) {
		t.Helper()
		var exists bool
		var expires int64
		if err := db.QueryRow(`SELECT to_regclass('public.managed_local_trial_config_retentions') IS NOT NULL,
 (SELECT expires FROM catalog_acl WHERE actor='fixture-trial-actor' AND action='configuration.local-trial.v1')`).Scan(&exists, &expires); err != nil || exists != want || expires != 1 {
			t.Fatal("owner install changed historical grant", err)
		}
	}
	blocker, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback()
	if _, err = blocker.Exec(`SELECT pg_advisory_xact_lock(hashtextextended('syn443/control-plane-upgrade/v1',0))`); err != nil {
		t.Fatal(err)
	}
	if err = upgrade(); err == nil || err.Error() != "control plane upgrade already in progress" {
		t.Fatal("shared owner lock bypass", err)
	}
	check(false)
	if err = blocker.Rollback(); err != nil {
		t.Fatal(err)
	}
	late := append(deviceprovisioning.LocalTrialConfigOwnerDefinitions(), `SELECT syn443_synthetic_missing_trial_upgrade_tail()`)
	var pg *pgconn.PgError
	if err = upgradeControlPlaneDefinitions(t.Context(), db, late); !errors.As(err, &pg) || pg.Code != "42883" {
		t.Fatal("late rollback fixture", err)
	}
	check(false)
	var original int64
	for range 2 {
		if err = upgrade(); err != nil {
			t.Fatal(err)
		}
		check(true)
		var incarnation int64
		if err = db.QueryRow(`SELECT incarnation FROM managed_local_trial_config_incarnations WHERE actor='fixture-trial-actor'`).Scan(&incarnation); err != nil || incarnation < 1 {
			t.Fatal(err)
		}
		if original == 0 {
			original = incarnation
		} else if incarnation != original {
			t.Fatal("reinstall changed original incarnation")
		}
	}
	if err = upgradeControlPlaneDefinitions(t.Context(), db, late); !errors.As(err, &pg) || pg.Code != "42883" {
		t.Fatal("installed late rollback", err)
	}
	check(true)
	var widened bool
	var entries int
	if err = db.QueryRow(`SELECT
 (SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
 WHERE n.nspname='public' AND p.proname IN('managed_local_trial_config_retain','managed_local_trial_config_load','managed_local_trial_config_record')
 AND has_function_privilege('syn443_identity_publisher',p.oid,'EXECUTE')),
 EXISTS(SELECT 1 FROM (VALUES('syn443_control_api'),('syn443_identity_api'),('syn443_identity_publisher'),('syn443_source_worker')) roles(name)
 CROSS JOIN pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public' AND p.proname LIKE 'managed_local_trial_config_%'
 AND has_function_privilege(roles.name,p.oid,'EXECUTE') AND NOT(roles.name='syn443_identity_publisher'
 AND p.proname IN('managed_local_trial_config_retain','managed_local_trial_config_load','managed_local_trial_config_record')))
 OR EXISTS(SELECT 1 FROM (VALUES('syn443_control_api'),('syn443_identity_api'),('syn443_identity_publisher'),('syn443_source_worker')) roles(name)
 CROSS JOIN (VALUES('retentions'),('approvals'),('incarnations')) part(name)
 WHERE has_table_privilege(roles.name,'public.managed_local_trial_config_'||part.name,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
 OR has_any_column_privilege(roles.name,'public.managed_local_trial_config_'||part.name,'SELECT,INSERT,UPDATE,REFERENCES')
 OR has_sequence_privilege(roles.name,'public.managed_local_trial_config_incarnation_sequence','USAGE,SELECT,UPDATE'))`).Scan(&entries, &widened); err != nil || entries != 3 || widened {
		t.Fatal("owner grant boundary", err)
	}
	// Run the separate optional upgrade through the real owner entry point.
	if err = runArguments([]string{"upgrade-local-trial-projection", "--enable"}, nil, nil); err == nil {
		t.Fatal("owner upgrade accepted extra arguments")
	}
	lateProjection := append(deviceprovisioning.LocalTrialProjectionOwnerDefinitions(), `SELECT syn443_synthetic_missing_trial_upgrade_tail()`)
	if err = upgradeControlPlaneDefinitions(t.Context(), db, lateProjection); !errors.As(err, &pg) || pg.Code != "42883" {
		t.Fatal("late projection rollback fixture", err)
	}
	checkProjection := func(installed bool) {
		t.Helper()
		var table, fn bool
		var incarnation int64
		err := db.QueryRow(`SELECT to_regclass('public.managed_local_trial_approval_projections') IS NOT NULL,
 to_regprocedure('public.managed_local_trial_project(bytea,text,text,text,text,bigint,boolean,bigint)') IS NOT NULL,
 (SELECT incarnation FROM managed_local_trial_config_incarnations WHERE actor='fixture-trial-actor')`).Scan(&table, &fn, &incarnation)
		if err != nil || table != installed || fn != installed || incarnation != original {
			t.Fatal("optional projection installation or existing incarnation changed", err)
		}
		check(true)
	}
	checkProjection(false)
	for range 2 {
		if err = project(); err != nil {
			t.Fatal("explicit projection upgrade", err)
		}
		checkProjection(true)
	}
}
