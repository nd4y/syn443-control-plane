//go:build postgres

package main

import (
	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"testing"
)

func TestLocalTrialAdmissionOwnerUpgradeIsAtomicRepeatableAndNarrow(t *testing.T) {
	db, ordinary := newControlPlaneUpgradeFixture(t, "syn443_ci_trial_admission_upgrade")
	upgrade := func() error { return runArguments([]string{"upgrade-local-trial-admission"}, nil, nil) }
	if err := upgrade(); err == nil {
		t.Fatal("unrecognized database installed admission")
	}
	for _, definition := range []string{enrollment.Schema, catalog.Schema, invitation.Schema, deviceprovisioning.ConfigurationSchema} {
		if _, err := db.Exec(definition); err != nil {
			t.Fatal(err)
		}
	}
	if err := ordinary(); err != nil {
		t.Fatal(err)
	}
	defs := deviceprovisioning.LocalTrialAdmissionOwnerDefinitions()
	check := func(want bool) {
		t.Helper()
		var witnesses, proofs, metadata, clocks, profiles, bootstrapWitnesses bool
		if err := db.QueryRow(`SELECT to_regclass('public.managed_local_trial_witnesses') IS NOT NULL,
 to_regclass('public.managed_local_trial_admission_proofs') IS NOT NULL,
 to_regprocedure('public.managed_local_trial_admission_metadata(text,bigint,bigint)') IS NOT NULL,
 to_regclass('public.managed_local_trial_clocks') IS NOT NULL,
 to_regclass('public.managed_local_trial_expected_bootstraps') IS NOT NULL,
 to_regclass('public.managed_local_trial_bootstrap_witnesses') IS NOT NULL`).Scan(&witnesses, &proofs, &metadata, &clocks, &profiles, &bootstrapWitnesses); err != nil ||
			witnesses != want || proofs != want || metadata != want || clocks != want || profiles != want || bootstrapWitnesses != want {
			t.Fatal("owner atomicity", err)
		}
	}
	late := append(defs, `SELECT syn443_synthetic_missing_admission_tail()`)
	if err := upgradeControlPlaneDefinitions(t.Context(), db, late); err == nil {
		t.Fatal("late DDL failure ignored")
	}
	check(false)
	block, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer block.Rollback()
	if _, err = block.Exec(`SELECT pg_advisory_xact_lock(hashtextextended('syn443/control-plane-upgrade/v1',0))`); err != nil {
		t.Fatal(err)
	}
	if err = upgrade(); err == nil || err.Error() != "control plane upgrade already in progress" {
		t.Fatal("owner lock bypass", err)
	}
	if err = block.Rollback(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err = upgrade(); err != nil {
			t.Fatal(err)
		}
		check(true)
	}
	var n int
	if err = db.QueryRow(`SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
 WHERE n.nspname='public' AND ((p.proname IN('managed_local_trial_witness_record','managed_local_trial_witness_fence') AND has_function_privilege('syn443_identity_api',p.oid,'EXECUTE'))
 OR (p.proname IN('managed_local_trial_admission_record','managed_local_trial_admission_record_custodied','managed_local_trial_admission_fence') AND has_function_privilege('syn443_control_api',p.oid,'EXECUTE'))
 OR (p.proname IN('managed_local_trial_admission_proof','managed_local_trial_admission_metadata') AND has_function_privilege('syn443_identity_publisher',p.oid,'EXECUTE')))`).Scan(&n); err != nil || n != 7 {
		t.Fatal("exact fixed grants", err)
	}
	if err = upgradeControlPlaneDefinitions(t.Context(), db, late); err == nil {
		t.Fatal("installed late failure ignored")
	}
	check(true)
}
