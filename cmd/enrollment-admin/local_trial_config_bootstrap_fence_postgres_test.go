//go:build postgres

package main

import (
	"errors"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
)

func TestLocalTrialConfigBootstrapFenceOwnerUpgradeIsExplicitAndNarrow(t *testing.T) {
	db, ordinary := newControlPlaneUpgradeFixture(t, "syn443_ci_trial_bootstrap_cfg")
	upgrade := func() error { return runArguments([]string{"upgrade-local-trial-config-bootstrap-fence"}, nil, nil) }
	if err := runArguments([]string{"upgrade-local-trial-config-bootstrap-fence", "--enable"}, nil, nil); !errors.Is(err, identity.ErrInvalid) {
		t.Fatal("accepted an implicit enable flag", err)
	}
	for _, definition := range []string{enrollment.Schema, catalog.Schema, invitation.Schema, deviceprovisioning.ConfigurationSchema} {
		if _, err := db.Exec(definition); err != nil {
			t.Fatal(err)
		}
	}
	if err := ordinary(); err != nil {
		t.Fatal(err)
	}
	const signature = "public.managed_local_trial_config_bootstrap_fence(text,text,text,text,text,text,bigint,bigint,bigint,bigint)"
	check := func(want bool) {
		t.Helper()
		var installed bool
		if err := db.QueryRow(`SELECT to_regprocedure($1) IS NOT NULL`, signature).Scan(&installed); err != nil || installed != want {
			t.Fatal("unexpected CONFIG fence installation", err)
		}
	}
	check(false)
	if err := upgrade(); err == nil {
		t.Fatal("installed fence without the v2 witness registry")
	}
	check(false)
	if err := runArguments([]string{"upgrade-local-trial-admission"}, nil, nil); err != nil {
		t.Fatal(err)
	}
	check(false)
	defs := deviceprovisioning.LocalTrialConfigBootstrapFenceOwnerDefinitions()
	if err := upgradeControlPlaneDefinitions(t.Context(), db, append(defs, `SELECT syn443_synthetic_missing_bootstrap_config_tail()`)); err == nil {
		t.Fatal("late DDL failure was ignored")
	}
	check(false)
	for range 2 {
		if err := upgrade(); err != nil {
			t.Fatal(err)
		}
		check(true)
	}
	var publisher, foreign, raw bool
	err := db.QueryRow(`SELECT has_function_privilege('syn443_identity_publisher',$1,'EXECUTE'),
 EXISTS(SELECT 1 FROM (VALUES('syn443_identity_api'),('syn443_control_api'),('syn443_source_worker')) r(name)
  WHERE has_function_privilege(r.name::name,$1,'EXECUTE')),
 EXISTS(SELECT 1 FROM (VALUES('managed_local_trial_expected_bootstraps'),('managed_local_trial_bootstrap_witnesses')) t(name)
  WHERE has_any_column_privilege('syn443_identity_publisher','public.'||t.name,'SELECT'))`, signature).Scan(&publisher, &foreign, &raw)
	if err != nil || !publisher || foreign || raw {
		t.Fatal("CONFIG fence expanded the runtime grants", err)
	}
}
