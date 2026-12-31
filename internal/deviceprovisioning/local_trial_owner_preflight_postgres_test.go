//go:build postgres

package deviceprovisioning

import (
	"context"
	"database/sql"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
)

func installTrialPublisherFixture(t *testing.T) {
	t.Helper()
	for _, ddl := range LocalTrialAdmissionOwnerDefinitions() {
		if _, err := fixtureOwner.ExecContext(t.Context(), ddl); err != nil {
			t.Fatal("install trial admission definitions", err)
		}
	}
	installTrialPolicyDefinitions(t)
	checkTrialPublisherStages(t, "installed", true, true)
}

func checkTrialPublisherStages(t *testing.T, reason string, config, policy bool) {
	t.Helper()
	for _, stage := range []struct {
		name  string
		ready bool
	}{{"config", config}, {"policy", policy}, {"reader", policy}} {
		err := LocalTrialPublisherPreflight(t.Context(), fixtureSigner, stage.name)
		if (stage.ready && err != nil) || (!stage.ready && err != enrollment.ErrDenied) {
			t.Fatalf("%s: unexpected %s preflight, want ready=%t", reason, stage.name, stage.ready)
		}
	}
}

// The detached publisher pool must observe a committed ACL change. Restore it
// before trying the next independent case, including on t.Fatal.
func withTrialPublisherACL(t *testing.T, change, restore string, check func()) {
	t.Helper()
	if _, err := fixtureOwner.ExecContext(t.Context(), change); err != nil {
		t.Fatal("change isolated trial privileges", err)
	}
	defer func() {
		if _, err := fixtureOwner.Exec(restore); err != nil {
			t.Fatal("restore isolated trial privileges", err)
		}
	}()
	check()
}

func TestLocalTrialPublisherPreflightRequiresRealPublisher(t *testing.T) {
	installTrialPublisherFixture(t)
	for _, role := range []string{"config", "policy", "reader"} {
		for _, db := range []*sql.DB{nil, fixtureOwner, fixtureControl, fixtureDevice, fixtureSourceWorker, fixtureOverlayWorker} {
			if err := LocalTrialPublisherPreflight(t.Context(), db, role); err != enrollment.ErrDenied {
				t.Fatal("accepted a missing or foreign pool", role)
			}
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := LocalTrialPublisherPreflight(ctx, fixtureSigner, role); err != enrollment.ErrDenied {
			t.Fatal("accepted canceled context", role)
		}
	}
	for _, role := range []string{"", "publisher", "Config", "POLICY", "reader ", "config\x00"} {
		if err := LocalTrialPublisherPreflight(t.Context(), fixtureSigner, role); err != enrollment.ErrDenied {
			t.Fatal("accepted unknown stage")
		}
	}
}

func TestLocalTrialPublisherPreflightVerifiesStageGrants(t *testing.T) {
	installTrialPublisherFixture(t)
	for _, tc := range []struct {
		signature      string
		config, policy bool // remaining availability after revocation
	}{
		{"admission_proof(text,bigint,bigint)", false, false},
		{"admission_metadata(text,bigint,bigint)", false, false},
		{"config_bootstrap_fence(text,text,text,text,text,text,bigint,bigint,bigint,bigint)", false, false},
		{"clock_first(bytea,bytea,text,bigint,bigint)", false, true},
		{"config_retain(bytea,bytea,bigint)", false, true},
		{"config_load(bytea,bigint)", false, true},
		{"config_record(bytea,text,text,bigint)", false, true},
		{"project(bytea,text,text,text,text,bigint,boolean,bigint)", false, true},
		{"policy_clock(text,bigint,bigint,text,text,bigint)", true, false},
		{"policy_projection(bytea,bigint)", true, false},
		{"policy_permit(bytea,bigint,text,text)", true, false},
	} {
		fn := "EXECUTE ON FUNCTION public.managed_local_trial_" + tc.signature
		withTrialPublisherACL(t, "REVOKE "+fn+" FROM syn443_identity_publisher",
			"GRANT "+fn+" TO syn443_identity_publisher", func() {
				checkTrialPublisherStages(t, tc.signature, tc.config, tc.policy)
			})
	}
	checkTrialPublisherStages(t, "restored grants", true, true)
}

func TestLocalTrialPublisherPreflightRejectsPublicAndForeignExecution(t *testing.T) {
	installTrialPublisherFixture(t)
	const fn = "EXECUTE ON FUNCTION public.managed_local_trial_admission_proof(text,bigint,bigint)"
	withTrialPublisherACL(t, "GRANT "+fn+" TO PUBLIC", "REVOKE "+fn+" FROM PUBLIC", func() {
		checkTrialPublisherStages(t, "broadened to PUBLIC", false, false)
		withTrialPublisherACL(t, "REVOKE "+fn+" FROM syn443_identity_publisher", "GRANT "+fn+" TO syn443_identity_publisher", func() {
			var effective bool
			if err := fixtureSigner.QueryRowContext(t.Context(), `SELECT has_function_privilege(current_user,
    'public.managed_local_trial_admission_proof(text,bigint,bigint)','EXECUTE')`).Scan(&effective); err != nil || !effective {
				t.Fatal("fixture did not expose effective PUBLIC execution")
			}
			checkTrialPublisherStages(t, "PUBLIC alone", false, false)
		})
	})
	withTrialPublisherACL(t, "GRANT "+fn+" TO syn443_control_api", "REVOKE "+fn+" FROM syn443_control_api", func() {
		checkTrialPublisherStages(t, "foreign grantee", false, false)
	})
	withTrialPublisherACL(t, "GRANT "+fn+" TO syn443_identity_publisher WITH GRANT OPTION",
		"REVOKE GRANT OPTION FOR "+fn+" FROM syn443_identity_publisher", func() {
			checkTrialPublisherStages(t, "delegable privilege", false, false)
		})
	checkTrialPublisherStages(t, "restored ACL", true, true)
}

func TestLocalTrialPublisherPreflightRejectsDirectStorageAccess(t *testing.T) {
	installTrialPublisherFixture(t)
	for _, grant := range []string{
		"SELECT (sealed) ON public.managed_local_trial_admission_proofs",
		"UPDATE ON public.managed_local_trial_clocks",
		"SELECT ON public.managed_local_trial_bootstrap_witnesses",
		"SELECT ON public.managed_local_trial_config_approvals",
		"USAGE ON SEQUENCE public.managed_local_trial_config_incarnation_sequence",
		"EXECUTE ON FUNCTION public.managed_local_trial_config_lock(bytea,bigint)",
	} {
		withTrialPublisherACL(t, "GRANT "+grant+" TO syn443_identity_publisher",
			"REVOKE "+grant+" FROM syn443_identity_publisher", func() {
				checkTrialPublisherStages(t, grant, false, false)
			})
	}
	checkTrialPublisherStages(t, "restricted storage", true, true)
}
