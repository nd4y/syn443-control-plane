//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"database/sql"
	"errors"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
)

func TestSupportReconnectWorkerStartupRequiresExactRoleAndFunctions(t *testing.T) {
	f := newReconnectPolicyFixture(t)
	worker := &ConfigurationWorker{publisher: f.publisher}
	if worker.SupportReconnectApprovalEnabled() || worker.InstallSupportReconnectApproval(nil, nil) != nil ||
		!errors.Is(worker.RunSupportReconnectApprovalOnce(t.Context(), f.at), enrollment.ErrDenied) {
		t.Fatal("unset config performed runtime work")
	}
	if err := worker.InstallSupportReconnectApproval(t.Context(), f.head); err != nil || !worker.SupportReconnectApprovalEnabled() {
		t.Fatal("correct restricted CONFIG could not complete startup", err)
	}
	if err := f.worker.CheckRuntime(t.Context()); err != nil {
		t.Fatal("correct restricted POLICY could not complete startup", err)
	}
	for _, db := range []*sql.DB{fixtureOwner, fixtureControl} {
		store, err := enrollment.NewStore(db, bytes.Repeat([]byte{91}, 32))
		if err != nil {
			t.Fatal(err)
		}
		publisher := *f.publisher
		publisher.Store = store
		foreign := &ConfigurationWorker{publisher: &publisher}
		policy := *f.worker
		policy.store = store
		if err := foreign.InstallSupportReconnectApproval(t.Context(), f.head); !errors.Is(err, enrollment.ErrDenied) ||
			foreign.SupportReconnectApprovalEnabled() || !errors.Is(policy.CheckRuntime(t.Context()), enrollment.ErrDenied) {
			t.Fatal("foreign or owner connection completed restricted startup")
		}
	}
	const configPrune = "public.managed_support_reconnect_config_prune(bigint)"
	const policyCandidate = "public.managed_support_reconnect_policy_candidate(bigint,bigint)"
	for _, signature := range []string{configPrune, policyCandidate} {
		t.Run(signature, func(t *testing.T) {
			if _, err := fixtureOwner.Exec("REVOKE EXECUTE ON FUNCTION " + signature + " FROM syn443_identity_publisher"); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := fixtureOwner.Exec("GRANT EXECUTE ON FUNCTION " + signature + " TO syn443_identity_publisher"); err != nil {
					t.Error(err)
				}
			})
			fresh := &ConfigurationWorker{publisher: f.publisher}
			var err error
			if signature == configPrune {
				err = fresh.InstallSupportReconnectApproval(t.Context(), f.head)
			} else {
				err = f.worker.CheckRuntime(t.Context())
			}
			if !errors.Is(err, enrollment.ErrDenied) || fresh.SupportReconnectApprovalEnabled() {
				t.Fatal("missing exact function EXECUTE did not block startup")
			}
		})
	}
}
