package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

type syntheticTrialOwnerVerifier struct{ sequence int }

func (*syntheticTrialOwnerVerifier) Verify(context.Context, string, time.Time) (identity.Principal, error) {
	return identity.Principal{}, identity.ErrInvalid
}

func trialOwnerInstallationForTest(t *testing.T) (LocalTrialOwnerInputs, *ecdsa.PrivateKey, *ecdsa.PrivateKey) {
	t.Helper()
	db := new(sql.DB)
	store, err := enrollment.NewStore(db, bytes.Repeat([]byte{92}, 32))
	if err != nil {
		t.Fatal(err)
	}
	sources, err := catalog.NewStore(db, bytes.Repeat([]byte{36}, 32))
	if err != nil {
		t.Fatal(err)
	}
	clock := trialClockPolicyForTest(1, 30000, 10000)
	config, policy := trialOwnerKey(t), trialOwnerKey(t)
	return LocalTrialOwnerInputs{
		Store: store, Sources: sources,
		Origin: "https://control.example.invalid", AssuranceACR: "mfa",
		Verifier: catalog.VerifierGroup{&syntheticTrialOwnerVerifier{1}, &syntheticTrialOwnerVerifier{2}},
		Epoch:    func(context.Context) (int64, error) { t.Fatal("unexpected head read"); return 0, enrollment.ErrDenied },
		Baseline: &LocalTrialBaselineClient{endpoint: "https://baseline.example.invalid", client: &http.Client{}},
		Scope: LocalTrialConfigScope{ServiceAuthority: identity.Hash([]byte("owner installation")), ClockPolicyHash: clock.hash,
			ClockVersion: clock.version, TrialMs: clock.trialMs, ReserveMs: clock.reserveMs},
		AdmissionRoots: map[string]*ecdsa.PublicKey{"management": &trialOwnerKey(t).PublicKey},
		ConfigRoots:    map[string]*ecdsa.PublicKey{"trial-config": &config.PublicKey},
		PolicyRoots:    map[string]*ecdsa.PublicKey{"trial-policy": &policy.PublicKey},
	}, config, policy
}

func TestLocalTrialOwnerFactoriesRejectIncompleteOrReboundInstallation(t *testing.T) {
	var missing *syntheticTrialOwnerVerifier
	for i, mutate := range []func(*LocalTrialOwnerInputs){
		func(in *LocalTrialOwnerInputs) { in.Store = nil },
		func(in *LocalTrialOwnerInputs) { in.Store = &enrollment.Store{DB: in.Store.DB} },
		func(in *LocalTrialOwnerInputs) { in.Sources = nil },
		func(in *LocalTrialOwnerInputs) { in.Sources.DB = new(sql.DB) },
		func(in *LocalTrialOwnerInputs) { in.Sources = &catalog.Store{DB: in.Store.DB} },
		func(in *LocalTrialOwnerInputs) { in.Epoch = nil },
		func(in *LocalTrialOwnerInputs) { in.Baseline = nil },
		func(in *LocalTrialOwnerInputs) { in.Baseline.endpoint = "" },
		func(in *LocalTrialOwnerInputs) { in.Baseline.client = nil },
		func(in *LocalTrialOwnerInputs) { in.Origin = "http://control.example.invalid" },
		func(in *LocalTrialOwnerInputs) { in.Origin += "#" },
		func(in *LocalTrialOwnerInputs) { in.AssuranceACR = "" },
		func(in *LocalTrialOwnerInputs) { in.AssuranceACR = "mfa\n" },
		func(in *LocalTrialOwnerInputs) { in.Verifier = nil },
		func(in *LocalTrialOwnerInputs) { in.Verifier = missing },
		func(in *LocalTrialOwnerInputs) { in.Verifier = catalog.VerifierGroup{} },
		func(in *LocalTrialOwnerInputs) { in.Verifier = catalog.VerifierGroup{nil} },
		func(in *LocalTrialOwnerInputs) { in.Verifier = catalog.VerifierGroup{catalog.VerifierGroup{}} },
		func(in *LocalTrialOwnerInputs) { in.Scope.AdmissionID = identity.Hash([]byte("proposed at startup")) },
		func(in *LocalTrialOwnerInputs) { in.Scope.ReserveMs++ },
		func(in *LocalTrialOwnerInputs) { in.AdmissionRoots = nil },
		func(in *LocalTrialOwnerInputs) { in.ConfigRoots = nil },
		func(in *LocalTrialOwnerInputs) { in.PolicyRoots = nil },
		func(in *LocalTrialOwnerInputs) { in.AdmissionRoots["management"] = in.ConfigRoots["trial-config"] },
		func(in *LocalTrialOwnerInputs) { in.AdmissionRoots["management"] = in.PolicyRoots["trial-policy"] },
		func(in *LocalTrialOwnerInputs) { in.PolicyRoots["different-name"] = in.ConfigRoots["trial-config"] },
	} {
		in, c, p := trialOwnerInstallationForTest(t)
		mutate(&in)
		if o, err := pinTrialOwner(in); o != nil || err != enrollment.ErrDenied {
			t.Fatalf("invalid input %d", i)
		}
		if open, err := NewLocalTrialConfigSignerFactory(t.Context(), in, "trial-config", c); open != nil || err != enrollment.ErrDenied {
			t.Fatalf("CONFIG accepted input %d", i)
		}
		if open, err := NewLocalTrialPolicyIssuerFactory(t.Context(), in, "trial-policy", p); open != nil || err != enrollment.ErrDenied {
			t.Fatalf("POLICY accepted input %d", i)
		}
	}
}

func TestLocalTrialOwnerFactoriesRefuseCrossRoleKeysBeforeStorage(t *testing.T) {
	in, c, p := trialOwnerInstallationForTest(t)
	if _, err := pinTrialOwner(in); err != nil {
		t.Fatal("missing valid installation", err)
	}
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	for _, ctx := range []context.Context{nil, stopped} {
		if o, e := NewLocalTrialConfigSignerFactory(ctx, in, "trial-config", c); e != enrollment.ErrDenied || o != nil {
			t.Fatal("CONFIG started without a live context")
		}
		if o, e := NewLocalTrialPolicyIssuerFactory(ctx, in, "trial-policy", p); e != enrollment.ErrDenied || o != nil {
			t.Fatal("POLICY started without a live context")
		}
	}
	for _, k := range []*ecdsa.PrivateKey{nil, p, trialOwnerKey(t)} {
		if o, e := NewLocalTrialConfigSignerFactory(t.Context(), in, "trial-config", k); e != enrollment.ErrDenied || o != nil {
			t.Fatal("CONFIG accepted a foreign key")
		}
	}
	for _, k := range []*ecdsa.PrivateKey{nil, c, trialOwnerKey(t)} {
		if o, e := NewLocalTrialPolicyIssuerFactory(t.Context(), in, "trial-policy", k); e != enrollment.ErrDenied || o != nil {
			t.Fatal("POLICY accepted a foreign key")
		}
	}
}

func TestLocalTrialOwnerFactoryPinsAdaptersAndRejectsLateSubstitution(t *testing.T) {
	for i, alter := range []func(*LocalTrialOwnerInputs){
		func(in *LocalTrialOwnerInputs) { in.Store.DB = new(sql.DB) },
		func(in *LocalTrialOwnerInputs) { in.Sources.DB = new(sql.DB) },
		func(in *LocalTrialOwnerInputs) { in.Baseline.client = &http.Client{} },
		func(in *LocalTrialOwnerInputs) { in.Baseline.endpoint += "?different" },
		func(in *LocalTrialOwnerInputs) {
			in.Verifier.(catalog.VerifierGroup)[1] = &syntheticTrialOwnerVerifier{2}
		},
	} {
		in, _, _ := trialOwnerInstallationForTest(t)
		o, err := pinTrialOwner(in)
		if err != nil || !o.current() || o.Store == in.Store || o.Sources == in.Sources || o.Baseline == in.Baseline ||
			o.AdmissionRoots["management"].X == in.AdmissionRoots["management"].X ||
			o.ConfigRoots["trial-config"].X == in.ConfigRoots["trial-config"].X ||
			o.PolicyRoots["trial-policy"].X == in.PolicyRoots["trial-policy"].X {
			t.Fatal("installation retained a mutable adapter")
		}
		alter(&in)
		if o.current() {
			t.Fatalf("adapter change %d ignored", i)
		}
		if v, e := o.authority(t.Context(), identity.Hash([]byte("admission"))); v != nil || e != enrollment.ErrDenied {
			t.Fatal("stale adapter reached authority")
		}
	}
}

func TestLocalTrialOwnerFactoryRejectsUnboundRequestAndRedactsInputs(t *testing.T) {
	in, _, _ := trialOwnerInstallationForTest(t)
	in.Verifier = &syntheticTrialOwnerVerifier{3}
	o, err := pinTrialOwner(in)
	if err != nil || !o.current() {
		t.Fatal("single verifier")
	}
	for _, id := range []string{"", in.Scope.ServiceAuthority[:42], in.Scope.ServiceAuthority[:42] + "!"} {
		if v, e := o.authority(t.Context(), id); v != nil || e != enrollment.ErrDenied {
			t.Fatal("malformed admission reached storage")
		}
	}
	data, err := json.Marshal(in)
	if err != nil || string(data) != "{}" || fmt.Sprint(in) != "LocalTrialOwnerInputs([redacted])" ||
		fmt.Sprintf("%#v", in) != in.String() || fmt.Sprint(o) != in.String() {
		t.Fatal("owner diagnostics include installation inputs")
	}
}
