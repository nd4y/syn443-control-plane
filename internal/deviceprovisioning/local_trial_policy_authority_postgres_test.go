//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"net/http"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

type authenticatedTrialPolicyFixture struct {
	f         *trialAdmissionFixture
	id        string
	ordinary  string
	source    func(invitation.Verifier) LocalTrialConfigAuthority
	signer    *LocalTrialConfigSigner
	roots     map[string]*ecdsa.PublicKey
	policyKey *ecdsa.PrivateKey
}

// Real v2 witness, signed acknowledged baseline, admin receipt, separate mTLS
// Enrollment verification and actual restricted database connections. No
// fixture authority is used to capture or lock either side of the approval.
func newAuthenticatedTrialPolicyFixture(t *testing.T) *authenticatedTrialPolicyFixture {
	t.Helper()
	ctx := t.Context()
	f := newTrialAdmissionFixtureWithBaseline(t, func(n networkFixture) { seedJoinedTrialBaseline(t, n) })
	ddl := append(LocalTrialConfigBootstrapFenceOwnerDefinitions(), enrollment.RouteDiagnosticActivationReadSchema)
	ddl = append(ddl, LocalTrialProjectionOwnerDefinitions()...)
	ddl = append(ddl, LocalTrialPolicyStoreOwnerDefinitions()...)
	ddl = append(ddl, LocalTrialPolicyClockOwnerDefinitions()...)
	for _, definition := range ddl {
		if _, err := fixtureOwner.ExecContext(ctx, definition); err != nil {
			t.Fatal("install optional trial definitions", err)
		}
	}
	profile, _ := seedTrialBootstrapWitnessProfile(t, f, f.now())
	if err := f.device.InstallLocalTrialBootstrapWitness(ctx, f.epoch); err != nil {
		t.Fatal("install v2 witness", err)
	}
	body := trialBootstrapWitnessBody(t, f, profile)
	f.request.WitnessID = readTrialBootstrapWitnessReply(t, f.deviceCall(t, http.MethodPost, trialWitnessPath, body, f.n.f.phone, true), 2).WitnessID
	id := trialAdmissionView(t, f.call(t)).AdmissionID
	ordinary := joinedTrialOrdinarySnapshot(t, f.n.target.Device)
	baseline, err := enrollment.NewStoredLocalTrialBaselineVerifier(ctx, f.n.deviceStore, f.epoch,
		func(context.Context) (time.Time, error) { return f.now(), nil }, f.device.Roots)
	if err != nil {
		t.Fatal("open Enrollment verifier", err)
	}
	pki := newRouteActivationPKI(t)
	endpoint := serveLocalTrialBaseline(t, pki, f.now(), baseline)
	client, err := NewLocalTrialBaselineClient(endpoint, pki.roots, pki.client, pki.serverPin)
	if err != nil {
		t.Fatal("pin Enrollment verifier", err)
	}
	clock := trialClockPolicyForTest(1, 30000, 10000)
	scope := LocalTrialConfigScope{AdmissionID: id, ServiceAuthority: profile["serviceAuthority"].(string),
		ClockPolicyHash: clock.hash, ClockVersion: clock.version, TrialMs: clock.trialMs, ReserveMs: clock.reserveMs}
	store, err := enrollment.NewStore(fixtureSigner, bytes.Repeat([]byte{91}, 32))
	if err != nil {
		t.Fatal("restricted authentication owner", err)
	}
	source := func(verifier invitation.Verifier) LocalTrialConfigAuthority {
		auth, err := NewAuthenticatedLocalTrialConfigAuthority(ctx, store, verifier, f.epoch,
			f.control.Origin, f.control.AssuranceACR, f.configRoots, client, scope)
		if err != nil {
			t.Fatal("authenticated authority", err)
		}
		return auth
	}
	retention, err := NewSQLLocalTrialConfigRetention(ctx, fixtureSigner)
	if err != nil {
		t.Fatal("CONFIG retention", err)
	}
	approver, err := NewLocalTrialConfigApprover(ctx, store, f.n.authority.Sources, f.control.Origin, f.configRoots, source(f.control.Verifier), retention)
	if err != nil {
		t.Fatal("CONFIG approval", err)
	}
	key := trialOwnerKey(t)
	roots := map[string]*ecdsa.PublicKey{"joined-config": &key.PublicKey}
	signer, err := NewProjectedLocalTrialConfigSigner(ctx, approver, "joined-config", key, roots)
	if err != nil {
		t.Fatal("CONFIG signer", err)
	}
	return &authenticatedTrialPolicyFixture{f, id, ordinary, source, signer, roots, trialOwnerKey(t)}
}

func (x *authenticatedTrialPolicyFixture) approve(t *testing.T) LocalTrialSignedApproval {
	t.Helper()
	first, err := x.signer.Approve(t.Context(), x.id, x.f.now())
	if err != nil || first.Compact == "" {
		t.Fatal("authenticated CONFIG projection", err)
	}
	return first
}

func (x *authenticatedTrialPolicyFixture) issuer(t *testing.T, verifier invitation.Verifier) (*LocalTrialPolicyIssuer, LocalTrialPolicyReadAuthority) {
	t.Helper()
	auth, err := NewAuthenticatedLocalTrialPolicyAuthority(x.source(verifier), x.f.n.authority.Sources)
	if err != nil {
		t.Fatal("authenticated POLICY authority", err)
	}
	store, err := NewSQLLocalTrialPolicyStore(t.Context(), fixtureSigner)
	if err != nil {
		t.Fatal("restricted POLICY custody", err)
	}
	reader, err := NewLocalTrialPolicyReader(x.id, auth, store, x.roots)
	if err != nil {
		t.Fatal("POLICY reader", err)
	}
	roots := map[string]*ecdsa.PublicKey{"joined-policy": &x.policyKey.PublicKey}
	owner, err := NewLocalTrialPolicyCustody(reader, roots)
	if err != nil {
		t.Fatal("POLICY custody", err)
	}
	issuer, err := NewLocalTrialPolicyIssuer(owner, "joined-policy", x.policyKey, reader.roots, roots)
	if err != nil {
		t.Fatal("POLICY issuer", err)
	}
	return issuer, auth
}

func (x *authenticatedTrialPolicyFixture) check(t *testing.T, clocks, approvals, permits int) {
	t.Helper()
	var c, p, a int
	err := fixtureOwner.QueryRow(`SELECT (SELECT count(*) FROM managed_local_trial_clocks WHERE admission_id=$1),
 (SELECT count(*) FROM managed_local_trial_policy_permits WHERE id=$1),
 (SELECT count(*) FROM catalog_audit WHERE request_id=$1 AND action='configuration.local-trial.issue' AND service_actor=current_user)`, x.id).Scan(&c, &p, &a)
	if err != nil || c != clocks || p != permits || a != permits {
		t.Fatal("clock or permit custody changed", c, p, a, err)
	}
	checkTrialProjectionCounts(t, approvals)
	if joinedTrialOrdinarySnapshot(t, x.f.n.target.Device) != x.ordinary {
		t.Fatal("local trial changed ordinary publication or activation")
	}
}

func (x *authenticatedTrialPolicyFixture) reject(t *testing.T, issuer *LocalTrialPolicyIssuer) {
	t.Helper()
	if got, err := issuer.Issue(t.Context(), x.id, x.f.now()); err == nil || got != "" {
		t.Fatal("released a stale POLICY permit")
	}
}

func TestLocalTrialPolicyAuthorityIssuesFromAuthenticatedV2AndReplaysCold(t *testing.T) {
	x := newAuthenticatedTrialPolicyFixture(t)
	signed := x.approve(t)
	x.check(t, 1, 1, 0)
	x.signer.key.D.SetInt64(0)
	// Remove the existing CONFIG-only operation from this disposable login.
	// No POLICY capture, preview read, first issue or cold replay may need it.
	if _, err := fixtureOwner.Exec(`REVOKE EXECUTE ON FUNCTION public.managed_local_trial_clock_first(bytea,bytea,text,bigint,bigint) FROM syn443_identity_publisher`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := fixtureOwner.Exec(`GRANT EXECUTE ON FUNCTION public.managed_local_trial_clock_first(bytea,bytea,text,bigint,bigint) TO syn443_identity_publisher`); err != nil {
			t.Error(err)
		}
	})
	var canCreate bool
	if err := fixtureSigner.QueryRow(`SELECT has_function_privilege(current_user,'public.managed_local_trial_clock_first(bytea,bytea,text,bigint,bigint)','EXECUTE')`).Scan(&canCreate); err != nil || canCreate {
		t.Fatal("CONFIG clock write still enabled", err)
	}
	calls := 0
	verifier := reconnectConfigVerifierFunc(func(ctx context.Context, token string, at time.Time) (identity.Principal, error) {
		calls++
		return x.f.control.Verifier.Verify(ctx, token, at)
	})
	issuer, _ := x.issuer(t, verifier)
	first, err := issuer.Issue(t.Context(), x.id, x.f.now())
	if err != nil || first == "" || first == signed.Compact || calls < 3 {
		t.Fatal("first authenticated POLICY issuance", err, calls)
	}
	x.check(t, 1, 1, 1)
	before := calls
	cold, _ := x.issuer(t, verifier)
	cold.key.D.SetInt64(0)
	again, err := cold.Issue(t.Context(), x.id, x.f.now())
	if err != nil || again != first || calls < before+2 {
		t.Fatal("cold replay must reauthenticate without signing", err)
	}
	snapshot, err := cold.owner.Current(t.Context(), x.id, x.f.now())
	if err != nil || snapshot.Trial != signed.Trial || snapshot.Approval.Compact != signed.Compact || snapshot.Permit.Compact != first {
		t.Fatal("unexpected first signature chain", err)
	}
	x.check(t, 1, 1, 1)
}

func TestLocalTrialPolicyAuthorityNeverCreatesOrRepairsClock(t *testing.T) {
	x := newAuthenticatedTrialPolicyFixture(t)
	issuer, auth := x.issuer(t, x.f.control.Verifier)
	if _, err := auth.CapturePolicyAdmission(t.Context(), x.id, x.f.now()); err != nil {
		t.Fatal("authenticate before first clock", err)
	}
	x.reject(t, issuer)
	x.check(t, 0, 0, 0)
	x.approve(t)
	if _, err := issuer.Issue(t.Context(), x.id, x.f.now()); err != nil {
		t.Fatal("first issue after CONFIG clock", err)
	}
	x.check(t, 1, 1, 1)
	if _, err := fixtureOwner.Exec(`DELETE FROM managed_local_trial_clocks WHERE admission_id=$1`, x.id); err != nil {
		t.Fatal(err)
	}
	x.reject(t, issuer)
	cold, _ := x.issuer(t, x.f.control.Verifier)
	x.reject(t, cold)
	x.check(t, 0, 1, 1)
}

func TestLocalTrialPolicyAuthorityRechecksHolderAfterCapture(t *testing.T) {
	for _, name := range []string{"bootstrap", "grant", "epoch-after-lock", "ciphertext"} {
		t.Run(name, func(t *testing.T) {
			x := newAuthenticatedTrialPolicyFixture(t)
			x.approve(t)
			_, auth := x.issuer(t, x.f.control.Verifier)
			a, err := auth.CapturePolicyAdmission(t.Context(), x.id, x.f.now())
			if err != nil {
				t.Fatal("authority capture", err)
			}
			check := func() error {
				tx, err := fixtureSigner.BeginTx(t.Context(), nil)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback()
				return auth.LockPolicyAdmission(t.Context(), tx, a, x.f.now())
			}
			if err := check(); err != nil {
				t.Fatal("original authority and clock must pass", err)
			}
			reads := 0
			switch name {
			case "bootstrap":
				replaceJoinedTrialRegistry(t, a.Binding.OwnDevice)
			case "grant":
				_, err = fixtureOwner.Exec(`UPDATE catalog_acl SET expires=expires+1 WHERE actor=$1 AND action=$2 AND target_kind='device' AND target_id=$3`, a.Actor, localtrial.Action, a.Binding.OwnDevice)
			case "epoch-after-lock":
				auth.(*authenticatedTrialPolicyAuthority).head = func(context.Context) (int64, error) {
					reads++
					if reads == 1 {
						return a.Binding.SecurityEpoch, nil
					}
					return a.Binding.SecurityEpoch + 1, nil
				}
			case "ciphertext":
				_, err = fixtureOwner.Exec(`UPDATE identity_devices SET publication=set_byte(publication,0,get_byte(publication,0)#1) WHERE id=$1`, a.Binding.OwnDevice)
				x.ordinary = joinedTrialOrdinarySnapshot(t, a.Binding.OwnDevice)
			}
			if err != nil || check() == nil || name == "epoch-after-lock" && reads != 2 {
				t.Fatal("withdrawal did not fence captured authority", err)
			}
			x.check(t, 1, 1, 0)
		})
	}
}

func TestLocalTrialPolicyAuthorityRejectsLostProofOrStaleBaseline(t *testing.T) {
	for _, name := range []string{"proof", "oidc", "baseline"} {
		t.Run(name, func(t *testing.T) {
			x := newAuthenticatedTrialPolicyFixture(t)
			x.approve(t)
			deny := false
			issuer, auth := x.issuer(t, reconnectConfigVerifierFunc(func(ctx context.Context, token string, at time.Time) (identity.Principal, error) {
				if deny {
					return identity.Principal{}, enrollment.ErrDenied
				}
				return x.f.control.Verifier.Verify(ctx, token, at)
			}))
			if _, err := issuer.Issue(t.Context(), x.id, x.f.now()); err != nil {
				t.Fatal("initial authenticated issuance", err)
			}
			var err error
			switch name {
			case "proof":
				_, err = fixtureOwner.Exec(`DELETE FROM managed_local_trial_admission_proofs WHERE admission_id=$1`, x.id)
			case "oidc":
				deny = true
			case "baseline":
				_, err = fixtureOwner.Exec(`UPDATE identity_devices SET publication=set_byte(publication,0,get_byte(publication,0)#1) WHERE id=$1`, x.f.n.target.Device)
				x.ordinary = joinedTrialOrdinarySnapshot(t, x.f.n.target.Device)
			}
			if err != nil {
				t.Fatal(err)
			}
			if got, err := auth.CapturePolicyAdmission(t.Context(), x.id, x.f.now()); err == nil || got != (LocalTrialConfigAdmission{}) {
				t.Fatal("a pinned snapshot replaced fresh authentication")
			}
			x.reject(t, issuer)
			x.check(t, 1, 1, 1)
		})
	}
}
