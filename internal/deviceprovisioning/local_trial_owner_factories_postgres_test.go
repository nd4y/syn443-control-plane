//go:build postgres

package deviceprovisioning

import (
	"context"
	"crypto/ecdsa"
	"database/sql"
	"maps"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

// The installation supplies the restricted publisher ports and the pinned
// Enrollment verifier. Only a later, committed request supplies the locator.
func trialOwnerFactoryInputs(x *authenticatedTrialPolicyFixture) LocalTrialOwnerInputs {
	ports := trialReaderInputsFor(x)
	store, sources, client := *ports.publisher, *ports.sources, *ports.client
	return LocalTrialOwnerInputs{
		Store: &store, Sources: &sources, Verifier: x.f.control.Verifier, Epoch: x.f.epoch,
		Baseline: &client, Origin: x.f.control.Origin, AssuranceACR: x.f.control.AssuranceACR,
		Scope: ports.scope, AdmissionRoots: x.f.configRoots, ConfigRoots: ports.config, PolicyRoots: ports.policy,
	}
}

type trialFixtureFactories struct {
	config LocalTrialConfigSignerFactory
	policy LocalTrialPolicyIssuerFactory
}

func trialFactoriesFor(t *testing.T, x *authenticatedTrialPolicyFixture, in LocalTrialOwnerInputs) trialFixtureFactories {
	t.Helper()
	config, err := NewLocalTrialConfigSignerFactory(t.Context(), in, "joined-config", x.signer.key)
	if err != nil || config == nil {
		t.Fatal("bind publisher CONFIG factory", err)
	}
	policy, err := NewLocalTrialPolicyIssuerFactory(t.Context(), in, "joined-policy", x.policyKey)
	if err != nil || policy == nil {
		t.Fatal("bind publisher POLICY factory", err)
	}
	return trialFixtureFactories{config, policy}
}

func trialOwnerFactoryStages(t *testing.T, x *authenticatedTrialPolicyFixture) (LocalTrialPreparationStage, LocalTrialPreparationStage) {
	t.Helper()
	open := trialFactoriesFor(t, x, trialOwnerFactoryInputs(x))
	config, err := NewLocalTrialConfigPreparation(open.config)
	if err != nil {
		t.Fatal("bind CONFIG factory to its preparation stage", err)
	}
	policy, err := NewLocalTrialPolicyPreparation(open.policy)
	if err != nil {
		t.Fatal("bind POLICY factory to its preparation stage", err)
	}
	return config, policy
}

func (open trialFixtureFactories) owners(t *testing.T, id string) (*LocalTrialConfigSigner, *LocalTrialPolicyIssuer) {
	t.Helper()
	signer, err := open.config(t.Context(), id)
	if err != nil || signer == nil || !signer.project || signer.approver == nil {
		t.Fatal("open projected CONFIG signer", err)
	}
	issuer, err := open.policy(t.Context(), id)
	if err != nil || issuer == nil {
		t.Fatal("open POLICY issuer", err)
	}
	config := signer.approver.authority.(*authenticatedTrialAuthority)
	reader := issuer.owner.(*LocalTrialPolicyCustody).reader
	policy := reader.authority.(*authenticatedTrialPolicyAuthority)
	if config.scope.AdmissionID != id || reader.id != id || policy.id != id ||
		config.first.Load() != nil || policy.first.Load() != nil || reader.first.Load() != nil {
		t.Fatal("owners did not start with independent, empty admission scopes")
	}
	return signer, issuer
}

func (open trialFixtureFactories) reject(t *testing.T, ctx context.Context, id string) {
	t.Helper()
	if got, err := open.config(ctx, id); err != enrollment.ErrDenied || got != nil {
		t.Fatal("unexpected CONFIG owner after refusal")
	}
	if got, err := open.policy(ctx, id); err != enrollment.ErrDenied || got != nil {
		t.Fatal("unexpected POLICY owner after refusal")
	}
}

func rejectTrialFactoryOwners(t *testing.T, x *authenticatedTrialPolicyFixture, signer *LocalTrialConfigSigner, issuer *LocalTrialPolicyIssuer, id string) {
	t.Helper()
	if got, err := signer.Approve(t.Context(), id, x.f.now()); err == nil || got != (LocalTrialSignedApproval{}) {
		t.Fatal("CONFIG approved or released an unauthorized record")
	}
	if got, err := issuer.Issue(t.Context(), id, x.f.now()); err == nil || got != "" {
		t.Fatal("POLICY issued or released an unauthorized record")
	}
}

func TestLocalTrialOwnerFactoriesOwnKeysRootsAndAdmissionScopes(t *testing.T) {
	x := newAuthenticatedTrialPolicyFixture(t)
	in := trialOwnerFactoryInputs(x)
	// Give the factories disposable copies so mutation cannot affect the
	// independently installed preview and baseline verification services.
	for _, roots := range []*map[string]*ecdsa.PublicKey{&in.AdmissionRoots, &in.ConfigRoots, &in.PolicyRoots} {
		owned, err := localTrialOwnedRoots(*roots)
		if err != nil {
			t.Fatal("copy test trust", err)
		}
		*roots = owned
	}
	open := trialFactoriesFor(t, x, in)
	x.signer.key.D.SetInt64(0)
	x.policyKey.D.SetInt64(0)
	for _, roots := range []map[string]*ecdsa.PublicKey{in.AdmissionRoots, in.ConfigRoots, in.PolicyRoots} {
		for _, public := range roots {
			public.X.SetInt64(0)
		}
		clear(roots)
	}

	signer, issuer := open.owners(t, x.id)
	other := identity.Hash([]byte("second synthetic admission locator"))
	unrelated, foreign := open.owners(t, other)
	rejectTrialFactoryOwners(t, x, unrelated, foreign, x.id)
	rejectTrialFactoryOwners(t, x, unrelated, foreign, other)
	x.check(t, 0, 0, 0)

	approval, err := signer.Approve(t.Context(), x.id, x.f.now())
	if err != nil || approval.Compact == "" {
		t.Fatal("approve with owned CONFIG material", err)
	}
	signer.key.D.SetInt64(0)
	d := &trialDeliveryCase{x: x, approval: approval, issuer: issuer}
	d.issue(t)
	d.check(t)
	audit := trialReviewAudit(t)
	rejectTrialFactoryOwners(t, x, unrelated, foreign, x.id)
	rejectTrialFactoryOwners(t, x, signer, issuer, other)
	fresh, next := open.owners(t, x.id)
	if fresh == signer || next == issuer || fresh.key.D.Sign() == 0 || next.key.D.Sign() == 0 {
		t.Fatal("another open shared the withdrawn per-request signing state")
	}
	if got, err := fresh.Approve(t.Context(), x.id, x.f.now()); err != nil || got != approval {
		t.Fatal("cold CONFIG did not verify the exact first approval", err)
	}
	if got, err := next.Issue(t.Context(), x.id, x.f.now()); err != nil || got != d.permit {
		t.Fatal("cold POLICY did not verify the exact first permit", err)
	}
	d.checkReviewUnchanged(t, audit)
}

func TestLocalTrialOwnerFactoriesRequirePublisherRoleAndLiveInstallation(t *testing.T) {
	x := newAuthenticatedTrialPolicyFixture(t)
	f := x.f
	before := trialProtocolCounts(t)
	reject := func(in LocalTrialOwnerInputs) {
		t.Helper()
		if got, err := NewLocalTrialConfigSignerFactory(t.Context(), in, "joined-config", x.signer.key); err != enrollment.ErrDenied || got != nil {
			t.Fatal("CONFIG accepted an invalid installation")
		}
		if got, err := NewLocalTrialPolicyIssuerFactory(t.Context(), in, "joined-policy", x.policyKey); err != enrollment.ErrDenied || got != nil {
			t.Fatal("POLICY accepted an invalid installation")
		}
	}
	// Both ports refer to the same pool, so it is the real database role
	// that must distinguish publisher, privileged owner, device and control.
	for _, db := range []*sql.DB{fixtureOwner, f.n.deviceStore.DB, f.control.Store.DB} {
		in := trialOwnerFactoryInputs(x)
		in.Store.DB, in.Sources.DB = db, db
		reject(in)
	}
	unavailable := trialOwnerFactoryInputs(x)
	unavailable.Epoch = func(context.Context) (int64, error) { return f.head.Load(), enrollment.ErrUnavailable }
	reject(unavailable)
	if !maps.Equal(before, trialProtocolCounts(t)) {
		t.Fatal("rejected installations changed business state")
	}
	x.check(t, 0, 0, 0)

	// A genuine projection makes an unauthorized POLICY call capable of
	// issuing a first permit if the open owner's live binding were lost.
	d := &trialDeliveryCase{x: x, approval: x.approve(t)}
	audit := trialReviewAudit(t)
	for _, change := range []string{"publisher", "catalog", "baseline", "epoch-error"} {
		t.Run(change, func(t *testing.T) {
			in := trialOwnerFactoryInputs(x)
			failed := false
			in.Epoch = func(ctx context.Context) (int64, error) {
				if failed {
					return f.head.Load(), enrollment.ErrUnavailable
				}
				return f.epoch(ctx)
			}
			open := trialFactoriesFor(t, x, in)
			dead, cancel := context.WithCancel(t.Context())
			cancel()
			open.reject(t, dead, x.id)
			open.reject(t, t.Context(), x.id[:42]+"!")
			signer, issuer := open.owners(t, x.id)
			current, err := issuer.owner.Current(t.Context(), x.id, f.now())
			if err != nil || current.Approval.Compact != d.approval.Compact || current.Permit != (LocalTrialFirstCompact{}) {
				t.Fatal("expected current CONFIG projection before installation change", err)
			}
			switch change {
			case "publisher":
				in.Store.DB = f.control.Store.DB
			case "catalog":
				in.Sources.DB = f.control.Store.DB
			case "baseline":
				in.Baseline.endpoint = ""
			case "epoch-error":
				failed = true
			}
			open.reject(t, t.Context(), x.id)
			rejectTrialFactoryOwners(t, x, signer, issuer, x.id)
			d.checkReviewUnchanged(t, audit)
		})
	}
}

func TestLocalTrialOwnerFactoriesRecheckRevocationAndEpoch(t *testing.T) {
	for _, change := range []string{"revoke", "epoch"} {
		t.Run(change, func(t *testing.T) {
			x := newAuthenticatedTrialPolicyFixture(t)
			f := x.f
			open := trialFactoriesFor(t, x, trialOwnerFactoryInputs(x))
			signer, issuer := open.owners(t, x.id)
			approval, err := signer.Approve(t.Context(), x.id, f.now())
			if err != nil || approval.Compact == "" {
				t.Fatal("prepare projection before change", err)
			}
			d := &trialDeliveryCase{x: x, approval: approval, issuer: issuer}
			d.issue(t)
			d.check(t)
			audit := trialReviewAudit(t)
			if change == "revoke" {
				result, err := fixtureOwner.ExecContext(t.Context(), `DELETE FROM catalog_acl
 WHERE actor=$1 AND action=$2 AND target_kind='device' AND target_id=$3`, f.n.actor.ID, localtrial.Action, f.n.target.Device)
				if err != nil {
					t.Fatal("revoke only the disposable administrator grant", err)
				}
				if n, err := result.RowsAffected(); err != nil || n != 1 {
					t.Fatal("expected one live grant to revoke", err)
				}
			} else {
				f.head.Add(1)
			}

			rejectTrialFactoryOwners(t, x, signer, issuer, x.id)
			nextSigner, nextIssuer := open.owners(t, x.id)
			if change == "epoch" {
				// Old objects are fenced at open. Fresh objects see the new
				// epoch but cannot reuse an admission from the previous one.
				oldConfig := signer.approver.authority.(*authenticatedTrialAuthority)
				oldPolicy := issuer.owner.(*LocalTrialPolicyCustody).reader.authority.(*authenticatedTrialPolicyAuthority)
				newConfig := nextSigner.approver.authority.(*authenticatedTrialAuthority)
				newPolicy := nextIssuer.owner.(*LocalTrialPolicyCustody).reader.authority.(*authenticatedTrialPolicyAuthority)
				if _, err := oldConfig.head(t.Context()); err == nil {
					t.Fatal("open CONFIG owner followed a new epoch")
				}
				if _, err := oldPolicy.head(t.Context()); err == nil {
					t.Fatal("open POLICY owner followed a new epoch")
				}
				if n, err := newConfig.head(t.Context()); err != nil || n != f.head.Load() {
					t.Fatal("fresh CONFIG owner did not capture the current epoch", err)
				}
				if n, err := newPolicy.head(t.Context()); err != nil || n != f.head.Load() {
					t.Fatal("fresh POLICY owner did not capture the current epoch", err)
				}
			}
			rejectTrialFactoryOwners(t, x, nextSigner, nextIssuer, x.id)
			d.checkReviewUnchanged(t, audit)
		})
	}
}
