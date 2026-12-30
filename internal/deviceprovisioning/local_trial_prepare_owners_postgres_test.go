//go:build postgres

package deviceprovisioning

import (
	"context"
	"maps"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

// Construct the authenticated owners on the fixture thread. Each installed
// callback holds only its own typed signer and the committed selector.
func trialPreparationOwners(t *testing.T, x *authenticatedTrialPolicyFixture) (LocalTrialPreparationStage, LocalTrialPreparationStage) {
	t.Helper()
	issuer, _ := x.issuer(t, x.f.control.Verifier)
	return trialPreparationStages(t, x.id, x.signer, issuer)
}

func trialPreparationStages(t *testing.T, id string, signer *LocalTrialConfigSigner, issuer *LocalTrialPolicyIssuer) (LocalTrialPreparationStage, LocalTrialPreparationStage) {
	t.Helper()
	config, err := NewLocalTrialConfigPreparation(func(ctx context.Context, selected string) (*LocalTrialConfigSigner, error) {
		if ctx.Err() != nil || id != selected {
			return nil, enrollment.ErrDenied
		}
		return signer, nil
	})
	if err != nil {
		t.Fatal("bind projected CONFIG owner", err)
	}
	policy, err := NewLocalTrialPolicyPreparation(func(ctx context.Context, selected string) (*LocalTrialPolicyIssuer, error) {
		if ctx.Err() != nil || id != selected {
			return nil, enrollment.ErrDenied
		}
		return issuer, nil
	})
	if err != nil {
		t.Fatal("bind authenticated POLICY owner", err)
	}
	return config, policy
}

func trialOwnerJob(t *testing.T, x *authenticatedTrialPolicyFixture) LocalTrialPreparation {
	t.Helper()
	m, err := readLocalTrialAdmissionMetadata(t.Context(), fixtureSigner, x.f.epoch, x.id, x.f.now())
	if err != nil {
		t.Fatal("read committed authority", err)
	}
	return LocalTrialPreparation{AdmissionID: x.id, Epoch: m.epoch, UntilMs: m.until}
}

type trialOwnerDispatchProbe struct {
	stage LocalTrialPreparationStage
	calls int
	last  LocalTrialPreparation
}

func (p *trialOwnerDispatchProbe) PrepareLocalTrial(ctx context.Context, job LocalTrialPreparation, at time.Time) error {
	p.calls++
	p.last = job
	return p.stage.PrepareLocalTrial(ctx, job, at)
}

// Exercise a fresh dispatch as well as an existing owner. The preparation
// fence has to observe the retained hashes before it can skip CONFIG.
func checkTrialOwnerMissingClock(t *testing.T, x *authenticatedTrialPolicyFixture, observed LocalTrialPreparation, policy LocalTrialPreparationStage) {
	t.Helper()
	f := x.f
	enableTrialReady(t, f.control)
	config, fresh := trialPreparationOwners(t, x)
	configProbe, policyProbe := &trialOwnerDispatchProbe{stage: config}, &trialOwnerDispatchProbe{stage: fresh}
	if err := f.control.InstallLocalTrialPreparation(configProbe, policyProbe); err != nil {
		t.Fatal("bind independent owners after CONFIG commit", err)
	}
	dispatch := f.control.localTrialPreparation
	fence := trialPreparationFence{actor: f.n.actor.ID, request: f.requestID, witness: f.request.WitnessID, device: f.n.target.Device, owner: f.n.target.Owner}
	initial := observed
	initial.ApprovalHash, initial.PermitHash = "", ""
	before, err := dispatch.fence(t.Context(), initial, fence, f.now)
	if err != nil || before != observed || observed.ApprovalHash == "" {
		t.Fatal("dispatcher did not see the original commitments", err)
	}
	permits := 0
	if observed.PermitHash != "" {
		permits = 1
		if until, err := dispatch.run(t.Context(), f.control, initial, fence, f.now); err != nil || until != observed.UntilMs {
			t.Fatal("failed to verify the issued admission before clock loss", err)
		}
	}
	x.check(t, 1, 1, permits)
	result, err := fixtureOwner.ExecContext(t.Context(), `DELETE FROM managed_local_trial_clocks WHERE admission_id=$1`, x.id)
	if err != nil {
		t.Fatal("remove only this fixture's clock", err)
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		t.Fatal("expected exactly one clock removal", err)
	}
	counts := trialProtocolCounts(t)
	if policy.PrepareLocalTrial(t.Context(), observed, f.now()) == nil {
		t.Fatal("owner accepted a retained approval with a missing clock")
	}
	if until, err := dispatch.run(t.Context(), f.control, initial, fence, f.now); err == nil || until != 0 {
		t.Fatal("dispatcher accepted an admission without its original clock")
	}
	if configProbe.calls != 0 || policyProbe.calls != permits+1 || policyProbe.last != observed {
		t.Fatal("dispatcher did not route the exact retained commitments to POLICY alone")
	}
	if !maps.Equal(counts, trialProtocolCounts(t)) {
		t.Fatal("failed replay repaired custody or changed audit counts")
	}
	x.check(t, 0, 1, permits)
}

func TestLocalTrialPreparationOwnersIssueAndReplayWithoutSigning(t *testing.T) {
	x := newAuthenticatedTrialPolicyFixture(t)
	issuer, _ := x.issuer(t, x.f.control.Verifier)
	config, policy := trialPreparationStages(t, x.id, x.signer, issuer)
	job := trialOwnerJob(t, x)
	job.UntilMs-- // The caller can shorten its budget without changing the original plan.
	if err := config.PrepareLocalTrial(t.Context(), job, x.f.now()); err != nil {
		t.Fatal("prepare first CONFIG approval", err)
	}
	x.check(t, 1, 1, 0)
	x.signer.key.D.SetInt64(0)
	projected, err := issuer.owner.Current(t.Context(), x.id, x.f.now())
	if err != nil || !projected.Approval.valid(projected.ArtifactHash) || projected.Permit != (LocalTrialFirstCompact{}) {
		t.Fatal("expected only the first projected approval", err)
	}
	observed := job
	observed.ApprovalHash = identity.Hash([]byte(projected.Approval.Compact))
	if err := policy.PrepareLocalTrial(t.Context(), observed, x.f.now()); err != nil {
		t.Fatal("prepare first POLICY permit after CONFIG withdrawal", err)
	}
	issuer.key.D.SetInt64(0)
	first, err := issuer.owner.Current(t.Context(), x.id, x.f.now())
	if err != nil || first.Admission.ID != job.AdmissionID || first.Trial.SecurityEpoch != job.Epoch ||
		!first.Approval.valid(first.ArtifactHash) || !first.Permit.valid(first.Approval.Hash) {
		t.Fatal("independent read of both retained records", err)
	}
	d := &trialDeliveryCase{x: x, approval: LocalTrialSignedApproval{Trial: first.Trial, Compact: first.Approval.Compact}, permit: first.Permit.Compact}
	d.check(t)
	before := trialProtocolCounts(t)
	for _, stage := range []LocalTrialPreparationStage{config, policy} {
		if err := stage.PrepareLocalTrial(t.Context(), job, x.f.now()); err != nil {
			t.Fatal("could not replay verified first record without signing", err)
		}
	}
	observed.PermitHash = identity.Hash([]byte(first.Permit.Compact))
	if err := policy.PrepareLocalTrial(t.Context(), observed, x.f.now()); err != nil {
		t.Fatal("matching commitments did not verify with both writers withdrawn", err)
	}
	again, err := issuer.owner.Current(t.Context(), x.id, x.f.now())
	if err != nil || again != first || !maps.Equal(before, trialProtocolCounts(t)) {
		t.Fatal("replay changed signed bytes, cutoff or audit", err)
	}
	d.check(t)
	// Both retained signatures still require the original administrative scope.
	principal := x.f.n.f.v.p
	x.f.n.f.v.p.Scope = "openid"
	if config.PrepareLocalTrial(t.Context(), job, x.f.now()) == nil || policy.PrepareLocalTrial(t.Context(), observed, x.f.now()) == nil {
		t.Fatal("retained signatures replaced live authority")
	}
	x.f.n.f.v.p = principal
	d.check(t)
	checkTrialOwnerMissingClock(t, x, observed, policy)
}

func TestLocalTrialPreparationOwnersRejectForeignScopeAndLateAuthority(t *testing.T) {
	x := newAuthenticatedTrialPolicyFixture(t)
	issuer, authority := x.issuer(t, x.f.control.Verifier)
	config, policy := trialPreparationStages(t, x.id, x.signer, issuer)
	job := trialOwnerJob(t, x)
	reject := func(stage LocalTrialPreparationStage, bad LocalTrialPreparation) {
		t.Helper()
		if stage.PrepareLocalTrial(t.Context(), bad, x.f.now()) == nil {
			t.Fatal("prepared a foreign, extended or stale admission")
		}
	}
	// The factories deliberately return the real owners for a different ID.
	foreign := job
	foreign.AdmissionID = identity.Hash([]byte("other committed selector"))
	otherConfig, otherPolicy := trialPreparationStages(t, foreign.AdmissionID, x.signer, issuer)
	reject(otherConfig, foreign)
	changed, extended := job, job
	changed.Epoch++
	extended.UntilMs++
	reject(config, changed)
	reject(config, extended)
	unprojected := *x.signer
	unprojected.project = false
	wrong, _ := trialPreparationStages(t, x.id, &unprojected, issuer)
	reject(wrong, job)
	x.check(t, 0, 0, 0)
	if err := config.PrepareLocalTrial(t.Context(), job, x.f.now()); err != nil {
		t.Fatal("valid CONFIG owner was rejected", err)
	}
	reject(otherPolicy, foreign)
	reject(policy, changed)
	reject(policy, extended)
	wrongRoots := *issuer
	wrongRoots.configRoots = issuer.policyRoots
	_, wrong = trialPreparationStages(t, x.id, x.signer, &wrongRoots)
	reject(wrong, job)
	x.check(t, 1, 1, 0)
	projected, err := issuer.owner.Current(t.Context(), x.id, x.f.now())
	if err != nil || !projected.Approval.valid(projected.ArtifactHash) || projected.Permit != (LocalTrialFirstCompact{}) {
		t.Fatal("expected a signed CONFIG projection without a permit", err)
	}
	observed := job
	observed.ApprovalHash = identity.Hash([]byte(projected.Approval.Compact))
	mismatch := func(stage LocalTrialPreparationStage, expected LocalTrialPreparation) {
		t.Helper()
		before := trialProtocolCounts(t)
		wrongApproval, wrongPermit := expected, expected
		wrongApproval.ApprovalHash = identity.Hash([]byte("other approval"))
		wrongPermit.PermitHash = identity.Hash([]byte("other permit"))
		reject(stage, wrongApproval)
		reject(stage, wrongPermit)
		wrongApproval.PermitHash = wrongPermit.PermitHash
		reject(stage, wrongApproval)
		if !maps.Equal(before, trialProtocolCounts(t)) {
			t.Fatal("mismatched commitments changed custody or audits")
		}
	}
	mismatch(policy, observed)
	x.check(t, 1, 1, 0)

	// A stored first permit appears only after commit. Advance the independent
	// POLICY head at that boundary, without relying on call counts or sleeps.
	auth := authority.(*authenticatedTrialPolicyAuthority)
	custody := issuer.owner.(*LocalTrialPolicyCustody)
	head := auth.head
	auth.head = func(ctx context.Context) (int64, error) {
		epoch, err := head(ctx)
		if custody.first.Load() != nil {
			epoch++
		}
		return epoch, err
	}
	reject(policy, observed)
	x.check(t, 1, 1, 1)
	first := custody.first.Load()
	if first == nil {
		t.Fatal("expected a committed permit before the late rejection")
	}
	cold, _ := x.issuer(t, x.f.control.Verifier)
	cold.key.D.SetInt64(0)
	_, retry := trialPreparationStages(t, x.id, x.signer, cold)
	observed.PermitHash = identity.Hash([]byte(first.First.Compact))
	mismatch(retry, observed)
	if err := retry.PrepareLocalTrial(t.Context(), observed, x.f.now()); err != nil {
		t.Fatal("fresh owner could not verify the committed first permit", err)
	}
	got := cold.owner.(*LocalTrialPolicyCustody).first.Load()
	if got == nil || *got != *first {
		t.Fatal("uncertain result was replaced")
	}
	x.f.head.Add(1)
	reject(config, job)
	reject(retry, observed)
	x.check(t, 1, 1, 1)
}

func TestLocalTrialPreparationOwnersCannotFillMissingEvidence(t *testing.T) {
	x := newAuthenticatedTrialPolicyFixture(t)
	job := trialOwnerJob(t, x)
	config, policy := trialPreparationOwners(t, x)
	reject := func(stage LocalTrialPreparationStage) {
		t.Helper()
		if stage.PrepareLocalTrial(t.Context(), job, x.f.now()) == nil {
			t.Fatal("missing or unverifiable evidence was accepted")
		}
	}
	reject(policy)
	key := x.signer.key
	x.signer.key = nil
	reject(config)
	x.signer.key = key
	x.check(t, 0, 0, 0)
	if err := config.PrepareLocalTrial(t.Context(), job, x.f.now()); err != nil {
		t.Fatal("first projected approval", err)
	}
	withdrawn, _ := x.issuer(t, x.f.control.Verifier)
	withdrawn.key = nil
	_, noWriter := trialPreparationStages(t, x.id, x.signer, withdrawn)
	reject(noWriter)
	x.check(t, 1, 1, 0)
	projected, err := withdrawn.owner.Current(t.Context(), x.id, x.f.now())
	if err != nil || !projected.Approval.valid(projected.ArtifactHash) || projected.Permit != (LocalTrialFirstCompact{}) {
		t.Fatal("read approved admission before clock loss", err)
	}
	job.ApprovalHash = identity.Hash([]byte(projected.Approval.Compact))
	checkTrialOwnerMissingClock(t, x, job, policy)
}
