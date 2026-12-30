//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

type trialDeliveryCase struct {
	x        *authenticatedTrialPolicyFixture
	request  enrollment.LocalTrialDeliveryRequest
	approval LocalTrialSignedApproval
	issuer   *LocalTrialPolicyIssuer
	permit   string
}

func newTrialDeliveryCase(t *testing.T) *trialDeliveryCase {
	t.Helper()
	return trialDeliveryFromPolicy(t, newAuthenticatedTrialPolicyFixture(t))
}

func trialDeliveryFromPolicy(t *testing.T, x *authenticatedTrialPolicyFixture) *trialDeliveryCase {
	t.Helper()
	f := x.f
	approval := x.approve(t)
	x.signer.key.D.SetInt64(0)
	issuer, _ := x.issuer(t, f.control.Verifier)
	intent, err := localtrial.AdmissionIntentHash(f.control.Origin, f.n.actor.ID, f.requestID, f.request)
	if err != nil {
		t.Fatal("derive the original administrative intent", err)
	}
	// Reconstruct the enrolled holder's evidence independently of POLICY.
	var until int64
	if err := fixtureOwner.QueryRowContext(t.Context(), `SELECT until_ms FROM managed_local_trial_witnesses WHERE id=$1`, f.request.WitnessID).Scan(&until); err != nil {
		t.Fatal("read original witness deadline", err)
	}
	req := enrollment.LocalTrialDeliveryRequest{
		WitnessID: f.request.WitnessID, TrialID: f.request.TrialID, AdminIntentHash: intent,
		TargetDevice: f.n.target.Device, Owner: f.n.target.Owner, KeyThumbprint: f.n.target.Thumbprint,
		GrantHash: f.n.target.GrantHash, ServiceAuthority: approval.Trial.ServiceAuthority,
		SecurityEpoch: f.head.Load(), SessionGeneration: 0, BaselineActivationGeneration: 11,
		BaselinePolicyRevision: f.baseline.Revision, BaselineEnvelopeHash: f.envelopeHash,
		BaselineContentHash: f.baseline.ContentHash, UntilMs: until,
	}
	return &trialDeliveryCase{x: x, request: req, approval: approval, issuer: issuer}
}

func (c *trialDeliveryCase) reader(t *testing.T) *LocalTrialDelivery {
	t.Helper()
	d, err := NewLocalTrialDelivery(c.x.signer.approver, c.issuer.owner.(*LocalTrialPolicyCustody))
	if err != nil || d == nil {
		t.Fatal("bind actual CONFIG approver and POLICY custody", err)
	}
	return d
}

func (c *trialDeliveryCase) issue(t *testing.T) {
	t.Helper()
	permit, err := c.issuer.Issue(t.Context(), c.x.id, c.x.f.now())
	if err != nil || permit == "" || permit == c.approval.Compact {
		t.Fatal("first independent POLICY permit", err)
	}
	c.permit = permit
	c.issuer.key.D.SetInt64(0)
}

func (c *trialDeliveryCase) check(t *testing.T) {
	t.Helper()
	permits := 0
	if c.permit != "" {
		permits = 1
	}
	c.x.check(t, 1, 1, permits)
	var approval, permit string
	var retained, approved int
	err := fixtureOwner.QueryRowContext(t.Context(), `SELECT
 (SELECT compact FROM managed_local_trial_config_approvals WHERE id=$1),
 coalesce((SELECT compact FROM managed_local_trial_policy_permits WHERE id=$1),''),
 count(*) FILTER (WHERE action='configuration.local-trial.retain'),
 count(*) FILTER (WHERE action='configuration.local-trial.approve')
 FROM catalog_audit WHERE request_id=$1`, c.x.id).Scan(&approval, &permit, &retained, &approved)
	if err != nil || approval != c.approval.Compact || permit != c.permit || retained != 1 || approved != 1 {
		t.Fatal("delivery changed first signatures or CONFIG audits", err)
	}
}

func (c *trialDeliveryCase) fetch(t *testing.T, d *LocalTrialDelivery) []byte {
	t.Helper()
	got, err := d.DeliverLocalTrial(t.Context(), c.request, c.x.f.now())
	t.Cleanup(func() { clear(got.Candidate) })
	if err != nil || got.Trial != c.approval.Trial || got.Permit == "" || got.Permit != c.permit ||
		got.UntilMs <= c.x.f.now().UnixMilli() || got.UntilMs > min(c.request.UntilMs, got.Trial.TrialUntilMs) ||
		localtrial.MatchCompiledCandidate(c.approval.Trial, got.Candidate) != nil {
		t.Fatal("delivery did not return the exact bounded first permit and candidate", err)
	}
	return got.Candidate
}

func (c *trialDeliveryCase) reject(t *testing.T, d *LocalTrialDelivery, req enrollment.LocalTrialDeliveryRequest, at time.Time) {
	t.Helper()
	got, err := d.DeliverLocalTrial(t.Context(), req, at)
	defer clear(got.Candidate)
	if err == nil || got.Candidate != nil || got.Permit != "" || got.Trial != (localtrial.Trial{}) || got.UntilMs != 0 {
		t.Fatal("denied delivery exposed a result")
	}
}

func TestLocalTrialDeliveryReplaysFirstPermitWithIndependentCandidate(t *testing.T) {
	c := newTrialDeliveryCase(t)
	d := c.reader(t)
	c.reject(t, d, c.request, c.x.f.now())
	c.check(t)
	c.issue(t)
	first := c.fetch(t, d)
	second := c.fetch(t, d)
	if !bytes.Equal(first, second) {
		t.Fatal("repeated delivery changed the candidate")
	}
	clear(first)
	if localtrial.MatchCompiledCandidate(c.approval.Trial, second) != nil {
		t.Fatal("caller-owned candidate buffers overlap")
	}
	c.check(t)

	// A cold POLICY reader must reopen the retained permit without signing.
	c.issuer, _ = c.x.issuer(t, c.x.f.control.Verifier)
	c.issuer.key.D.SetInt64(0)
	c.request.UntilMs = c.approval.Trial.TrialUntilMs - 1000
	if !bytes.Equal(second, c.fetch(t, c.reader(t))) {
		t.Fatal("cold delivery did not recover the same candidate")
	}
	c.check(t)
}

func TestLocalTrialDeliveryRejectsSubstitutedDeviceEvidence(t *testing.T) {
	c := newTrialDeliveryCase(t)
	c.issue(t)
	d := c.reader(t)
	c.fetch(t, d)
	other := identity.Hash([]byte("other delivery binding"))
	for _, test := range []struct {
		name   string
		change func(*enrollment.LocalTrialDeliveryRequest)
	}{
		{"witness", func(r *enrollment.LocalTrialDeliveryRequest) { r.WitnessID = other }},
		{"trial", func(r *enrollment.LocalTrialDeliveryRequest) { r.TrialID = other }},
		{"intent", func(r *enrollment.LocalTrialDeliveryRequest) { r.AdminIntentHash = other }},
		{"device", func(r *enrollment.LocalTrialDeliveryRequest) { r.TargetDevice = other }},
		{"owner", func(r *enrollment.LocalTrialDeliveryRequest) { r.Owner = other }},
		{"key", func(r *enrollment.LocalTrialDeliveryRequest) { r.KeyThumbprint = other }},
		{"grant", func(r *enrollment.LocalTrialDeliveryRequest) { r.GrantHash = other }},
		{"authority", func(r *enrollment.LocalTrialDeliveryRequest) { r.ServiceAuthority = other }},
		{"epoch", func(r *enrollment.LocalTrialDeliveryRequest) { r.SecurityEpoch++ }},
		{"session", func(r *enrollment.LocalTrialDeliveryRequest) { r.SessionGeneration++ }},
		{"revision", func(r *enrollment.LocalTrialDeliveryRequest) { r.BaselinePolicyRevision++ }},
		{"activation", func(r *enrollment.LocalTrialDeliveryRequest) { r.BaselineActivationGeneration++ }},
		{"envelope", func(r *enrollment.LocalTrialDeliveryRequest) { r.BaselineEnvelopeHash = other }},
		{"content", func(r *enrollment.LocalTrialDeliveryRequest) {
			r.BaselineContentHash = configurationHash([]byte("other baseline"))
		}},
		{"expired", func(r *enrollment.LocalTrialDeliveryRequest) { r.UntilMs = c.x.f.now().UnixMilli() }},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := c.request
			test.change(&req)
			c.reject(t, d, req, c.x.f.now())
		})
	}
	c.fetch(t, d)
	c.reject(t, d, c.request, time.UnixMilli(c.approval.Trial.TrialUntilMs))
	c.check(t)
}

func TestLocalTrialDeliveryRechecksAuthorityAndSource(t *testing.T) {
	for _, change := range []string{"grant", "source", "revision"} {
		t.Run(change, func(t *testing.T) {
			c := newTrialDeliveryCase(t)
			c.issue(t)
			d := c.reader(t)
			c.fetch(t, d)
			if change == "grant" {
				result, err := fixtureOwner.ExecContext(t.Context(), `DELETE FROM catalog_acl WHERE actor=$1 AND action=$2 AND target_kind='device' AND target_id=$3`,
					c.x.f.n.actor.ID, localtrial.Action, c.request.TargetDevice)
				if err != nil {
					t.Fatal("withdraw exact trial grant", err)
				}
				if n, err := result.RowsAffected(); err != nil || n != 1 {
					t.Fatal("expected one withdrawn trial grant", n, err)
				}
			} else {
				withdrawTrialCompilerInput(t, c.x, change)
			}
			c.reject(t, d, c.request, c.x.f.now())
			c.check(t)
		})
	}
}
