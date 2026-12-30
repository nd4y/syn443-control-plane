//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"testing"
	"time"
)

func expectUnavailableTrialPreparation(t *testing.T, x *authenticatedTrialPolicyFixture) {
	t.Helper()
	got := x.f.call(t)
	if got.Code != http.StatusServiceUnavailable || bytes.Contains(got.Body.Bytes(), []byte("admissionId")) ||
		bytes.Contains(got.Body.Bytes(), []byte("owner detail")) {
		t.Fatal("unconfirmed preparation escaped the API", got.Code)
	}
	x.f.counts(t, 1, 1, 2)
}

func TestLocalTrialPreparationNeverTrustsAnOwnerCallback(t *testing.T) {
	x := newAuthenticatedTrialPolicyFixture(t)
	c := x.f.control
	enableTrialReady(t, c)
	config, policy := &preparationStub{}, &preparationStub{}
	if err := c.InstallLocalTrialPreparation(config, policy); err != nil {
		t.Fatal(err)
	}
	if c.InstallLocalTrialPreparation(policy, config) == nil {
		t.Fatal("owners replaced")
	}
	before := trialReviewAudit(t)
	expectUnavailableTrialPreparation(t, x)
	if config.calls != 1 || policy.calls != 0 || trialReviewAudit(t) != before {
		t.Fatal("policy ran before projection")
	}
	x.check(t, 0, 0, 0)
	realConfig, _ := trialPreparationOwners(t, x)
	config.next = realConfig.PrepareLocalTrial
	expectUnavailableTrialPreparation(t, x)
	if config.calls != 2 || policy.calls != 1 {
		t.Fatal("unverified issuance")
	}
	x.check(t, 1, 1, 0)
	before = trialReviewAudit(t)
	policy.next = func(context.Context, LocalTrialPreparation, time.Time) error { return errors.New("owner detail") }
	expectUnavailableTrialPreparation(t, x)
	if config.calls != 2 || policy.calls != 2 || trialReviewAudit(t) != before {
		t.Fatal("replayed config or altered projection")
	}
	x.check(t, 1, 1, 0)
}

func TestLocalTrialPreparationResumesAtPolicyAfterLostConfigReply(t *testing.T) {
	x := newAuthenticatedTrialPolicyFixture(t)
	c := x.f.control
	enableTrialReady(t, c)
	first, second := trialPreparationOwners(t, x)
	config := &preparationStub{next: func(ctx context.Context, p LocalTrialPreparation, at time.Time) error {
		if p.AdmissionID != x.id || p.Epoch != x.f.head.Load() || p.ApprovalHash != "" || p.PermitHash != "" {
			t.Fatal("dispatched wrong preconditions")
		}
		if err := first.PrepareLocalTrial(ctx, p, at); err != nil {
			t.Fatal(err)
		}
		return errors.New("owner detail")
	}}
	var approval, permit string
	policy := &preparationStub{next: func(ctx context.Context, p LocalTrialPreparation, at time.Time) error {
		if p.ApprovalHash == "" || p.AdmissionID != x.id {
			t.Fatal("missing projection")
		}
		if approval == "" {
			if p.PermitHash != "" {
				t.Fatal("unexpected issuance before policy")
			}
			approval = p.ApprovalHash
		} else if approval != p.ApprovalHash || p.PermitHash == "" {
			t.Fatal("changed projection or missing issuance")
		} else {
			permit = p.PermitHash
		}
		return second.PrepareLocalTrial(ctx, p, at)
	}}
	if err := c.InstallLocalTrialPreparation(config, policy); err != nil {
		t.Fatal(err)
	}
	expectUnavailableTrialPreparation(t, x)
	if config.calls != 1 || policy.calls != 0 {
		t.Fatal("policy started after failure")
	}
	x.check(t, 1, 1, 0)
	x.signer.key.D.SetInt64(0)
	initial := trialAdmissionView(t, x.f.call(t))
	x.check(t, 1, 1, 1)
	before := trialReviewAudit(t)
	x.policyKey.D.SetInt64(0)
	retry := trialAdmissionView(t, x.f.call(t))
	if initial.AdmissionID != x.id || retry.AdmissionID != x.id || initial.ExpiresAtMs != retry.ExpiresAtMs ||
		config.calls != 1 || policy.calls != 2 || permit == "" || trialReviewAudit(t) != before {
		t.Fatal("lost reply changed durable outcome")
	}
	x.check(t, 1, 1, 1)
}

func TestLocalTrialPreparationStopsAtChangedEpochOrInstallation(t *testing.T) {
	for _, when := range []string{"config-epoch", "policy-epoch", "installation"} {
		t.Run(when, func(t *testing.T) {
			x := newAuthenticatedTrialPolicyFixture(t)
			c := x.f.control
			enableTrialReady(t, c)
			config, policy := trialPreparationOwners(t, x)
			first := &preparationStub{next: func(ctx context.Context, p LocalTrialPreparation, at time.Time) error {
				if err := config.PrepareLocalTrial(ctx, p, at); err != nil {
					t.Fatal(err)
				}
				switch when {
				case "config-epoch":
					x.f.head.Add(1)
				case "installation":
					c.localTrialPreflight = nil
				}
				return nil
			}}
			second := &preparationStub{next: func(ctx context.Context, p LocalTrialPreparation, at time.Time) error {
				if err := policy.PrepareLocalTrial(ctx, p, at); err != nil {
					t.Fatal(err)
				}
				x.f.head.Add(1)
				return nil
			}}
			if err := c.InstallLocalTrialPreparation(first, second); err != nil {
				t.Fatal(err)
			}
			expectUnavailableTrialPreparation(t, x)
			want := 0
			if when == "policy-epoch" {
				want = 1
			}
			if first.calls != 1 || second.calls != want {
				t.Fatal("stage crossed withdrawal")
			}
			x.check(t, 1, 1, want)
		})
	}
}
