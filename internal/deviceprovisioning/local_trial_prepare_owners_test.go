package deviceprovisioning

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

func TestLocalTrialPreparationOwnersRejectInvalidJobsBeforeOpening(t *testing.T) {
	if stage, err := NewLocalTrialConfigPreparation(nil); stage != nil || err != enrollment.ErrDenied {
		t.Fatal("accepted missing CONFIG factory")
	}
	if stage, err := NewLocalTrialPolicyPreparation(nil); stage != nil || err != enrollment.ErrDenied {
		t.Fatal("accepted missing POLICY factory")
	}
	var calls int
	config, err := NewLocalTrialConfigPreparation(func(context.Context, string) (*LocalTrialConfigSigner, error) {
		calls++
		return nil, nil
	})
	if err != nil || config == nil {
		t.Fatal("install CONFIG adapter", err)
	}
	policy, err := NewLocalTrialPolicyPreparation(func(context.Context, string) (*LocalTrialPolicyIssuer, error) {
		calls++
		return nil, nil
	})
	if err != nil || policy == nil || config == policy {
		t.Fatal("install independent POLICY adapter", err)
	}
	at := time.UnixMilli(1900000000000)
	job := LocalTrialPreparation{AdmissionID: identity.Hash([]byte("synthetic committed selector")), Epoch: 7, UntilMs: at.UnixMilli() + 30000}
	dead, cancel := context.WithCancel(t.Context())
	cancel()
	for _, stage := range []LocalTrialPreparationStage{config, policy} {
		for _, change := range []func(*LocalTrialPreparation){
			func(p *LocalTrialPreparation) { p.AdmissionID = "" },
			func(p *LocalTrialPreparation) { p.AdmissionID = strings.Repeat("A", 42) + "B" },
			func(p *LocalTrialPreparation) { p.Epoch = 0 },
			func(p *LocalTrialPreparation) { p.Epoch = localtrial.MaxInteger + 1 },
			func(p *LocalTrialPreparation) { p.UntilMs = at.UnixMilli() },
			func(p *LocalTrialPreparation) { p.UntilMs = at.UnixMilli() + 180001 },
			func(p *LocalTrialPreparation) { p.ApprovalHash = strings.Repeat("A", 42) + "B" },
			func(p *LocalTrialPreparation) { p.PermitHash = identity.Hash([]byte("orphaned permit")) },
			func(p *LocalTrialPreparation) {
				p.ApprovalHash = identity.Hash([]byte("valid approval"))
				p.PermitHash = strings.Repeat("A", 42) + "B"
			},
		} {
			bad := job
			change(&bad)
			if stage.PrepareLocalTrial(t.Context(), bad, at) != enrollment.ErrDenied {
				t.Fatal("accepted malformed, stale or oversized job")
			}
		}
		if stage.PrepareLocalTrial(dead, job, at) == nil || stage.PrepareLocalTrial(t.Context(), job, time.Time{}) == nil {
			t.Fatal("accepted cancelled or unanchored dispatch")
		}
	}
	job.ApprovalHash = identity.Hash([]byte("already approved"))
	if config.PrepareLocalTrial(t.Context(), job, at) != enrollment.ErrDenied {
		t.Fatal("sent a projected admission to CONFIG")
	}
	job.PermitHash = identity.Hash([]byte("already issued"))
	if config.PrepareLocalTrial(t.Context(), job, at) != enrollment.ErrDenied {
		t.Fatal("sent an issued admission to CONFIG")
	}
	if calls != 0 {
		t.Fatal("opened an owner without a live, bounded selector")
	}
}

func TestLocalTrialPreparationOwnersRejectUntrustedFactories(t *testing.T) {
	issuer, fake, at, _ := trialPolicyFixture(t)
	job := LocalTrialPreparation{AdmissionID: fake.snapshot.Admission.ID, Epoch: fake.snapshot.Admission.Binding.SecurityEpoch,
		UntilMs: at.UnixMilli() + 3000}
	failure := errors.New("synthetic internal factory error")
	for _, fail := range []bool{false, true} {
		calls := 0
		before := time.Now()
		check := func(ctx context.Context, id string) error {
			calls++
			deadline, ok := ctx.Deadline()
			if !ok || id != job.AdmissionID || deadline.After(time.Now().Add(3*time.Second)) || !deadline.After(before) {
				t.Fatal("factory received a foreign locator or an extended budget")
			}
			if fail {
				return failure
			}
			return nil
		}
		config, err := NewLocalTrialConfigPreparation(func(ctx context.Context, id string) (*LocalTrialConfigSigner, error) {
			return &LocalTrialConfigSigner{}, check(ctx, id)
		})
		if err != nil {
			t.Fatal(err)
		}
		policy, err := NewLocalTrialPolicyPreparation(func(ctx context.Context, id string) (*LocalTrialPolicyIssuer, error) {
			return issuer, check(ctx, id)
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, stage := range []LocalTrialPreparationStage{config, policy} {
			if err := stage.PrepareLocalTrial(t.Context(), job, at); err != enrollment.ErrDenied {
				t.Fatal("accepted an unprojected signer, unauthenticated issuer or raw factory error")
			}
		}
		if calls != 2 || fake.reads != 0 || fake.commits != 0 {
			t.Fatal("repeated a failed factory or used an untrusted approval")
		}
	}
}
