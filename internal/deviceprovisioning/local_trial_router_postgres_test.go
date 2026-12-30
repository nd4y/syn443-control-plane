//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"maps"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

type trialRouterOpenProbe struct {
	want   string
	reader *LocalTrialDelivery
	budget time.Duration
	calls  int
	bad    bool
}

func (p *trialRouterOpenProbe) open(ctx context.Context, id string) (*LocalTrialDelivery, error) {
	p.calls++
	deadline, ok := ctx.Deadline()
	left := time.Until(deadline)
	if id != p.want || !ok || left <= 0 || left > p.budget || ctx.Err() != nil {
		p.bad = true
		return nil, enrollment.ErrDenied
	}
	return p.reader, nil
}

func trialRouterForCase(t *testing.T, d *trialDeliveryCase) (*LocalTrialRouter, *trialRouterOpenProbe) {
	t.Helper()
	f := d.x.f
	enableTrialReady(t, f.control)
	p := &trialRouterOpenProbe{want: d.x.id, reader: d.reader(t), budget: time.UnixMilli(d.request.UntilMs).Sub(f.now())}
	router, err := NewLocalTrialRouter(f.control, p.open)
	if err != nil || router == nil || p.calls != 0 {
		t.Fatal("expected a ready router without opening a reader", err)
	}
	return router, p
}

func checkTrialRouterDenial(t *testing.T, got enrollment.LocalTrialDeliveryResult, err error) {
	t.Helper()
	defer clear(got.Candidate)
	if err == nil || got.Review != (enrollment.LocalTrialDeliveryReview{}) || got.Candidate != nil ||
		got.Permit != "" || got.Trial != (localtrial.Trial{}) || got.UntilMs != 0 {
		t.Fatal("denied route exposed a partial result")
	}
}

func TestLocalTrialRouterDeliversExactFirstApprovalWithoutEffects(t *testing.T) {
	d := newTrialDeliveryCase(t)
	d.issue(t)
	f := d.x.f
	before := trialProtocolCounts(t)
	router, p := trialRouterForCase(t, d)
	fetch := func(wantCalls int) enrollment.LocalTrialDeliveryResult {
		t.Helper()
		got, err := router.DeliverLocalTrial(t.Context(), d.request, f.now())
		t.Cleanup(func() { clear(got.Candidate) })
		if err != nil || p.bad || p.calls != wantCalls || got.Trial != d.approval.Trial ||
			got.Permit == "" || got.Permit != d.permit || localtrial.MatchCompiledCandidate(d.approval.Trial, got.Candidate) != nil ||
			got.UntilMs <= f.now().UnixMilli() || got.UntilMs > min(d.request.UntilMs, got.Trial.TrialUntilMs) {
			t.Fatal("expected exactly one bounded read of the first signed candidate", err)
		}
		proof := p.reader.proof()
		if proof == nil || got.Review.AdmissionID != d.x.id || got.Review.AdminIntentHash != d.request.AdminIntentHash ||
			got.Review.PreviewHash != f.request.PreviewHash || got.Review.TrialAuthorityUntilMs != proof.admission.Binding.TrialAuthorityUntilMs ||
			got.Review.BaselineAuthorityUntilMs != proof.admission.Binding.BaselineAuthorityUntilMs {
			t.Fatal("routed review changed the original authenticated admission")
		}
		d.check(t)
		return got
	}
	first := fetch(1)
	// Reopen POLICY cold. Neither signer retains a usable private scalar.
	d.issuer, _ = d.x.issuer(t, f.control.Verifier)
	d.issuer.key.D.SetInt64(0)
	p.reader = d.reader(t)
	second := fetch(2)
	if d.x.signer.key.D.Sign() != 0 || d.issuer.key.D.Sign() != 0 || first.Review != second.Review ||
		!bytes.Equal(first.Candidate, second.Candidate) || !maps.Equal(before, trialProtocolCounts(t)) {
		t.Fatal("retry changed custody, candidate, review or business state")
	}
	clear(first.Candidate)
	if localtrial.MatchCompiledCandidate(second.Trial, second.Candidate) != nil {
		t.Fatal("independent reads shared candidate storage")
	}
}

func TestLocalTrialRouterRechecksHiddenBindingsAndRejectsForeignReader(t *testing.T) {
	d := newTrialDeliveryCase(t)
	d.issue(t)
	router, p := trialRouterForCase(t, d)
	f := d.x.f
	before := trialProtocolCounts(t)
	other := identity.Hash([]byte("other synthetic router binding"))
	// These values are well-formed and invisible to the Control audit lookup.
	// Only the freshly opened authenticated reader can compare all of them.
	for _, test := range []struct {
		name   string
		change func(*enrollment.LocalTrialDeliveryRequest)
	}{
		{"trial", func(r *enrollment.LocalTrialDeliveryRequest) { r.TrialID = other }},
		{"intent", func(r *enrollment.LocalTrialDeliveryRequest) { r.AdminIntentHash = other }},
		{"key", func(r *enrollment.LocalTrialDeliveryRequest) { r.KeyThumbprint = other }},
		{"grant", func(r *enrollment.LocalTrialDeliveryRequest) { r.GrantHash = other }},
		{"session", func(r *enrollment.LocalTrialDeliveryRequest) { r.SessionGeneration++ }},
		{"revision", func(r *enrollment.LocalTrialDeliveryRequest) { r.BaselinePolicyRevision++ }},
		{"activation", func(r *enrollment.LocalTrialDeliveryRequest) { r.BaselineActivationGeneration++ }},
		{"content", func(r *enrollment.LocalTrialDeliveryRequest) {
			r.BaselineContentHash = configurationHash([]byte("other synthetic baseline"))
		}},
		{"service", func(r *enrollment.LocalTrialDeliveryRequest) { r.ServiceAuthority = other }},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := d.request
			test.change(&req)
			calls := p.calls
			got, err := router.DeliverLocalTrial(t.Context(), req, f.now())
			checkTrialRouterDenial(t, got, err)
			if p.bad || p.calls != calls+1 {
				t.Fatal("substituted hidden binding was not checked using the exact single reader")
			}
		})
	}
	original := p.reader
	for _, field := range []string{"foreign_id", "foreign_authority"} {
		t.Run(field, func(t *testing.T) {
			foreign := *original
			if field == "foreign_id" {
				foreign.id = other
			} else {
				foreign.service = other
			}
			used := false
			foreign.current = func(context.Context, string, time.Time) (LocalTrialPolicySnapshot, error) {
				used = true
				return LocalTrialPolicySnapshot{}, enrollment.ErrDenied
			}
			p.reader = &foreign
			calls := p.calls
			got, err := router.DeliverLocalTrial(t.Context(), d.request, f.now())
			checkTrialRouterDenial(t, got, err)
			if used || p.bad || p.calls != calls+1 {
				t.Fatal("foreign reader was used or replaced after failure")
			}
		})
	}
	p.reader = original
	calls := p.calls
	got, err := router.DeliverLocalTrial(t.Context(), d.request, f.now())
	defer clear(got.Candidate)
	if err != nil || p.bad || p.calls != calls+1 || got.Permit != d.permit ||
		localtrial.MatchCompiledCandidate(d.approval.Trial, got.Candidate) != nil || !maps.Equal(before, trialProtocolCounts(t)) {
		t.Fatal("rejected substitutions changed the original route", err)
	}
	d.check(t)
}

func TestLocalTrialRouterDropsCandidateOnLateAuthorityChange(t *testing.T) {
	d := newTrialDeliveryCase(t)
	d.issue(t)
	f := d.x.f
	var captured []byte
	defer func() { clear(captured) }()
	head := f.control.LocalTrialAdmission.head
	checkedAgain := false
	f.control.LocalTrialAdmission.head = func(ctx context.Context) (int64, error) {
		if captured != nil {
			checkedAgain = true
		}
		return head(ctx)
	}
	router, p := trialRouterForCase(t, d)
	before := trialProtocolCounts(t)
	reads := 0
	read := func(reader *LocalTrialDelivery, ctx context.Context, req enrollment.LocalTrialDeliveryRequest, at time.Time) (enrollment.LocalTrialDeliveryResult, error) {
		reads++
		got, err := reader.DeliverLocalTrial(ctx, req, at)
		if err != nil || reader.id != d.x.id || reader.service != d.request.ServiceAuthority || got.Permit != d.permit || got.Review.AdmissionID != d.x.id ||
			localtrial.MatchCompiledCandidate(d.approval.Trial, got.Candidate) != nil {
			clear(got.Candidate)
			t.Fatal("expected a complete real candidate before revocation", err)
		}
		// Keep the original slice to observe the router's erase.
		captured = got.Candidate
		result, err := fixtureOwner.ExecContext(t.Context(), `DELETE FROM catalog_acl
 WHERE actor=$1 AND action=$2 AND target_kind='device' AND target_id=$3`, f.n.actor.ID, localtrial.Action, d.request.TargetDevice)
		if err != nil {
			t.Fatal("withdraw exact trial authority", err)
		}
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			t.Fatal("expected one withdrawn trial authority", err)
		}
		return got, nil
	}
	got, err := router.deliver(t.Context(), d.request, f.now(), read)
	if len(captured) == 0 || !bytes.Equal(captured, make([]byte, len(captured))) || !checkedAgain || reads != 1 || p.calls != 1 || p.bad {
		clear(got.Candidate)
		t.Fatal("late revocation must recheck authority and erase the original candidate without retry")
	}
	checkTrialRouterDenial(t, got, err)
	before["catalog_acl"]--
	if !maps.Equal(before, trialProtocolCounts(t)) {
		t.Fatal("late revocation had effects beyond the intended ACL withdrawal")
	}
	d.check(t)
}
