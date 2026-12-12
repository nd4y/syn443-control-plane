package deviceprovisioning

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestLocalTrialPolicyAuthorityRequiresAuthenticCaptureAndOwnedFence(t *testing.T) {
	reader, err := catalog.NewStore(&sql.DB{}, bytes.Repeat([]byte{81}, 32))
	if err != nil {
		t.Fatal(err)
	}
	var typedNil *authenticatedTrialAuthority
	for _, source := range []LocalTrialConfigAuthority{nil, typedNil, &authenticatedTrialAuthority{}, &localTrialConfigBootstrapAuthority{}} {
		if auth, err := NewAuthenticatedLocalTrialPolicyAuthority(source, reader); auth != nil || !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("unverified source or alternate authority supplied a POLICY capability")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	id := identity.Hash([]byte("synthetic admission"))
	a := LocalTrialConfigAdmission{ID: id}
	s := &authenticatedTrialPolicyAuthority{id: id, head: func(context.Context) (int64, error) { return 7, nil },
		capture: func(context.Context, string, time.Time) (authenticatedTrialSnapshot, error) {
			t.Fatal("invalid caller reached original proof")
			return authenticatedTrialSnapshot{}, enrollment.ErrDenied
		}}
	if _, ok := any(s).(LocalTrialConfigAuthority); ok {
		t.Fatal("POLICY inherited CONFIG write capability")
	}
	now := time.UnixMilli(1900000001001)
	for _, in := range []struct {
		ctx context.Context
		id  string
		now time.Time
	}{
		{nil, id, now}, {ctx, id, now}, {t.Context(), "other", now}, {t.Context(), id, time.UnixMilli(0)},
	} {
		if got, err := s.CapturePolicyAdmission(in.ctx, in.id, in.now); got != (LocalTrialConfigAdmission{}) || !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("invalid caller could capture admission")
		}
	}
	if s.LockPolicyAdmission(t.Context(), &sql.Tx{}, a, now) == nil {
		t.Fatal("unobserved admission accepted")
	}
	s.first.Store(&authenticatedTrialSnapshot{admission: a})
	if s.LockPolicyAdmission(t.Context(), nil, a, now) == nil || s.LockPolicyAdmission(ctx, &sql.Tx{}, a, now) == nil ||
		s.LockPolicyAdmission(t.Context(), &sql.Tx{}, LocalTrialConfigAdmission{}, now) == nil {
		t.Fatal("unowned, cancelled or substituted admission accepted")
	}
	raw, err := json.Marshal(s)
	if err != nil || string(raw) != "{}" || strings.Contains(fmt.Sprintf("%#v %+v", s, s), id) {
		t.Fatal("POLICY authority leaked private evidence")
	}
}

func TestLocalTrialPolicyAuthorityReopensAndPinsEveryCapture(t *testing.T) {
	m := trialMetadataFixture()
	m.until, m.admittedUntil, m.principalUntil = m.requestedAt+60000, m.requestedAt+70000, m.requestedAt+80000
	m.baselineOffline = m.requestedAt + 120000
	m.policyEpoch, m.policyFloor, m.deviceFloor = m.epoch, 2, 2
	p := trialClockPolicyForTest(1, 30000, 10000)
	scope := LocalTrialConfigScope{AdmissionID: m.admission, ServiceAuthority: identity.Hash([]byte("fixture service"))}
	at := time.UnixMilli(m.requestedAt + 1)
	expected, err := (&authenticatedTrialAuthority{scope: scope, clock: p}).prepare(m, at)
	if err != nil {
		t.Fatal(err)
	}
	expected.Binding.ProposalHash = identity.Hash([]byte("original proposal"))
	expected.Binding.BaselineAuthorityUntilMs = m.baselineOffline
	original := authenticatedTrialSnapshot{
		admission: expected, metadata: m,
		plan: localTrialClockPlan{created: m.requestedAt, trialUntil: expected.TrialUntilMs, restoreUntil: expected.RestoreUntilMs,
			trialAuthority: m.until, accountUntil: m.baselineOffline + 1000, offlineUntil: m.baselineOffline,
			policyHash: p.hash, snapshotHash: identity.Hash(localTrialClockSnapshot(m))},
		verified: enrollment.LocalTrialBaselineResult{UntilMs: m.baselineOffline, PublicationCiphertextHash: identity.Hash([]byte("publication"))},
	}
	current, epoch := original, m.epoch
	denied := false
	calls := 0
	s := &authenticatedTrialPolicyAuthority{id: m.admission, clock: p, head: func(context.Context) (int64, error) { return epoch, nil },
		capture: func(ctx context.Context, id string, now time.Time) (authenticatedTrialSnapshot, error) {
			calls++
			if end, ok := ctx.Deadline(); !ok || time.Until(end) > 5*time.Second || id != m.admission {
				t.Fatal("unbounded or foreign capture")
			}
			if denied {
				return current, enrollment.ErrDenied
			}
			return current, nil
		}}
	capture := func(now time.Time, want bool) {
		t.Helper()
		before := calls
		got, err := s.CapturePolicyAdmission(t.Context(), m.admission, now)
		if calls != before+1 || want && (got != expected || err != nil) || !want && (got != (LocalTrialConfigAdmission{}) || err == nil) {
			t.Fatal("stale approval, stale pin or unexpected capture response", err)
		}
	}
	capture(at, true)
	capture(at.Add(time.Second), true)
	denied = true
	capture(at, false)
	denied = false
	epoch++
	capture(at, false)
	epoch = m.epoch
	for _, change := range []func(*authenticatedTrialSnapshot){
		func(v *authenticatedTrialSnapshot) {
			v.admission.Binding.ProposalHash = identity.Hash([]byte("other proposal"))
		},
		func(v *authenticatedTrialSnapshot) {
			v.verified.PublicationCiphertextHash = identity.Hash([]byte("other publication"))
		},
		func(v *authenticatedTrialSnapshot) { v.plan.accountUntil++ },
		func(v *authenticatedTrialSnapshot) {
			v.metadata.activationGeneration++
			v.plan.snapshotHash = identity.Hash(localTrialClockSnapshot(v.metadata))
		},
	} {
		current = original
		change(&current)
		capture(at, false)
	}
	current = original
	capture(time.UnixMilli(expected.TrialUntilMs), false)
	capture(at, true)
}
