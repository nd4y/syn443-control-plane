package deviceprovisioning

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

func trialClockPolicyForTest(version, trial, reserve int64) localTrialClockPolicy {
	return localTrialClockPolicy{version, trial, reserve, identity.Hash([]byte(fmt.Sprintf(`{"reserveMs":%d,"trialMs":%d,"version":%d}`, reserve, trial, version)))}
}

func TestLocalTrialClockRequiresExplicitWholeSecondPolicyAndExactHash(t *testing.T) {
	for _, p := range []localTrialClockPolicy{trialClockPolicyForTest(1, 30000, 10000), trialClockPolicyForTest(localtrial.MaxInteger, 120000, 120000)} {
		if _, err := p.bytes(); err != nil {
			t.Fatal("valid explicit bounds", err)
		}
	}
	for _, p := range []localTrialClockPolicy{{}, trialClockPolicyForTest(0, 30000, 10000), trialClockPolicyForTest(1, 29999, 10000), trialClockPolicyForTest(1, 31001, 10000), trialClockPolicyForTest(1, 120001, 10000), trialClockPolicyForTest(1, 30000, 9999), trialClockPolicyForTest(1, 30000, 120001), {1, 30000, 10000, identity.Hash([]byte("different policy"))}} {
		if _, err := p.bytes(); err == nil {
			t.Fatal("invalid or implicit policy accepted")
		}
	}
}

func TestLocalTrialClockProjectionKeepsOriginalOriginAndIndependentRestoreCeilings(t *testing.T) {
	m := localTrialAdmissionMetadata{requestedAt: 100000, until: 200000, baselineOffline: 400000}
	p := trialClockPolicyForTest(1, 30000, 10000)
	raw := localTrialClockSnapshot(m)
	plan := localTrialClockPlan{100000, 130000, 140000, 200000, 300000, 400000, p.hash, identity.Hash(raw)}
	if !plan.matches(m, p, raw, time.UnixMilli(110000)) {
		t.Fatal("valid fixed clock")
	}
	for _, change := range []func(*localTrialClockPlan){func(v *localTrialClockPlan) { v.created++ }, func(v *localTrialClockPlan) { v.trialUntil++ }, func(v *localTrialClockPlan) { v.restoreUntil++ }, func(v *localTrialClockPlan) { v.trialAuthority = v.trialUntil }, func(v *localTrialClockPlan) { v.accountUntil = v.restoreUntil }, func(v *localTrialClockPlan) { v.offlineUntil = v.restoreUntil }, func(v *localTrialClockPlan) { v.snapshotHash = identity.Hash([]byte("other")) }} {
		changed := plan
		change(&changed)
		if changed.matches(m, p, raw, time.UnixMilli(110000)) {
			t.Fatal("changed or equality-bound clock accepted")
		}
	}
	if plan.matches(m, p, raw, time.UnixMilli(plan.trialUntil)) || plan.matches(m, trialClockPolicyForTest(2, 30000, 10000), raw, time.UnixMilli(110000)) {
		t.Fatal("expiry or policy refresh accepted")
	}
	if fmt.Sprint(plan) != "LocalTrialClockPlan([private])" {
		t.Fatal("private plan leaked")
	}
}

func TestLocalTrialClockStorageCannotRunWithoutOwnedTransactionAndMetadata(t *testing.T) {
	for _, ctx := range []context.Context{nil, context.Background()} {
		if p, err := retainLocalTrialClockPlan(ctx, nil, localTrialAdmissionMetadata{}, trialClockPolicyForTest(1, 30000, 10000), time.Now()); err == nil || p != (localTrialClockPlan{}) {
			t.Fatal("unowned storage succeeded")
		}
	}
}
