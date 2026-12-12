package deviceprovisioning

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestLocalTrialPolicyClockRequiresExactOriginalSnapshotAndPlan(t *testing.T) {
	m := trialMetadataFixture()
	m.until, m.admittedUntil, m.principalUntil = m.requestedAt+65000, m.requestedAt+70000, m.requestedAt+90000
	m.baselineOffline = m.requestedAt + 150000
	p := trialClockPolicyForTest(5, 30000, 60000)
	first := localTrialClockPlan{created: m.requestedAt, trialUntil: m.requestedAt + 30000, restoreUntil: m.requestedAt + 90000,
		trialAuthority: m.until, accountUntil: m.requestedAt + 140000, offlineUntil: m.baselineOffline,
		policyHash: p.hash, snapshotHash: identity.Hash(localTrialClockSnapshot(m))}
	at := time.UnixMilli(first.created)
	if !validLocalTrialPolicyClock(m, p, first, at) || !validLocalTrialPolicyClock(m, p, first, time.UnixMilli(first.trialUntil-1)) {
		t.Fatal("original plan allows restoration beyond the short trial grant")
	}
	for _, ms := range []int64{first.created - 1, first.trialUntil, first.restoreUntil} {
		if validLocalTrialPolicyClock(m, p, first, time.UnixMilli(ms)) {
			t.Fatal("nonexclusive clock window")
		}
	}
	for _, mutate := range []func(*localTrialAdmissionMetadata){
		func(x *localTrialAdmissionMetadata) { x.sessionGeneration++ },
		func(x *localTrialAdmissionMetadata) { x.accountFloor++ },
		func(x *localTrialAdmissionMetadata) { x.deviceFloor++ },
		func(x *localTrialAdmissionMetadata) { x.activationGeneration++ },
		func(x *localTrialAdmissionMetadata) { x.receiptHash = identity.Hash([]byte("other receipt")) },
	} {
		changed := m
		mutate(&changed)
		if !changed.valid(m.admission, m.epoch, at) || validLocalTrialPolicyClock(changed, p, first, at) {
			t.Fatal("well-formed foreign snapshot accepted")
		}
	}
	bad := p
	bad.version++
	if validLocalTrialPolicyClock(m, bad, first, at) || validLocalTrialPolicyClock(m, trialClockPolicyForTest(6, 30000, 60000), first, at) {
		t.Fatal("implicit policy rotation accepted")
	}
	changed := first
	changed.accountUntil = changed.restoreUntil
	if validLocalTrialPolicyClock(m, p, changed, at) {
		t.Fatal("restoration at account expiry accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if lockLocalTrialPolicyClockPlan(ctx, &sql.Tx{}, m, p, first, at) == nil ||
		lockLocalTrialPolicyClockPlan(t.Context(), nil, m, p, first, at) == nil {
		t.Fatal("admitted cancelled or unowned transaction")
	}
}
