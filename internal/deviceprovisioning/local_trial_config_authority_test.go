package deviceprovisioning

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestAuthenticatedTrialScopePreservesOriginalDeadlinesAndIndependentBounds(t *testing.T) {
	m := trialMetadataFixture()
	m.until, m.admittedUntil, m.principalUntil = m.requestedAt+60000, m.requestedAt+70000, m.requestedAt+80000
	m.baselineOffline = m.requestedAt + 120000
	m.policyEpoch, m.policyFloor, m.deviceFloor = m.epoch, 2, 2
	scope := LocalTrialConfigScope{AdmissionID: m.admission, ServiceAuthority: identity.Hash([]byte("fixture service"))}
	s := &authenticatedTrialAuthority{scope: scope, clock: trialClockPolicyForTest(1, 30000, 10000)}
	at := time.UnixMilli(m.requestedAt + 1)
	got, err := s.prepare(m, at)
	if err != nil || got.ID != m.admission || got.CreatedAtMs != m.requestedAt || got.TrialUntilMs != m.requestedAt+30000 ||
		got.RestoreUntilMs != m.requestedAt+40000 || got.Binding.SecurityEpoch != m.epoch || got.Binding.RevocationFloor != m.policyFloor ||
		got.Binding.AuthorizationBinding != identity.Hash([]byte(m.key+"\x00"+m.grant)) || got.Binding.CandidateContentHash != "" {
		t.Fatal("could not project the exact current admission", err)
	}
	if retry, err := s.prepare(m, time.UnixMilli(got.TrialUntilMs-1)); err != nil || retry != got {
		t.Fatal("a retry moved the original authority or clock")
	}
	if _, err := s.prepare(m, time.UnixMilli(got.TrialUntilMs)); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("trial deadline was inclusive")
	}
	for _, change := range []func(*localTrialAdmissionMetadata){
		func(v *localTrialAdmissionMetadata) { v.epoch++ },
		func(v *localTrialAdmissionMetadata) { v.policyEpoch++ },
		func(v *localTrialAdmissionMetadata) { v.policyEpoch, v.policyFloor = 0, 0 },
		func(v *localTrialAdmissionMetadata) { v.until = got.TrialUntilMs },
		func(v *localTrialAdmissionMetadata) {
			v.until, v.admittedUntil, v.baselineOffline = got.TrialUntilMs+1, got.RestoreUntilMs, got.RestoreUntilMs
		},
	} {
		other := m
		change(&other)
		if !other.valid(m.admission, other.epoch, at) {
			t.Fatal("mutation must independently satisfy the admission metadata contract")
		}
		if value, err := s.prepare(other, at); !errors.Is(err, enrollment.ErrDenied) || value != (LocalTrialConfigAdmission{}) {
			t.Fatal("unrepresentable baseline domains or insufficient restore time accepted")
		}
	}
	// Projection alone confers no authority. A live counter is never a
	// revision and replacing the signed floor with it could omit revocations.
	for _, floors := range [][3]int64{{0, 1, 2}, {1, m.baselineRevision + 1, 2}, {2, 1, 1}} {
		other := m
		other.policyFloor, other.accountFloor, other.deviceFloor = floors[0], floors[1], floors[2]
		want := got
		want.Binding.RevocationFloor = other.policyFloor
		if projected, err := s.prepare(other, at); err != nil || projected != want {
			t.Fatal("projection changed the signed policy floor or confused it with a holder counter", err)
		}
	}
	for _, value := range []any{scope, s} {
		raw, err := json.Marshal(value)
		if err != nil || string(raw) != "{}" || strings.Contains(fmt.Sprintf("%#v %+v", value, value), m.admission) {
			t.Fatal("authority leaked admission metadata")
		}
	}
}
