package catalog

import (
	"bytes"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/subscriptions"
)

func TestLocalTrialSelectionFenceDropsProfilesAndPreservesDependencies(t *testing.T) {
	if (*PreparedSelection)(nil).TrialLockOnly() != nil {
		t.Fatal("nil source acquired a lock")
	}
	ref := ProfileReference{SourceID: "synthetic-source", ProfileID: "synthetic-profile"}
	dep := SelectionDependency{SourceID: ref.SourceID, SourceRevision: 7, SnapshotID: "snapshot", SnapshotHash: "hash",
		ShareRevision: 3, ResourceRevision: 5, ValidUntil: 1900000000}
	for _, limit := range []int{64, 500} {
		source := &PreparedSelection{
			store: &Store{}, target: SelectionTarget{Owner: "synthetic", Device: "device"}, mode: "wifi",
			refs: []ProfileReference{ref}, dependencies: []SelectionDependency{dep}, until: dep.ValidUntil, validationLimit: limit,
			profiles: map[ProfileReference]subscriptions.Profile{ref: {ID: ref.ProfileID, Outbound: []byte("{}")}},
		}
		fence := source.TrialLockOnly()
		if fence == nil || fence == source || fence.profiles != nil || fence.store != source.store || fence.target != source.target ||
			fence.mode != source.mode || fence.until != source.until || fence.validationLimit != limit {
			t.Fatal("lock retained profiles or changed source authorization")
		}
		if profile, ok := fence.Profile(ref); ok || len(profile.Outbound) != 0 {
			t.Fatal("a lock returned source bytes")
		}
		if profile, ok := source.Profile(ref); !ok || !bytes.Equal(profile.Outbound, []byte("{}")) {
			t.Fatal("the copy changed the original selection")
		}
		source.refs[0] = ProfileReference{}
		source.dependencies[0] = SelectionDependency{}
		if len(fence.refs) != 1 || fence.refs[0] != ref || len(fence.dependencies) != 1 || fence.dependencies[0] != dep {
			t.Fatal("lock reused mutable source slices")
		}
	}
}
