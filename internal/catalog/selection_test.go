package catalog

import (
	"fmt"
	"github.com/nd4y/syn443-control-plane/internal/subscriptions"
	"testing"
	"time"
)

func TestSourceSelectionValidityAndInputBounds(t *testing.T) {
	now := time.Unix(1800000000, 0)
	target := SelectionTarget{"user-a", "device-a"}
	refs := []ProfileReference{{"source-a", "profile-a"}}
	if validSelection(target, refs, "wifi", now.Unix()+1, now) != nil {
		t.Fatal("valid selection rejected")
	}
	for _, bad := range []struct {
		target SelectionTarget
		refs   []ProfileReference
		mode   string
		until  int64
	}{
		{SelectionTarget{}, refs, "wifi", now.Unix() + 1}, {target, nil, "wifi", now.Unix() + 1}, {target, append(refs, refs...), "wifi", now.Unix() + 1}, {target, []ProfileReference{{"bad/source", "a"}}, "wifi", now.Unix() + 1}, {target, []ProfileReference{{"source-a", "bad/profile"}}, "wifi", now.Unix() + 1}, {target, refs, "unknown", now.Unix() + 1}, {target, refs, "wifi", now.Unix()}, {target, refs, "wifi", now.Unix() + 604801}, {target, make([]ProfileReference, 65), "wifi", now.Unix() + 1},
	} {
		if validSelection(bad.target, bad.refs, bad.mode, bad.until, now) == nil {
			t.Fatal("invalid selection input admitted")
		}
	}
	many := []ProfileReference{}
	for i := 0; i < 33; i++ {
		many = append(many, ProfileReference{fmt.Sprintf("source-%d", i), "profile-a"})
	}
	if validSelection(target, many, "wifi", now.Unix()+1, now) == nil {
		t.Fatal("source count budget bypassed")
	}
	s := sourceExample(now)
	s.Revision = 1
	s.ActiveSnapshot = "snapshot-a"
	s.AccessState = "allowed"
	snapshot := Snapshot{ID: s.ActiveSnapshot, SourceID: s.ID, SourceRevision: 1, State: "active", ObservedAt: now.Unix(), ValidUntil: now.Unix() + 600}
	if until, e := sourceSelectionValid(s, snapshot, "wifi", now); e != nil || until != snapshot.ValidUntil {
		t.Fatal("valid permitted snapshot rejected", e)
	}
	for _, change := range []func(*Source, *Snapshot){func(s *Source, _ *Snapshot) { s.Enabled = false }, func(s *Source, _ *Snapshot) { s.ActiveSnapshot = "" }, func(s *Source, _ *Snapshot) { s.AccessState = "revoked" }, func(_ *Source, p *Snapshot) { p.ID = "other" }, func(_ *Source, p *Snapshot) { p.SourceID = "other" }, func(_ *Source, p *Snapshot) { p.State = "quarantined" }, func(_ *Source, p *Snapshot) { p.SourceRevision = 2 }, func(_ *Source, p *Snapshot) { p.ObservedAt = now.Unix() + 31 }, func(_ *Source, p *Snapshot) { p.Quota = subscriptions.Quota{Known: true, Used: 10, Limit: 10} }, func(_ *Source, p *Snapshot) { p.ValidUntil = now.Unix() }, func(_ *Source, p *Snapshot) { p.Quota.ExpiresAt = now.Unix() }} {
		a, b := s, snapshot
		if a.Revision == 0 {
			a.Revision = 1
		}
		change(&a, &b)
		if _, e := sourceSelectionValid(a, b, "wifi", now); e == nil {
			t.Fatal("unusable snapshot admitted")
		}
	}
	s.Revision = 1
	snapshot.Quota.ExpiresAt = now.Unix() + 10
	if until, e := sourceSelectionValid(s, snapshot, "wifi", now); e != nil || until != now.Unix()+10 {
		t.Fatal("upstream expiry not clamped")
	}
	if _, e := sourceSelectionValid(s, snapshot, "cellular", now); e == nil {
		t.Fatal("network mode grant bypassed")
	}
}

func TestSelectionSubscriptionExpiryRequiresExplicitSafeProviderDeadline(t *testing.T) {
	const deadline int64 = 1800000300
	target := SelectionTarget{"owner", "device"}
	source := Source{Owner: target.Owner, Mode: "device", FetchDeviceID: target.Device, Revision: 2}
	snapshot := Snapshot{ID: "current", SourceRevision: 2, ValidUntil: deadline}
	confirmed := true
	check := func(want int64) {
		t.Helper()
		var limit subscriptionLimit
		limit.include(target, source, snapshot, confirmed)
		if got := limit.atDeadline(deadline); got != want {
			t.Fatalf("provider deadline: got %d, want %d", got, want)
		}
	}
	check(0)
	snapshot.Quota = subscriptions.Quota{Known: true, Limit: 120, Used: 90}
	check(0)
	snapshot.Quota.ExpiresAt = deadline
	confirmed = false
	check(0)
	confirmed = true
	check(deadline * 1000)
	snapshot.Quota.ExpiresAt++
	check(0)
	snapshot.Quota.ExpiresAt = deadline
	source.Revision++
	check(0)
	source.Revision--
	source.Mode = "manual"
	check(0)

	const last = 9007199254740991 / 1000
	if got := (subscriptionLimit{earliest: last}).atDeadline(last); got != last*1000 {
		t.Fatal("safe boundary rejected")
	}
	for _, seconds := range []int64{-1, 0, last + 1, 1<<63 - 1} {
		if got := (subscriptionLimit{earliest: seconds}).atDeadline(seconds); got != 0 {
			t.Fatal("unsafe subscription date", seconds)
		}
	}
}

func TestSelectionQuotaRequiresPositiveProviderEvidenceWithoutChangingAccess(t *testing.T) {
	const fields = `"known":true,"used":2,"limit":10,"observedAt":1800000000,"expiresAt":1800000300`
	want := subscriptions.Quota{Known: true, Used: 2, Limit: 10, ObservedAt: 1800000000, ExpiresAt: 1800000300}
	for _, suffix := range []string{"", `,"providerExpiry":null`, `,"providerExpiry":false`, `,"providerExpiry":"true"`, `,"providerExpiry":1`, `,"providerExpiry":true`} {
		q, confirmed, err := selectionQuota([]byte("{" + fields + suffix + "}"))
		if err != nil || q != want || confirmed != (suffix == `,"providerExpiry":true`) {
			t.Fatalf("unexpected access limit or provider evidence for %q: %v", suffix, err)
		}
	}
	for _, raw := range []string{
		`{"known":false,"observedAt":1800000000,"expiresAt":1800000300,"providerExpiry":true}`,
		`{"known":true,"expiresAt":1800000300,"providerExpiry":true}`,
		`{"known":true,"observedAt":1800000000,"expiresAt":0,"providerExpiry":true}`,
	} {
		if _, confirmed, err := selectionQuota([]byte(raw)); err != nil || confirmed {
			t.Fatal("incomplete quota confirmed an expiry", err)
		}
	}
	if _, _, err := selectionQuota([]byte(`{"expiresAt":"bad","providerExpiry":true}`)); err == nil {
		t.Fatal("invalid access data was accepted")
	}
}
