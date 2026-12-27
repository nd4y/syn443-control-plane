package enrollment

import (
	"testing"
	"time"
)

func TestPreviousPublicationPreservesOnlyOneApprovedBinding(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	old := &PreviousDevice{Issuer: "https://identity.example.invalid/realms/previous", Subject: "member", DeviceID: "known", Thumbprint: "proof", Until: now.Unix() + 600}
	owner := Owner(old.Issuer, old.Subject)
	grant := Grant{Issuer: old.Issuer, Subject: old.Subject, DeviceLimit: 1, Until: old.Until}
	check := func(g Grant, who, device, key string, approved bool, at time.Time) bool {
		return old.allowedPublication(g, who, device, key, approved, at)
	}
	if !check(grant, owner, "known", "proof", true, now) {
		t.Fatal("approved device blocked")
	}
	if check(grant, owner, "other", "proof", true, now) || check(grant, owner, "known", "other", true, now) ||
		check(grant, owner, "known", "proof", false, now) || check(grant, "other", "known", "proof", true, now) ||
		check(grant, owner, "known", "proof", true, now.Add(600*time.Second)) {
		t.Fatal("binding or expiry not enforced")
	}
	for _, change := range []func(*Grant){
		func(g *Grant) { g.Until++ }, func(g *Grant) { g.Subject = "someone-else" }, func(g *Grant) { g.DeviceLimit = 2 },
	} {
		other := grant
		change(&other)
		if check(other, owner, "known", "proof", true, now) {
			t.Fatal("previous grant widened")
		}
	}
	grant.Issuer = "https://identity.example.invalid/realms/primary"
	primary := Owner(grant.Issuer, grant.Subject)
	if !check(grant, primary, "new", "different", false, now) || check(grant, primary, "known", "different", true, now) ||
		check(grant, primary, "new", "proof", true, now) || check(grant, owner, "new", "different", true, now) {
		t.Fatal("overlapping or displaced primary binding")
	}
}
