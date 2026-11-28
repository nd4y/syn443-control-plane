//go:build postgres

package invitation

import (
	"os"
	"testing"
)

func TestSQLPendingPhoneCodeSurvivesOwnerUpgrade(t *testing.T) {
	f := newFixture(t)
	previous, err := os.ReadFile(os.Getenv("SYN443_TEST_PREVIOUS_INVITATION_SQL"))
	if err != nil {
		t.Fatal("previous release schema fixture required", err)
	}
	// Only the disposable invitation suite uses this database. Restore the
	// current migration even if an assertion on the historical row fails.
	t.Cleanup(func() {
		if _, err := fixtureOwner.Exec(Schema + "\n" + Roles); err != nil {
			t.Errorf("restore fixture schema: %v", err)
		}
	})
	if _, err := fixtureOwner.Exec("ALTER TABLE managed_invitations DROP COLUMN pair_failure_requests;\n" + string(previous)); err != nil {
		t.Fatal(err)
	}
	claim, _ := f.claim(t, f.issue(t))
	for range 2 {
		if _, err := fixtureOwner.Exec(Schema + "\n" + Roles); err != nil {
			t.Fatal(err)
		}
	}
	requirePairAttemptCount(t, claim.ID, 0)
	value, err := f.adminCall(t, "invite.get", Mutation{ID: claim.ID})
	requireInvitationWithoutPairCode(t, value, err, claim.ID, "pending_approval", claim.Version)
	value, err = f.adminCall(t, "invite.approve", Approval{
		ID: claim.ID, Version: claim.Version, Thumbprint: pairTestThumbprint(t, f.phone), PairCode: claim.PairCode,
	})
	requireInvitationWithoutPairCode(t, value, err, claim.ID, "provisioning", claim.Version+1)
}
