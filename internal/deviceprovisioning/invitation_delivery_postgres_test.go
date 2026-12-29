//go:build postgres

package deviceprovisioning

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
)

// Only the unlocked receipt read in Ready is interrupted. Expiry, the pending
// queue, failure recording and subsequent transactions keep their own contexts.
type invitationReviewInterruption struct{ reads atomic.Int32 }

func (i *invitationReviewInterruption) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(q.SQL, "SELECT id,owner,version,expires,") &&
		strings.HasSuffix(q.SQL, " FROM managed_invitations WHERE id=$1") && i.reads.Add(1) == 1 {
		interrupted, cancel := context.WithCancel(ctx)
		cancel()
		return interrupted
	}
	return ctx
}

func (*invitationReviewInterruption) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {
}

func TestSQLPublisherDistinguishesUnavailableReviewFromChangedAuthority(t *testing.T) {
	ctx := t.Context()
	review := func(f *fixture, state invitation.ClaimState) invitation.View {
		t.Helper()
		value, err := f.adminCall(t, "invite.get", invitation.Mutation{ID: state.ID, Version: 1})
		view, ok := value.(invitation.View)
		thumb, keyErr := identity.PublicJWK(&f.phone.PublicKey).Thumbprint()
		if err != nil || !ok || keyErr != nil || view.ID != state.ID || view.Owner != f.owner || view.Thumbprint != thumb {
			t.Fatal("invitation review lost the original claim")
		}
		return view
	}
	checkDeferred := func(f *fixture, state invitation.ClaimState, code string) {
		t.Helper()
		view := review(f, state)
		if view.State != "provisioning" || view.Error != code || view.Device != "" {
			t.Fatal("pending invitation reported the wrong failure")
		}
		var unchanged bool
		err := fixtureOwner.QueryRowContext(ctx, `SELECT device IS NULL AND approval_receipt IS NOT NULL
 AND claim_jkt=$2 AND publication_error=$3 AND retry_after=$4
 AND NOT EXISTS (SELECT 1 FROM identity_devices) AND NOT EXISTS (SELECT 1 FROM identity_sessions)
 FROM managed_invitations WHERE id=$1`, state.ID, view.Thumbprint, code, f.now.Unix()+30).Scan(&unchanged)
		if err != nil || !unchanged {
			t.Fatal("deferred approval changed its binding or retry deadline")
		}
	}

	f := newFixture(t)
	bridge, _, _ := f.bridge(t)
	state := f.approved(t)
	if fixtureSignerDSN == "" {
		t.Fatal("missing publisher fixture")
	}
	config, err := pgx.ParseConfig(fixtureSignerDSN)
	if err != nil {
		t.Fatal("invalid publisher fixture")
	}
	interruption := new(invitationReviewInterruption)
	config.Tracer = interruption
	db := stdlib.OpenDB(*config)
	defer db.Close()
	// Keep the fixture's envelope reader, isolating the tracer from shared pools.
	signer := *f.signer
	signer.DB = db
	if signer.RuntimeRole(ctx, "syn443_identity_publisher") != nil {
		t.Fatal("unexpected invitation review role")
	}
	bridge.Invitations = &signer
	if bridge.Prepare(ctx, f.now) != nil || interruption.reads.Load() != 1 {
		t.Fatal("first review did not isolate the interrupted read")
	}
	checkDeferred(f, state, "temporarily_unavailable")
	if bridge.Prepare(ctx, f.now.Add(29*time.Second)) != nil || interruption.reads.Load() != 1 {
		t.Fatal("ineligible invitation was reviewed during backoff")
	}
	checkDeferred(f, state, "temporarily_unavailable")

	f.now = f.now.Add(31 * time.Second)
	if bridge.Prepare(ctx, f.now) != nil || interruption.reads.Load() != 2 {
		t.Fatal("eligible invitation did not resume review")
	}
	var bound bool
	err = fixtureOwner.QueryRowContext(ctx, `SELECT i.retry_after=0 AND i.publication_error=''
 AND d.owner=i.owner AND d.jkt=i.claim_jkt AND d.active AND NOT d.approved
 AND (SELECT count(*) FROM identity_devices)=1 AND NOT EXISTS (SELECT 1 FROM identity_sessions)
 FROM managed_invitations i JOIN identity_devices d ON d.id=i.device WHERE i.id=$1`, state.ID).Scan(&bound)
	if err != nil || !bound {
		t.Fatal("binding retained the failure or changed the approved claim")
	}
	publisher := enrollment.Publisher{Store: bridge.Identity, Verifier: f.v, Grants: bridge.Grants,
		Key: f.key, KeyID: "fixture-root", Origin: f.verification().IdentityOrigin, InvitationApproval: bridge}
	if publisher.RunOnce(ctx, f.now) != nil {
		t.Fatal("publication after restored review failed")
	}
	view := review(f, state)
	if view.State != "ready" || view.Device == "" || view.Error != "" {
		t.Fatal("recovered invitation did not publish normally")
	}

	// A separate fixture has a valid receipt but no longer has a matching grant.
	other := newFixture(t)
	missing, _, _ := other.bridge(t)
	approved := other.approved(t)
	missing.Grants = nil
	if missing.Prepare(ctx, other.now) != nil {
		t.Fatal("missing grant interrupted queue processing")
	}
	checkDeferred(other, approved, "authorization_changed")
}
