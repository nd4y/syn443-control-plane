//go:build postgres

package deviceprovisioning

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

func ordinaryLocalTrialBaseline(t *testing.T) (*trialAdmissionFixture, *enrollment.StoredLocalTrialBaselineVerifier, enrollment.LocalTrialBaselineEvidence) {
	t.Helper()
	ctx := t.Context()
	started := time.Now()
	fixture := newFixture(t)
	fixture.grantEpoch = 7
	fixture.grantFloor = 1
	n := networkFixtureWithGrant(t, fixture)
	if err := n.publisher.RunOnce(ctx, n.f.now); err != nil {
		t.Fatal("ordinary Publisher did not issue the fixture's own policy", err)
	}
	if _, err := fixtureOwner.ExecContext(ctx, enrollment.RouteDiagnosticActivationReadSchema); err != nil {
		t.Fatal("install existing restricted Enrollment reader in the test database", err)
	}
	if _, err := fixtureOwner.ExecContext(ctx, `TRUNCATE managed_support_status_epoch; INSERT INTO managed_support_status_epoch VALUES(true,7)`); err != nil {
		t.Fatal("seed the independently observed epoch for the disposable test", err)
	}
	t.Cleanup(func() {
		if _, err := fixtureOwner.Exec(`TRUNCATE managed_support_status_epoch`); err != nil {
			t.Error("clear the disposable epoch fixture", err)
		}
	})
	raw, status := n.f.deviceCall(t, n.deviceStore, "/v1/invitations/complete", n.claim, identity.Hash([]byte("synthetic trial baseline session")))
	var complete invitation.Completion
	if status != http.StatusOK || identity.Decode(raw, &complete, true) != nil {
		t.Fatal("ordinary device enrollment did not return its bound session", status)
	}
	f := &trialAdmissionFixture{n: n, device: n.f.invitationAPI(t, n.deviceStore), session: complete.Session, started: started}
	f.head.Store(7)
	f.device.Clock = f.now
	reply := f.deviceCall(t, http.MethodGet, "/v1/device/policy", nil, n.f.phone, true)
	if reply.Code != http.StatusOK {
		t.Fatal("device could not fetch the ordinary signed policy", reply.Code)
	}
	signed, err := policy.VerifyBound(reply.Body.String(), f.device.Roots, n.target.Device, n.target.Thumbprint, f.now())
	if err != nil || signed.SchemaVersion != 2 || signed.SecurityEpoch != fixture.grantEpoch || signed.RevocationFloor != fixture.grantFloor {
		t.Fatal("ordinary Publisher signature did not bind the authorized grant template", err)
	}
	hash := identity.Hash(reply.Body.Bytes())
	activation, err := json.Marshal(enrollment.ActivationReport{Version: 1, PolicyRevision: signed.Revision,
		EnvelopeHash: hash, ActivationGeneration: 11, Outcome: "committed", ActivePolicyRevision: signed.Revision})
	if err != nil {
		t.Fatal("encode exact ordinary policy acknowledgement", err)
	}
	if response := f.deviceCall(t, http.MethodPost, "/v1/device/policy/status", activation, n.f.phone, true); response.Code != http.StatusNoContent {
		t.Fatal("device did not acknowledge the ordinary signed policy", response.Code)
	}
	var accountUntil int64
	if err := fixtureOwner.QueryRowContext(ctx, `SELECT valid_until*1000 FROM identity_accounts WHERE owner=$1`, n.target.Owner).Scan(&accountUntil); err != nil {
		t.Fatal("read the ordinary test account's existing lease", err)
	}
	verified, err := enrollment.NewStoredLocalTrialBaselineVerifier(ctx, n.deviceStore, f.epoch,
		func(context.Context) (time.Time, error) { return f.now(), nil }, f.device.Roots)
	if err != nil {
		t.Fatal("use the actual restricted Enrollment verifier", err)
	}
	evidence := enrollment.LocalTrialBaselineEvidence{Device: n.target.Device, KeyThumbprint: n.target.Thumbprint, GrantHash: n.target.GrantHash,
		AuthorizationBinding: identity.Hash([]byte(n.target.Thumbprint + "\x00" + n.target.GrantHash)), EnvelopeHash: hash, ContentHash: signed.ContentHash,
		Revision: signed.Revision, Generation: 11, SecurityEpoch: signed.SecurityEpoch, RevocationFloor: signed.RevocationFloor,
		NotBeforeMs: signed.NotBeforeMs, OfflineUntilMs: signed.OfflineUntilMs, AuthorityUntilMs: min(accountUntil, signed.OfflineUntilMs),
		RestoreUntilMs: f.now().Add(90 * time.Second).UnixMilli()}
	return f, verified, evidence
}

func TestLocalTrialOrdinaryPublisherBaselineEligibilityUsesLiveEpochAndFloor(t *testing.T) {
	for _, name := range []string{"natural-floor-mismatch", "fixture-aligned-then-floor-advanced", "fixture-aligned-then-epoch-advanced"} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			f, verifier, evidence := ordinaryLocalTrialBaseline(t)
			m := f.n.target
			before := joinedTrialOrdinarySnapshot(t, m.Device)
			effectiveFloor := func() int64 {
				t.Helper()
				var actual int64
				err := fixtureOwner.QueryRowContext(ctx, `SELECT greatest(a.floor,d.floor)
 FROM managed_support_status_account_floors a,managed_support_status_device_floors d WHERE a.owner=$1 AND d.device=$2`, m.Owner, m.Device).Scan(&actual)
				if err != nil {
					t.Fatal("read naturally allocated support authority floors", err)
				}
				return actual
			}
			if effectiveFloor() <= evidence.RevocationFloor {
				t.Fatal("expected normal holder floor to exceed a validated ordinary grant floor")
			}
			denied := func() {
				t.Helper()
				if got, err := verifier.VerifyLocalTrialBaseline(ctx, evidence, f.now()); !errors.Is(err, enrollment.ErrDenied) || got != (enrollment.LocalTrialBaselineResult{}) {
					t.Fatal("live authority mismatch yielded a current baseline snapshot", err)
				}
				if joinedTrialOrdinarySnapshot(t, m.Device) != before {
					t.Fatal("baseline verification changed ordinary publication or acknowledgement")
				}
			}
			denied()
			if name == "natural-floor-mismatch" {
				// v2 above cannot represent the independently allocated counter.
				// v3 authenticates both without aligning either database row.
				original := evidence
				evidence.HolderFloor = effectiveFloor()
				snapshot, err := verifier.VerifyLocalTrialBaseline(ctx, evidence, f.now())
				if err != nil || snapshot.UntilMs <= evidence.RestoreUntilMs || !archiveAdmissionDigest(snapshot.PublicationCiphertextHash) {
					t.Fatal("ordinary baseline with independent holder floor was rejected", err)
				}
				evidence.HolderFloor++
				denied()
				evidence.HolderFloor--
				evidence.RevocationFloor--
				denied()
				evidence.RevocationFloor = original.RevocationFloor
				evidence.SecurityEpoch++
				denied()
				evidence.SecurityEpoch--
				if replay, err := verifier.VerifyLocalTrialBaseline(ctx, evidence, f.now()); err != nil || replay != snapshot ||
					joinedTrialOrdinarySnapshot(t, m.Device) != before || effectiveFloor() != evidence.HolderFloor {
					t.Fatal("trial read changed the original snapshot or holder", err)
				}
				return
			}

			// This is explicit synthetic owner fixture alignment, not how ordinary
			// enrollment allocates support floors. The actual publication stays intact.
			align, err := fixtureOwner.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal("begin isolated authority fixture setup", err)
			}
			defer align.Rollback()
			if _, err := align.ExecContext(ctx, `UPDATE managed_support_status_account_floors SET floor=$2 WHERE owner=$1`, m.Owner, evidence.RevocationFloor); err != nil {
				t.Fatal("align account floor in the disposable database", err)
			}
			if _, err := align.ExecContext(ctx, `UPDATE managed_support_status_device_floors SET floor=$2 WHERE device=$1`, m.Device, evidence.RevocationFloor); err != nil {
				t.Fatal("align device floor in the disposable database", err)
			}
			if err := align.Commit(); err != nil {
				t.Fatal("commit isolated owner fixture alignment", err)
			}
			var publicationHash string
			if err := fixtureOwner.QueryRowContext(ctx, `SELECT translate(encode(sha256(publication),'base64'),'+/=','-_') FROM identity_devices WHERE id=$1`, m.Device).Scan(&publicationHash); err != nil {
				t.Fatal("read the original ordinary publication fingerprint", err)
			}
			if got, err := verifier.VerifyLocalTrialBaseline(ctx, evidence, f.now()); err != nil || effectiveFloor() != evidence.RevocationFloor ||
				got.PublicationCiphertextHash != publicationHash || got.UntilMs <= evidence.RestoreUntilMs {
				t.Fatal("fixture-aligned current authority did not verify the ordinary signed baseline", err)
			}
			if name == "fixture-aligned-then-floor-advanced" {
				// Exercise the existing floor trigger while keeping the final
				// account attributes, original grant and ordinary policy unchanged.
				drift, err := fixtureOwner.BeginTx(ctx, nil)
				if err != nil {
					t.Fatal("begin disposable authority change", err)
				}
				defer drift.Rollback()
				for _, delta := range []int{1, -1} {
					if _, err := drift.ExecContext(ctx, `UPDATE identity_accounts SET device_limit=device_limit+$2 WHERE owner=$1`, m.Owner, delta); err != nil {
						t.Fatal("advance the floor with the actual account trigger", err)
					}
				}
				if err := drift.Commit(); err != nil {
					t.Fatal("commit the isolated floor advance", err)
				}
				if effectiveFloor() <= evidence.RevocationFloor {
					t.Fatal("account threshold change did not advance the live floor")
				}
			} else {
				if _, err := fixtureOwner.ExecContext(ctx, `UPDATE managed_support_status_epoch SET security_epoch=$1 WHERE singleton`, evidence.SecurityEpoch+1); err != nil {
					t.Fatal("advance the disposable live epoch", err)
				}
				f.head.Store(evidence.SecurityEpoch + 1)
				if effectiveFloor() != evidence.RevocationFloor {
					t.Fatal("the epoch-only change also changed the support floor")
				}
			}
			denied()
		})
	}
}
