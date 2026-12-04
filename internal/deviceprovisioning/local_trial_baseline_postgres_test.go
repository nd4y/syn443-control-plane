//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"database/sql"
	"errors"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

// Reuse the existing exact-holder reader fixture/roles, not its route command.
// No routeRef, check count, profile or provider operation enters the new port.
func localTrialBaselineSQLFixture(t *testing.T) (*routeActivationSQLFixture, enrollment.LocalTrialBaselineEvidence) {
	t.Helper()
	f := newRouteActivationSQLFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var cipher []byte
	var grant string
	var accountUntil int64
	if err := fixtureOwner.QueryRowContext(ctx, `SELECT d.publication,a.grant_hash,a.valid_until*1000 FROM identity_devices d JOIN identity_accounts a ON a.owner=d.owner WHERE d.id=$1`, f.evidence.Authority.TargetDevice).Scan(&cipher, &grant, &accountUntil); err != nil {
		t.Fatal(err)
	}
	defer clear(cipher)
	device, jkt, revision := f.evidence.Authority.TargetDevice, f.evidence.Authority.KeyThumbprint, f.evidence.Command.RouteRef.PolicyRevision
	compact, err := f.store.Open(cipher, "publication/v1/"+device+"/"+strconv.FormatInt(revision, 10))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(compact)
	signed, err := policy.VerifyBound(string(compact), f.owner.base.issuer.PolicyRoots, device, jkt, f.current())
	if err != nil {
		t.Fatal(err)
	}
	e := enrollment.LocalTrialBaselineEvidence{Device: device, KeyThumbprint: jkt, GrantHash: grant, AuthorizationBinding: identity.Hash([]byte(jkt + "\x00" + grant)),
		EnvelopeHash: identity.Hash(compact), ContentHash: signed.ContentHash, Revision: signed.Revision, Generation: f.evidence.Generation,
		SecurityEpoch: signed.SecurityEpoch, RevocationFloor: signed.RevocationFloor, NotBeforeMs: signed.NotBeforeMs, OfflineUntilMs: signed.OfflineUntilMs,
		AuthorityUntilMs: min(accountUntil, signed.OfflineUntilMs/1000*1000), RestoreUntilMs: f.current().Add(90 * time.Second).UnixMilli()}
	return f, e
}
func localTrialBaselineSQLOwner(t *testing.T, f *routeActivationSQLFixture) *enrollment.StoredLocalTrialBaselineVerifier {
	t.Helper()
	v, err := enrollment.NewStoredLocalTrialBaselineVerifier(t.Context(), f.store, func(c context.Context) (int64, error) { return f.head(c) }, func(c context.Context) (time.Time, error) { return f.clock(c) }, f.owner.base.issuer.PolicyRoots)
	if err != nil {
		t.Fatal("restricted baseline owner", err)
	}
	return v
}

func TestLocalTrialBaselineSQLUsesExistingRestrictedEnrollmentOwner(t *testing.T) {
	f, e := localTrialBaselineSQLFixture(t)
	v := localTrialBaselineSQLOwner(t, f)
	got, err := v.VerifyLocalTrialBaseline(t.Context(), e, f.current())
	var fingerprint string
	if readErr := fixtureOwner.QueryRow(`SELECT translate(encode(sha256(publication),'base64'),'+/=','-_') FROM identity_devices WHERE id=$1`, e.Device).Scan(&fingerprint); readErr != nil {
		t.Fatal("read verified snapshot hash", readErr)
	}
	if err != nil || got.UntilMs != e.AuthorityUntilMs || got.PublicationCiphertextHash != fingerprint {
		t.Fatal("exact signed baseline", err)
	}
	// Existing layer and enrollment stores have independent keys; no sharing.
	wrong, err := enrollment.NewStore(fixtureDevice, bytes.Repeat([]byte{91}, 32))
	if err != nil {
		t.Fatal(err)
	}
	v, err = enrollment.NewStoredLocalTrialBaselineVerifier(t.Context(), wrong, f.head, f.clock, f.owner.base.issuer.PolicyRoots)
	if err != nil {
		t.Fatal("synthetic separate key preflight", err)
	}
	if got, err = v.VerifyLocalTrialBaseline(t.Context(), e, f.current()); err == nil || got != (enrollment.LocalTrialBaselineResult{}) {
		t.Fatal("CONFIG key opened enrollment publication")
	}
	f.unchanged(t, 1, 0, 0)
}

func TestLocalTrialBaselineSQLRejectsChangedActivationFloorAndHolder(t *testing.T) {
	for _, mode := range []string{"floor", "activation", "account", "generation", "reserve"} {
		t.Run(mode, func(t *testing.T) {
			f, e := localTrialBaselineSQLFixture(t)
			v := localTrialBaselineSQLOwner(t, f)
			var err error
			switch mode {
			case "floor":
				_, err = fixtureOwner.Exec(`UPDATE managed_support_status_device_floors SET floor=floor+1 WHERE device=$1`, e.Device)
			case "activation":
				_, err = fixtureOwner.Exec(`UPDATE identity_policy_activation SET policy_revision=policy_revision+1,outcome='rolled_back',active_policy_revision=0,received_at_ms=received_at_ms+1 WHERE device=$1`, e.Device)
			case "account":
				_, err = fixtureOwner.Exec(`UPDATE identity_accounts SET enabled=false WHERE owner=$1`, f.owner.base.owner)
			case "generation":
				e.Generation++
			case "reserve":
				e.RestoreUntilMs = e.AuthorityUntilMs
			}
			if err != nil {
				t.Fatal(err)
			}
			if got, err := v.VerifyLocalTrialBaseline(t.Context(), e, f.current()); err == nil || got != (enrollment.LocalTrialBaselineResult{}) {
				t.Fatal("changed baseline verified")
			}
			f.unchanged(t, 1, 0, 0)
		})
	}
}

func TestLocalTrialBaselineSQLUsesUnlockedSnapshotAndLeavesFinalConfigFenceSeparate(t *testing.T) {
	f, e := localTrialBaselineSQLFixture(t)
	v := localTrialBaselineSQLOwner(t, f)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	other, err := fixtureOwner.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Rollback()
	for _, query := range []string{`SELECT owner FROM identity_accounts FOR UPDATE`, `SELECT id FROM identity_devices FOR UPDATE`, `SELECT device FROM identity_policy_activation FOR UPDATE`, `SELECT singleton FROM managed_support_status_epoch FOR UPDATE`, `SELECT id FROM identity_clock FOR UPDATE`} {
		if _, err = other.ExecContext(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = other.ExecContext(ctx, `UPDATE identity_clock SET second=$1 WHERE id`, f.current().Unix()+10); err != nil {
		t.Fatal(err)
	}
	if _, err = v.VerifyLocalTrialBaseline(ctx, e, f.current()); err != nil {
		t.Fatal("reader acquired incompatible foreign locks", err)
	}
	if err = other.Rollback(); err != nil {
		t.Fatal(err)
	}
	var before, after int64
	if err = fixtureOwner.QueryRowContext(ctx, `SELECT second FROM identity_clock WHERE id`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if _, err = v.VerifyLocalTrialBaseline(ctx, e, f.current()); err != nil {
		t.Fatal(err)
	}
	if err = fixtureOwner.QueryRowContext(ctx, `SELECT second FROM identity_clock WHERE id`).Scan(&after); err != nil || before != after {
		t.Fatal("reader changed shared clock", err)
	}
	f.unchanged(t, 1, 0, 0)
}

func TestLocalTrialBaselineSQLRechecksClockEpochCancellationAndRole(t *testing.T) {
	for _, mode := range []string{"post-crypto-head", "backward-clock", "restore-deadline", "future-caller", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			f, e := localTrialBaselineSQLFixture(t)
			v := localTrialBaselineSQLOwner(t, f)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			at := f.current()
			var calls atomic.Int32
			switch mode {
			case "post-crypto-head":
				f.head = func(context.Context) (int64, error) {
					if calls.Add(1) >= 4 {
						return f.owner.base.head.Load() + 1, nil
					}
					return f.owner.base.head.Load(), nil
				}
			case "backward-clock", "restore-deadline":
				f.clock = func(context.Context) (time.Time, error) {
					if calls.Add(1) >= 3 {
						if mode == "restore-deadline" {
							return time.UnixMilli(e.RestoreUntilMs), nil
						}
						return at.Add(-time.Second), nil
					}
					return f.current(), nil
				}
			case "future-caller":
				at = at.Add(time.Second)
			case "cancel":
				cancel()
			}
			if got, err := v.VerifyLocalTrialBaseline(ctx, e, at); err == nil || got != (enrollment.LocalTrialBaselineResult{}) {
				t.Fatal("late baseline read verified")
			}
		})
	}
	f, e := localTrialBaselineSQLFixture(t)
	for _, db := range []*sql.DB{fixtureOwner, fixtureControl, fixtureSigner, fixtureSourceWorker} {
		store, err := enrollment.NewStore(db, bytes.Repeat([]byte{83}, 32))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = enrollment.NewStoredLocalTrialBaselineVerifier(t.Context(), store, f.head, f.clock, f.owner.base.issuer.PolicyRoots); !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("foreign baseline reader role", err)
		}
	}
	if _, err := enrollment.NewStoredLocalTrialBaselineVerifier(t.Context(), f.store, f.head, f.clock, map[string]*ecdsa.PublicKey{}); err == nil {
		t.Fatal("missing roots accepted")
	}
	var absent *enrollment.StoredLocalTrialBaselineVerifier
	if _, err := absent.VerifyLocalTrialBaseline(t.Context(), e, f.current()); err == nil {
		t.Fatal("absent stored owner accepted")
	}
	f.unchanged(t, 1, 0, 0)
}

func baselineFenceClock(t *testing.T, f *trialAdmissionFixture, m localTrialAdmissionMetadata) localTrialClockPlan {
	t.Helper()
	p, err := trialClockCommit(t.Context(), fixtureSigner, m, trialClockPolicyForTest(1, 30000, 10000), f.now())
	if err != nil {
		t.Fatal("retain original clock", err)
	}
	return p
}

func TestLocalTrialBaselineSQLFencesVerifiedCiphertextInCallerTransaction(t *testing.T) {
	f, m := newTrialClockFixture(t)
	p := baselineFenceClock(t, f, m)
	var original []byte
	if err := fixtureOwner.QueryRow(`SELECT publication FROM identity_devices WHERE id=$1`, m.device).Scan(&original); err != nil {
		t.Fatal("read ordinary encrypted fixture", err)
	}
	defer clear(original)
	aad := "publication/v1/" + m.device + "/" + strconv.FormatInt(m.baselineRevision, 10)
	compact, err := f.n.deviceStore.Open(original, aad)
	if err != nil {
		t.Fatal("open ordinary enrollment fixture", err)
	}
	defer clear(compact)
	signed, err := policy.VerifyBound(string(compact), f.device.Roots, m.device, m.key, f.now())
	if err != nil || identity.Hash(compact) != m.envelopeHash || signed.ContentHash != m.contentHash {
		t.Fatal("fixture must bind its independently verified original baseline", err)
	}
	verified := enrollment.LocalTrialBaselineResult{UntilMs: min(p.accountUntil, p.offlineUntil/1000*1000), PublicationCiphertextHash: identity.Hash(original)}

	ctx := t.Context()
	tx, err := fixtureSigner.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	at := f.now()
	if err = lockLocalTrialBaselineSnapshot(ctx, tx, m, p, verified, at); err != nil {
		t.Fatal("same verified publication was denied", err)
	}

	resealed := f.n.deviceStore.Seal(compact, aad)
	defer clear(resealed)
	if bytes.Equal(resealed, original) {
		t.Fatal("fixture must use distinct publication ciphertext")
	}
	writer, err := fixtureOwner.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Rollback()
	if _, err = writer.Exec(`SET LOCAL lock_timeout='120ms'`); err != nil {
		t.Fatal(err)
	}
	_, err = writer.Exec(`UPDATE identity_devices SET publication=$2 WHERE id=$1`, m.device, resealed)
	var state interface{ SQLState() string }
	if !errors.As(err, &state) || state.SQLState() != "55P03" {
		t.Fatal("caller transaction did not hold the ordinary publication against a concurrent writer", err)
	}
	if err = writer.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err = lockLocalTrialBaselineSnapshot(ctx, tx, m, p, verified, at); err != nil {
		t.Fatal("caller transaction did not keep its exact holder", err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err = fixtureOwner.Exec(`UPDATE identity_devices SET publication=$2 WHERE id=$1`, m.device, resealed); err != nil {
		t.Fatal(err)
	}
	again, err := fixtureSigner.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Rollback()
	againAt := f.now()
	if err = lockLocalTrialBaselineSnapshot(ctx, again, m, p, verified, againAt); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("resealed bytes reused a previous verified snapshot at the same revision", err)
	}
	verified.PublicationCiphertextHash = identity.Hash(resealed)
	if err = lockLocalTrialBaselineSnapshot(ctx, again, m, p, verified, againAt); err != nil {
		t.Fatal("current independently scoped fingerprint must still be eligible", err)
	}
}

func TestLocalTrialBaselineSQLFenceRejectsChangedClockAndRestoreAuthority(t *testing.T) {
	f, m := newTrialClockFixture(t)
	p := baselineFenceClock(t, f, m)
	verified := enrollment.LocalTrialBaselineResult{UntilMs: min(p.accountUntil, p.offlineUntil/1000*1000)}
	if err := fixtureOwner.QueryRow(`SELECT translate(encode(sha256(publication),'base64'),'+/=','-_') FROM identity_devices WHERE id=$1`, m.device).Scan(&verified.PublicationCiphertextHash); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	tx, err := fixtureSigner.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	anchor := f.now()
	short := verified
	short.UntilMs = p.restoreUntil
	if err = lockLocalTrialBaselineSnapshot(ctx, tx, m, p, short, anchor); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("equal restore cutoff admitted", err)
	}
	foreign := p
	foreign.snapshotHash = identity.Hash([]byte("foreign original trial clock"))
	if err = lockLocalTrialBaselineSnapshot(ctx, tx, m, foreign, verified, anchor); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("foreign original clock admitted", err)
	}
	if err = lockLocalTrialBaselineSnapshot(ctx, tx, m, p, verified, time.UnixMilli(p.trialUntil)); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("equal trial cutoff admitted", err)
	}
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if _, err = fixtureOwner.Exec(`UPDATE identity_devices SET offline_until=offline_until+1 WHERE id=$1`, m.device); err != nil {
		t.Fatal(err)
	}
	again, err := fixtureSigner.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Rollback()
	if err = lockLocalTrialBaselineSnapshot(ctx, again, m, p, verified, f.now()); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("changed ordinary offline cutoff admitted", err)
	}
}
