//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

// This deliberately explicit fixture capability stands in for the absent
// production own-device/trial-action admission service. Its exact action grant
// is separate from the fixture's wildcard preview ACL; browser actor != owner.
// Baseline bytes are an actual independently signed ordinary publication.
type localTrialAuthorityFixture struct {
	a             LocalTrialConfigAdmission
	cipher        []byte
	captures      int
	beforeCapture func(int)
	locks         int
	lockAnchors   []time.Time
	beforeLock    func(context.Context, *sql.Tx, int) error
}

func (f *localTrialAuthorityFixture) Capture(ctx context.Context, id string, now time.Time) (LocalTrialConfigAdmission, error) {
	f.captures++
	if f.beforeCapture != nil {
		f.beforeCapture(f.captures)
	}
	if id != f.a.ID || ctx.Err() != nil {
		return LocalTrialConfigAdmission{}, enrollment.ErrDenied
	}
	return f.a, nil
}

func (f *localTrialAuthorityFixture) LockExact(ctx context.Context, tx *sql.Tx, a LocalTrialConfigAdmission, now time.Time) error {
	f.locks++
	f.lockAnchors = append(f.lockAnchors, now)
	if f.beforeLock != nil {
		if err := f.beforeLock(ctx, tx, f.locks); err != nil {
			return err
		}
	}
	var permitted, active, approved, enabled bool
	var actor, action, device, key, actualKey, owner, grant string
	var incarnation, epoch, floor, revision, validUntil int64
	var cipher []byte
	defer func() { clear(cipher) }()
	err := tx.QueryRowContext(ctx, `SELECT g.permitted,g.actor,g.action,g.device,g.jkt,g.incarnation,g.epoch,g.floor,d.active,d.approved,d.jkt,d.owner,d.revision,d.publication,a.enabled,a.grant_hash,a.valid_until
 FROM fixture_local_trial_authority g JOIN identity_devices d ON d.id=g.device JOIN identity_accounts a ON a.owner=d.owner WHERE g.id=$1 FOR SHARE OF g,d,a`, a.ID).Scan(&permitted, &actor, &action, &device, &key, &incarnation, &epoch, &floor, &active, &approved, &actualKey, &owner, &revision, &cipher, &enabled, &grant, &validUntil)
	if err != nil || a != f.a || !permitted || action != localtrial.Action || actor != a.Actor || device != a.Binding.OwnDevice || key != a.Binding.KeyThumbprint || key != actualKey || incarnation != a.GrantIncarnation || epoch != a.Binding.SecurityEpoch || floor != a.Binding.RevocationFloor || !active || !approved || !enabled || owner != a.Owner || grant != a.GrantHash || validUntil*1000 <= a.RestoreUntilMs || revision != a.Binding.BaselinePolicyRevision || !bytes.Equal(cipher, f.cipher) || now.UnixMilli() >= a.TrialUntilMs {
		return enrollment.ErrDenied
	}
	return nil
}

type localTrialRetentionFixture struct {
	before             func(context.Context, *sql.Tx) error
	after              func(context.Context, *sql.Tx) error
	borrowed, returned []byte
	anchor             time.Time
	foreign            bool
}

func (r *localTrialRetentionFixture) RetainFirst(ctx context.Context, tx *sql.Tx, a LocalTrialConfigAdmission, sealed []byte, anchor time.Time) ([]byte, error) {
	r.borrowed = sealed
	r.anchor = anchor
	if r.before != nil {
		if e := r.before(ctx, tx); e != nil {
			return nil, e
		}
	}
	if _, e := tx.ExecContext(ctx, `INSERT INTO fixture_local_trial_retention(id,owner,incarnation,body) VALUES($1,$2,$3,$4) ON CONFLICT(id) DO NOTHING`, a.ID, a.Owner, a.GrantIncarnation, sealed); e != nil {
		return nil, e
	}
	var body []byte
	err := tx.QueryRowContext(ctx, `SELECT body FROM fixture_local_trial_retention WHERE id=$1 AND owner=$2 AND incarnation=$3`, a.ID, a.Owner, a.GrantIncarnation).Scan(&body)
	if err != nil {
		return nil, err
	}
	if r.foreign && len(body) > 0 {
		body[0] ^= 1
	}
	r.returned = body
	if r.after != nil {
		if e := r.after(ctx, tx); e != nil {
			clear(body)
			return nil, e
		}
	}
	return body, nil
}

type localTrialConfigFixture struct {
	n         networkFixture
	publisher *ConfigurationPublisher
	owner     *LocalTrialConfigApprover
	authority *localTrialAuthorityFixture
	retention *localTrialRetentionFixture
	baseline  []byte
}

func newLocalTrialConfigFixture(t *testing.T) *localTrialConfigFixture {
	t.Helper()
	n, c, p, publisher := layerPublisherFixture(t)
	preview := prepareLayerPreview(t, n, c, p, publisher, "local trial preview")
	var cipher []byte
	var revision int64
	if err := fixtureOwner.QueryRow(`SELECT publication,revision FROM identity_devices WHERE id=$1`, n.target.Device).Scan(&cipher, &revision); err != nil {
		t.Fatal(err)
	}
	baseline, err := n.publisher.Store.Open(cipher, "publication/v1/"+n.target.Device+"/"+fmt.Sprint(revision))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(baseline)
	verified, err := policy.VerifyBound(string(baseline), publisher.Roots, n.target.Device, n.target.Thumbprint, n.f.now)
	if err != nil {
		t.Fatal("actual baseline signature", err)
	}
	var proposalCipher []byte
	if err = fixtureOwner.QueryRow(`SELECT body FROM managed_configuration_previews WHERE id=$1`, preview.PreviewID).Scan(&proposalCipher); err != nil {
		t.Fatal(err)
	}
	proposal, err := publisher.Store.Open(proposalCipher, layerProposalAAD(preview.PreviewID))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(proposal)
	a := pureTrialConfigAdmission(t)
	a.ID = identity.Hash([]byte("actual local trial admission"))
	a.Actor = n.actor.ID
	a.Owner = n.target.Owner
	a.GrantHash = n.target.GrantHash
	a.PreviewID = preview.PreviewID
	a.PreviewHash = identity.Hash([]byte(preview.Ticket))
	a.CapabilitiesHash = preview.Preview.Recipients[0].CapabilitiesHash
	a.CreatedAtMs = n.f.now.UnixMilli()
	a.TrialUntilMs = n.f.now.Add(time.Minute).UnixMilli()
	a.RestoreUntilMs = n.f.now.Add(90 * time.Second).UnixMilli()
	a.Binding.OwnDevice = n.target.Device
	a.Binding.KeyThumbprint = n.target.Thumbprint
	a.Binding.SecurityEpoch = verified.SecurityEpoch
	a.Binding.RevocationFloor = verified.RevocationFloor
	a.Binding.BaselinePolicyRevision = revision
	a.Binding.BaselineEnvelopeHash = identity.Hash(baseline)
	a.Binding.BaselineContentHash = verified.ContentHash
	a.Binding.ProposalHash = identity.Hash(proposal)
	a.Binding.TrialAuthorityNotBeforeMs = a.CreatedAtMs
	a.Binding.TrialAuthorityUntilMs = n.f.now.Add(3 * time.Minute).UnixMilli()
	a.Binding.BaselineNotBeforeMs = verified.NotBeforeMs
	a.Binding.BaselineOfflineUntilMs = verified.OfflineUntilMs
	a.Binding.BaselineAuthorityUntilMs = verified.OfflineUntilMs
	// Disposable fixture-only storage; no production migration or grant exists.
	if _, err = fixtureOwner.Exec(`CREATE TABLE fixture_local_trial_authority(id text PRIMARY KEY,actor text NOT NULL,action text NOT NULL,device text NOT NULL,jkt text NOT NULL,incarnation bigint NOT NULL,epoch bigint NOT NULL,floor bigint NOT NULL,permitted boolean NOT NULL,lock_guard integer NOT NULL DEFAULT 0);
 CREATE TABLE fixture_local_trial_retention(id text PRIMARY KEY,owner text NOT NULL,incarnation bigint NOT NULL,body bytea NOT NULL);
 REVOKE ALL ON fixture_local_trial_authority,fixture_local_trial_retention FROM PUBLIC;
 GRANT SELECT ON fixture_local_trial_authority TO syn443_identity_publisher;
 GRANT UPDATE(lock_guard) ON fixture_local_trial_authority TO syn443_identity_publisher;
 GRANT SELECT,INSERT ON fixture_local_trial_retention TO syn443_identity_publisher`); err != nil {
		t.Fatal("fixture storage", err)
	}
	t.Cleanup(func() {
		if _, err := fixtureOwner.Exec(`DROP TABLE fixture_local_trial_retention,fixture_local_trial_authority`); err != nil {
			t.Error("fixture cleanup", err)
		}
	})
	if _, err = fixtureOwner.Exec(`INSERT INTO fixture_local_trial_authority(id,actor,action,device,jkt,incarnation,epoch,floor,permitted) VALUES($1,$2,$3,$4,$5,$6,$7,$8,true)`, a.ID, a.Actor, a.Action, a.Binding.OwnDevice, a.Binding.KeyThumbprint, a.GrantIncarnation, a.Binding.SecurityEpoch, a.Binding.RevocationFloor); err != nil {
		t.Fatal(err)
	}
	authority := &localTrialAuthorityFixture{a: a, cipher: append([]byte(nil), cipher...)}
	retention := &localTrialRetentionFixture{}
	owner, err := NewLocalTrialConfigApprover(t.Context(), publisher.Store, publisher.Sources, publisher.Origin, publisher.Roots, authority, retention)
	if err != nil {
		t.Fatal("actual restricted constructor", err)
	}
	return &localTrialConfigFixture{n: n, publisher: publisher, owner: owner, authority: authority, retention: retention, baseline: cipher}
}

func (f *localTrialConfigFixture) approve(t *testing.T) (LocalTrialConfigApproval, error) {
	t.Helper()
	return f.owner.Approve(t.Context(), f.authority.a.ID, f.n.f.now.Add(time.Second))
}
func (f *localTrialConfigFixture) count(t *testing.T) int {
	t.Helper()
	var n int
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM fixture_local_trial_retention`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
func (f *localTrialConfigFixture) unchanged(t *testing.T) {
	t.Helper()
	for _, table := range []string{"managed_configuration_heads", "managed_configuration_versions", "managed_configuration_assignments", "identity_policy_activation"} {
		var n int
		if err := fixtureOwner.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil || n != 0 {
			t.Fatal("ordinary state changed", table, err)
		}
	}
	var raw []byte
	var rev int64
	if err := fixtureOwner.QueryRow(`SELECT publication,revision FROM identity_devices WHERE id=$1`, f.n.target.Device).Scan(&raw, &rev); err != nil || rev != f.authority.a.Binding.BaselinePolicyRevision || !bytes.Equal(raw, f.baseline) {
		t.Fatal("ordinary policy changed", err)
	}
}
func requireNoTrialConfigApproval(t *testing.T, v LocalTrialConfigApproval, err error) {
	t.Helper()
	if err == nil || v != (LocalTrialConfigApproval{}) {
		t.Fatal("invalid trial projected success")
	}
}

func TestLocalTrialConfigCompilesAndRetainsWithoutOrdinaryPublication(t *testing.T) {
	f := newLocalTrialConfigFixture(t)
	f.retention.before = func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `SELECT pg_sleep(0.025)`)
		return err
	}
	v, err := f.approve(t)
	if err != nil {
		t.Fatal(err)
	}
	if f.authority.a.Actor == f.authority.a.Owner || v.Trial.TargetDevice != f.n.target.Device || f.count(t) != 1 || f.authority.captures != 2 || f.authority.locks != 3 {
		t.Fatal("independent ownership/fences")
	}
	times := f.authority.lockAnchors
	if len(times) != 3 || !times[0].Equal(f.retention.anchor) || !times[1].Equal(times[0]) || !times[2].After(times[1]) {
		t.Fatal("CONFIG fences and custody must share the first transaction anchor, with a new readback anchor")
	}
	var sealed []byte
	if err = fixtureOwner.QueryRow(`SELECT body FROM fixture_local_trial_retention`).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	plain, err := f.publisher.Store.Open(sealed, localTrialConfigAAD(f.authority.a.ID))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(plain)
	var artifact localTrialConfigArtifact
	if json.Unmarshal(plain, &artifact) != nil || artifact.Trial != v.Trial || v.ApprovalHash != identity.Hash(plain) || localtrial.MatchCompiledCandidate(v.Trial, artifact.Candidate) != nil || !bytes.Contains(artifact.Candidate, []byte("proxy.example.invalid")) || json.Valid(sealed) {
		t.Fatal("exact actual compiled candidate")
	}
	defer clear(artifact.Candidate)
	if _, err = f.n.publisher.Store.Open(sealed, localTrialConfigAAD(f.authority.a.ID)); err == nil {
		t.Fatal("POLICY encryption owner opened CONFIG candidate")
	}
	if !bytes.Equal(f.retention.borrowed, make([]byte, len(f.retention.borrowed))) || !bytes.Equal(f.retention.returned, make([]byte, len(f.retention.returned))) {
		t.Fatal("owned buffers retained")
	}
	f.unchanged(t)
}

func TestLocalTrialConfigRetainsExactFirstApprovalWithoutRenewal(t *testing.T) {
	f := newLocalTrialConfigFixture(t)
	first, err := f.approve(t)
	if err != nil {
		t.Fatal(err)
	}
	second, err := f.owner.Approve(t.Context(), f.authority.a.ID, f.n.f.now.Add(2*time.Second))
	if err != nil || first != second || f.count(t) != 1 {
		t.Fatal("first approval changed", err)
	}
	f.authority.a.CreatedAtMs += 1000
	f.authority.a.TrialUntilMs += 1000
	f.authority.a.RestoreUntilMs += 1000
	v, err := f.owner.Approve(t.Context(), f.authority.a.ID, f.n.f.now.Add(3*time.Second))
	requireNoTrialConfigApproval(t, v, err)
	if f.count(t) != 1 {
		t.Fatal("retry replaced retained approval")
	}
	f.unchanged(t)
}

func TestLocalTrialConfigRejectsPreviewAndRecipientSubstitution(t *testing.T) {
	f := newLocalTrialConfigFixture(t)
	original := f.authority.a
	for _, mutate := range []func(*LocalTrialConfigAdmission){
		func(a *LocalTrialConfigAdmission) { a.PreviewHash = identity.Hash([]byte("foreign ticket")) }, func(a *LocalTrialConfigAdmission) { a.Binding.ProposalHash = identity.Hash([]byte("foreign proposal")) },
		func(a *LocalTrialConfigAdmission) { a.Binding.OwnDevice = "foreign-device" }, func(a *LocalTrialConfigAdmission) { a.Binding.KeyThumbprint = identity.Hash([]byte("foreign key")) },
		func(a *LocalTrialConfigAdmission) { a.Owner = identity.Hash([]byte("foreign owner")) }, func(a *LocalTrialConfigAdmission) { a.GrantHash = identity.Hash([]byte("foreign grant")) },
		func(a *LocalTrialConfigAdmission) { a.CapabilitiesHash = strings.Repeat("c", 64) }, func(a *LocalTrialConfigAdmission) { a.Binding.CandidateContentHash = strings.Repeat("d", 64) },
	} {
		f.authority.a = original
		mutate(&f.authority.a)
		v, err := f.approve(t)
		requireNoTrialConfigApproval(t, v, err)
	}
	f.authority.a = original
	f.owner.compiler.Roots = map[string]*ecdsa.PublicKey{}
	v, err := f.approve(t)
	requireNoTrialConfigApproval(t, v, err)
	if f.count(t) != 0 {
		t.Fatal("invalid preview retained")
	}
	f.unchanged(t)
}

func TestLocalTrialConfigRejectsCurrentGrantEpochFloorAndBaselineDrift(t *testing.T) {
	f := newLocalTrialConfigFixture(t)
	a := f.authority.a
	for _, sql := range []string{`UPDATE fixture_local_trial_authority SET permitted=false`, `UPDATE fixture_local_trial_authority SET incarnation=incarnation+1`, `UPDATE fixture_local_trial_authority SET epoch=epoch+1`, `UPDATE fixture_local_trial_authority SET floor=floor+1`} {
		if _, err := fixtureOwner.Exec(sql); err != nil {
			t.Fatal(err)
		}
		v, err := f.approve(t)
		requireNoTrialConfigApproval(t, v, err)
		if _, err = fixtureOwner.Exec(`UPDATE fixture_local_trial_authority SET permitted=true,incarnation=$1,epoch=$2,floor=$3`, a.GrantIncarnation, a.Binding.SecurityEpoch, a.Binding.RevocationFloor); err != nil {
			t.Fatal(err)
		}
	}
	var originalUntil int64
	if err := fixtureOwner.QueryRow(`SELECT valid_until FROM identity_accounts WHERE owner=$1`, a.Owner).Scan(&originalUntil); err != nil {
		t.Fatal(err)
	}
	for _, grant := range []string{identity.Hash([]byte("withdrawn original grant")), a.GrantHash} {
		until := originalUntil
		if grant == a.GrantHash {
			until = a.RestoreUntilMs / 1000
		}
		if _, err := fixtureOwner.Exec(`UPDATE identity_accounts SET grant_hash=$1,valid_until=$2 WHERE owner=$3`, grant, until, a.Owner); err != nil {
			t.Fatal(err)
		}
		v, err := f.approve(t)
		requireNoTrialConfigApproval(t, v, err)
	}
	if _, err := fixtureOwner.Exec(`UPDATE identity_accounts SET grant_hash=$1,valid_until=$2 WHERE owner=$3`, a.GrantHash, originalUntil, a.Owner); err != nil {
		t.Fatal(err)
	}
	// Same policy revision with different retained bytes must still fail.
	if _, err := fixtureOwner.Exec(`UPDATE identity_devices SET publication=$1 WHERE id=$2`, []byte("substituted"), f.n.target.Device); err != nil {
		t.Fatal(err)
	}
	v, err := f.approve(t)
	requireNoTrialConfigApproval(t, v, err)
	if _, err = fixtureOwner.Exec(`UPDATE identity_devices SET publication=$1 WHERE id=$2`, f.baseline, f.n.target.Device); err != nil {
		t.Fatal(err)
	}
	if f.count(t) != 0 {
		t.Fatal("withdrawn authority retained")
	}
	f.unchanged(t)
}

func TestLocalTrialConfigRejectsChangedSourcesCapabilitiesAndPolicyRevision(t *testing.T) {
	f := newLocalTrialConfigFixture(t)
	if _, err := fixtureOwner.Exec(`UPDATE catalog_sources SET enabled=false WHERE id=$1`, f.n.source.ID); err != nil {
		t.Fatal(err)
	}
	v, err := f.approve(t)
	requireNoTrialConfigApproval(t, v, err)
	if _, err = fixtureOwner.Exec(`UPDATE catalog_sources SET enabled=true WHERE id=$1`, f.n.source.ID); err != nil {
		t.Fatal(err)
	}
	// A current holder may not substitute a newer POLICY revision under an old
	// exact admission even though the generic preview snapshot omits revision.
	f.authority.a.Binding.BaselinePolicyRevision++
	v, err = f.approve(t)
	requireNoTrialConfigApproval(t, v, err)
	f.authority.a.Binding.BaselinePolicyRevision--
	// Reuse the real immutable availability history. Never edit the approved
	// enrollment request or disable its identity trigger to manufacture drift.
	seedCheckPlanAvailability(t, &f.n)
	v, err = f.approve(t)
	requireNoTrialConfigApproval(t, v, err)
	if f.count(t) != 0 {
		t.Fatal("stale compilation retained")
	}
	f.unchanged(t)
}

func TestLocalTrialConfigRollsBackCancellationAndLateAuthorityFence(t *testing.T) {
	f := newLocalTrialConfigFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	f.retention.after = func(context.Context, *sql.Tx) error { cancel(); return nil }
	v, err := f.owner.Approve(ctx, f.authority.a.ID, f.n.f.now.Add(time.Second))
	requireNoTrialConfigApproval(t, v, err)
	if f.count(t) != 0 {
		t.Fatal("canceled transaction committed")
	}
	f.retention.after = nil
	f.authority.locks = 0
	f.authority.beforeLock = func(_ context.Context, _ *sql.Tx, n int) error {
		if n == 2 {
			return enrollment.ErrDenied
		}
		return nil
	}
	v, err = f.approve(t)
	requireNoTrialConfigApproval(t, v, err)
	if f.count(t) != 0 {
		t.Fatal("late revoked transaction committed")
	}
	f.unchanged(t)
}

func TestLocalTrialConfigSuppressesLateCommitAndForeignRetainedBytes(t *testing.T) {
	f := newLocalTrialConfigFixture(t)
	f.retention.foreign = true
	v, err := f.approve(t)
	requireNoTrialConfigApproval(t, v, err)
	if f.count(t) != 0 {
		t.Fatal("foreign retention committed")
	}
	f.retention.foreign = false
	f.authority.captures = 0
	f.authority.beforeCapture = func(n int) {
		if n == 2 {
			if _, err := fixtureOwner.Exec(`UPDATE fixture_local_trial_authority SET permitted=false`); err != nil {
				t.Fatal(err)
			}
		}
	}
	v, err = f.approve(t)
	requireNoTrialConfigApproval(t, v, err)
	if f.count(t) != 1 {
		t.Fatal("did not reach durable-then-withdrawn boundary")
	}
	f.unchanged(t)
}

func TestLocalTrialConfigRequiresRestrictedRoleAndIndependentTrialGrant(t *testing.T) {
	f := newLocalTrialConfigFixture(t)
	for _, db := range []*sql.DB{fixtureOwner, fixtureControl, fixtureDevice, fixtureSourceWorker} {
		store, err := enrollment.NewStore(db, bytes.Repeat([]byte{91}, 32))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = NewLocalTrialConfigApprover(t.Context(), store, f.publisher.Sources, f.publisher.Origin, f.publisher.Roots, f.authority, f.retention); err == nil {
			t.Fatal("foreign runtime role accepted")
		}
	}
	// The existing wildcard preview ACL remains. It cannot fill the missing
	// independent exact trial-action grant or replace own-device evidence.
	if _, err := fixtureOwner.Exec(`UPDATE fixture_local_trial_authority SET action='configuration.preview'`); err != nil {
		t.Fatal(err)
	}
	v, err := f.approve(t)
	requireNoTrialConfigApproval(t, v, err)
	if _, err = fixtureOwner.Exec(`UPDATE fixture_local_trial_authority SET action=$1,jkt=$2`, localtrial.Action, identity.Hash([]byte("foreign enrolled key"))); err != nil {
		t.Fatal(err)
	}
	v, err = f.approve(t)
	requireNoTrialConfigApproval(t, v, err)
	if f.count(t) != 0 {
		t.Fatal("preview capability became trial permission")
	}
	f.unchanged(t)
}
