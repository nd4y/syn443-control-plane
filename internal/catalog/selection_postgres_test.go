//go:build postgres

package catalog

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/subscriptions"
)

func selectionFixture(t *testing.T) (*Store, *Store, *Store, Actor, Source, Snapshot, ProfileReference, time.Time) {
	t.Helper()
	api, worker, actor, now := databaseFixture(t)
	source := mustSource(t, api, actor, sourceExample(now), "create-selection-source", now)
	job, profiles := manualWork(t, api, worker, actor, source, "import-selection-source", "http://proxy.example.invalid:443", now)
	snapshot, e := worker.Complete(context.Background(), job, profiles, subscriptions.Quota{}, subscriptions.Cache{}, now)
	if e != nil || snapshot.State != "active" {
		t.Fatal("selection fixture", e)
	}
	reader := *api
	reader.DB = fixturePublisher
	return api, worker, &reader, actor, source, snapshot, ProfileReference{source.ID, profiles[0].ID}, now
}
func lockSelection(t *testing.T, p *PreparedSelection, now time.Time) error {
	t.Helper()
	tx, e := fixturePublisher.BeginTx(context.Background(), nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	if e = p.Lock(context.Background(), tx, now); e != nil {
		return e
	}
	return tx.Commit()
}

// Each smaller feed drops only the last profile. Read back the worker's
// committed decision instead of inferring promotion from job success.
func syncThresholdFeed(t *testing.T, api, store *Store, actor Actor, source Source, count int, now time.Time) (Source, SnapshotView) {
	t.Helper()
	ctx := t.Context()
	var lines []string
	for i := 1; i <= count; i++ {
		lines = append(lines, fmt.Sprintf("http://node%d.example.invalid:443#node-%d", i, i))
	}
	job, err := api.Queue(ctx, actor, source.ID, source.Revision, fmt.Sprintf("feed-%d", count), []byte(strings.Join(lines, "\n")), now)
	if err != nil {
		t.Fatal(err)
	}
	worker := Worker{Store: store, Clock: func() time.Time { return now }}
	if done, err := worker.ProcessOne(ctx); err != nil || done.ID != job.ID || done.Phase != "succeeded" {
		t.Fatal("manual feed did not finish", err)
	}
	current, err := api.GetSource(ctx, actor, source.ID, now)
	if err != nil || current.ActiveSnapshot == "" || current.CandidateSnapshot == "" || current.AccessState != "allowed" {
		t.Fatal("missing active or candidate snapshot", err)
	}
	view, err := api.GetSnapshot(ctx, actor, source.ID, current.CandidateSnapshot, now)
	if err != nil || view.Snapshot.ID != current.CandidateSnapshot || len(view.Profiles) != count {
		t.Fatal("unexpected stored candidate", err)
	}
	return current, view
}

func TestSQLUnreferencedRemovalPromotesExactlyTwentyPercent(t *testing.T) {
	api, worker, actor, now := databaseFixture(t)
	source := mustSource(t, api, actor, sourceExample(now), "create", now)
	first, _ := syncThresholdFeed(t, api, worker, actor, source, 5, now)
	at, accepted := syncThresholdFeed(t, api, worker, actor, source, 4, now.Add(time.Second))
	if first.State != "active" || at.State != "active" || at.ActiveSnapshot == first.ActiveSnapshot ||
		at.ActiveSnapshot != accepted.Snapshot.ID || accepted.Snapshot.State != "active" || accepted.Snapshot.Reason != "accepted" {
		t.Fatal("one unreferenced removal out of five must promote without review")
	}
	// The denominator must now be four, not the original five.
	over, pending := syncThresholdFeed(t, api, worker, actor, source, 3, now.Add(2*time.Second))
	if over.State != "quarantined" || over.ActiveSnapshot != at.ActiveSnapshot || pending.Snapshot.ID == at.ActiveSnapshot ||
		pending.Snapshot.State != "quarantined" || pending.Snapshot.Reason != "excessive_removal" {
		t.Fatal("one removal out of four must retain the last promoted snapshot")
	}
}

func TestSQLSingleHopRouteRemovalQuarantinedBelowTwentyPercent(t *testing.T) {
	api, worker, actor, now := databaseFixture(t)
	ctx := t.Context()
	source := mustSource(t, api, actor, sourceExample(now), "create", now)
	first, initial := syncThresholdFeed(t, api, worker, actor, source, 6, now)
	var ref ProfileReference
	for _, p := range initial.Profiles {
		if p.Name == "node-6" {
			ref = ProfileReference{source.ID, p.ID}
		}
	}
	if first.State != "active" || first.ActiveSnapshot != initial.Snapshot.ID || ref.ProfileID == "" {
		t.Fatal("expected an active single-hop target")
	}
	graph := configuration.Graph{
		Profiles: map[string]configuration.ProfileReference{"exit": configuration.ProfileReference(ref)},
		Final:    "exit",
	}
	reader := *api
	reader.DB = fixturePublisher
	checkRoute := func(at time.Time) {
		t.Helper()
		selection, err := reader.PrepareSelection(ctx, SelectionTarget{source.Owner, "device-a"}, []ProfileReference{ref}, "wifi", now.Unix()+3600, at)
		if err != nil {
			t.Fatal(err)
		}
		if deps := selection.Dependencies(); len(deps) != 1 || deps[0].SnapshotID != first.ActiveSnapshot {
			t.Fatal("single-hop route switched source snapshot")
		}
		compiled, err := configuration.CompileGraph(graph, func(request configuration.ProfileReference) (subscriptions.Profile, error) {
			profile, ok := selection.Profile(ProfileReference(request))
			if !ok {
				return subscriptions.Profile{}, ErrDenied
			}
			return profile, nil
		})
		if err != nil || compiled.Final != "exit" || compiled.Capabilities["exit"].Hops != 1 {
			t.Fatal("original single-hop route no longer compiles", err)
		}
		if err := lockSelection(t, selection, at); err != nil {
			t.Fatal("final selection fence rejected the working route", err)
		}
	}
	checkRoute(now)
	// Model the sole dependency of the committed route in the catalog fixture.
	if _, err := fixtureOwner.ExecContext(ctx, `INSERT INTO catalog_dependencies(owner,layer_id,layer_revision,source_id,profile_id)
		VALUES($1,'single-hop',1,$2,$3)`, source.Owner, ref.SourceID, ref.ProfileID); err != nil {
		t.Fatal(err)
	}
	at := now.Add(time.Second)
	current, pending := syncThresholdFeed(t, api, worker, actor, source, 5, at)
	if current.State != "quarantined" || current.ActiveSnapshot != first.ActiveSnapshot ||
		pending.Snapshot.State != "quarantined" || pending.Snapshot.Reason != "referenced_profile_removed" {
		t.Fatal("one referenced removal out of six must preserve the active snapshot")
	}
	for _, p := range pending.Profiles {
		if p.ID == ref.ProfileID {
			t.Fatal("candidate still contains the referenced profile")
		}
	}
	review := Review{SourceID: source.ID, SourceRevision: source.Revision, Active: first.ActiveSnapshot,
		Candidate: pending.Snapshot.ID, Hash: pending.Snapshot.Hash, Approve: true}
	if _, err := api.ReviewSnapshot(ctx, actor, review, "broken-route", at); !errors.Is(err, ErrConflict) {
		t.Fatal("manual review accepted a dangling route", err)
	}
	checkRoute(at)
}

func TestSQLSignerSourceSelectionScopesCopiesAndReadOnlyRole(t *testing.T) {
	api, _, reader, actor, source, snapshot, ref, now := selectionFixture(t)
	ctx := context.Background()
	if reader.PublicationRole(ctx) != nil || api.PublicationRole(ctx) == nil {
		t.Fatal("independent reader role guard")
	}
	for _, statement := range []string{`SELECT secrets FROM catalog_sources`, `SELECT secrets FROM catalog_resources`, `SELECT * FROM catalog_jobs`, `UPDATE catalog_sources SET enabled=false`, `INSERT INTO catalog_source_grants VALUES('forged','user','forged')`, `SELECT * FROM catalog_acl`} {
		if _, e := fixturePublisher.Exec(statement); e == nil {
			t.Fatal("signer gained fetch/admin mutation authority")
		}
	}
	target := SelectionTarget{source.Owner, "device-a"}
	prepared, e := reader.PrepareSelection(ctx, target, []ProfileReference{ref}, "wifi", now.Unix()+604800, now)
	if e != nil {
		t.Fatal(e)
	}
	if prepared.ValidUntil() != snapshot.ValidUntil || len(prepared.Dependencies()) != 1 || prepared.Dependencies()[0].SnapshotHash != snapshot.Hash {
		t.Fatal("immutable dependency or lease clamp")
	}
	profile, ok := prepared.Profile(ref)
	if !ok || len(profile.Outbound) == 0 {
		t.Fatal("selected profile missing")
	}
	profile.Outbound[0] = '!'
	again, _ := prepared.Profile(ref)
	if again.Outbound[0] != '{' {
		t.Fatal("caller mutated prepared profile")
	}
	dependencies := prepared.Dependencies()
	dependencies[0].SnapshotHash = "forged"
	if prepared.Dependencies()[0].SnapshotHash != snapshot.Hash {
		t.Fatal("caller mutated signer fence")
	}
	if _, ok = prepared.Profile(ProfileReference{source.ID, "missing"}); ok {
		t.Fatal("unrequested profile exposed")
	}
	if e = lockSelection(t, prepared, now); e != nil {
		t.Fatal("unchanged source rejected", e)
	}
	if strings.Contains(fmt.Sprintf("%v %#v %v %#v", prepared, prepared, target, target), source.Owner) {
		t.Fatal("selection diagnostics reveal identity")
	}
	for _, other := range []SelectionTarget{{"user-b", "device-b"}, {source.Owner, ""}} {
		if _, e = reader.PrepareSelection(ctx, other, []ProfileReference{ref}, "wifi", now.Unix()+3600, now); e == nil {
			t.Fatal("foreign/invalid recipient accepted")
		}
	}
	shares, e := api.SetShares(ctx, actor, source.ID, source.Revision, Shares{Recipients: []Recipient{{Kind: "user", ID: "user-b"}}}, "share-selection", now)
	if e != nil {
		t.Fatal(e)
	}
	target = SelectionTarget{"user-b", "device-b"}
	shared, e := reader.PrepareSelection(ctx, target, []ProfileReference{ref}, "wifi", now.Unix()+3600, now)
	if e != nil {
		t.Fatal("explicit recipient denied", e)
	}
	if _, e = api.SetShares(ctx, actor, source.ID, source.Revision, Shares{Revision: shares.Revision}, "revoke-selection-share", now); e != nil {
		t.Fatal(e)
	}
	if e = lockSelection(t, shared, now); !errors.Is(e, ErrDenied) {
		t.Fatal("revoked share passed final signer fence", e)
	}
	if _, e = api.SetShares(ctx, actor, source.ID, source.Revision, Shares{Revision: 2, Recipients: []Recipient{{Kind: "device", ID: target.Device}}}, "share-selection-device", now); e != nil {
		t.Fatal(e)
	}
	if _, e = reader.PrepareSelection(ctx, target, []ProfileReference{ref}, "wifi", now.Unix()+3600, now); e != nil {
		t.Fatal("explicit device denied", e)
	}
	if _, e = reader.PrepareSelection(ctx, SelectionTarget{"user-b", "other-device"}, []ProfileReference{ref}, "wifi", now.Unix()+3600, now); !errors.Is(e, ErrDenied) {
		t.Fatal("device grant widened", e)
	}
}
func TestSQLSourceSelectionRejectsChangesBetweenCompileAndFinalCommit(t *testing.T) {
	for _, change := range []string{"metadata", "snapshot", "disabled", "revoked", "quota", "expired", "share-version"} {
		t.Run(change, func(t *testing.T) {
			api, worker, reader, actor, source, _, ref, now := selectionFixture(t)
			ctx := context.Background()
			prepared, e := reader.PrepareSelection(ctx, SelectionTarget{source.Owner, "device-a"}, []ProfileReference{ref}, "wifi", now.Unix()+3600, now)
			if e != nil {
				t.Fatal(e)
			}
			switch change {
			case "metadata":
				source.Name = "Changed source metadata"
				mustSource(t, api, actor, source, "change-selection-metadata", now)
			case "disabled":
				source.Enabled = false
				impact := mustSourceImpact(t, api, actor, source.ID, now)
				mustRetireSource(t, api, actor, source, impact, "disable-selection-source", now)
			case "revoked", "quota":
				access := "revoked"
				if change == "quota" {
					access = "quota_exhausted"
				}
				if _, e = fixtureOwner.Exec(`UPDATE catalog_sources SET state='pending',access_state=$2 WHERE id=$1`, source.ID, access); e != nil {
					t.Fatal(e)
				}
			case "expired":
				now = time.Unix(prepared.ValidUntil(), 0)
			case "share-version":
				if _, e = api.SetShares(ctx, actor, source.ID, source.Revision, Shares{Recipients: []Recipient{{Kind: "user", ID: "user-b"}}}, "share-version-change", now); e != nil {
					t.Fatal(e)
				}
			case "snapshot":
				job, profiles := manualWork(t, api, worker, actor, source, "next-selection-snapshot", "http://proxy.example.invalid:443#renamed", now.Add(time.Second))
				if _, e = worker.Complete(ctx, job, profiles, subscriptions.Quota{}, subscriptions.Cache{}, now.Add(time.Second)); e != nil {
					t.Fatal(e)
				}
			}
			if e = lockSelection(t, prepared, now); e == nil {
				t.Fatal("stale/unauthorized inputs passed final signer fence")
			}
		})
	}
}
func TestSQLSourceSelectionRetainsPermittedLastGoodOnlyWithinCurrentBounds(t *testing.T) {
	api, _, reader, actor, source, _, ref, now := selectionFixture(t)
	ctx := context.Background()
	target := SelectionTarget{source.Owner, "device-a"}
	// A transient refresh error is not an access grant and does not delete a
	// previously authorized snapshot. Hard access_state still fences every read.
	if _, e := fixtureOwner.Exec(`UPDATE catalog_sources SET state='refresh_failed' WHERE id=$1`, source.ID); e != nil {
		t.Fatal(e)
	}
	if _, e := reader.PrepareSelection(ctx, target, []ProfileReference{ref}, "wifi", now.Unix()+3600, now); e != nil {
		t.Fatal("authorized last good lost", e)
	}
	source.MaxStaleSeconds = 300
	mustSource(t, api, actor, source, "tighten-selection-stale", now)
	p, e := reader.PrepareSelection(ctx, target, []ProfileReference{ref}, "wifi", now.Unix()+3600, now)
	if e != nil || p.ValidUntil() != now.Unix()+300 {
		t.Fatal("metadata extended source freshness", e)
	}
	if _, e = reader.PrepareSelection(ctx, target, []ProfileReference{ref}, "wifi", now.Unix()+3600, now.Add(300*time.Second)); !errors.Is(e, ErrDenied) {
		t.Fatal("stale snapshot renewed", e)
	}
}
func TestSQLSourceSelectionDoesNotTrustStoredProfileIDOrCiphertext(t *testing.T) {
	for _, change := range []string{"ciphertext", "profile-id", "invalid-outbound", "budget"} {
		t.Run(change, func(t *testing.T) {
			_, _, reader, _, source, snapshot, ref, now := selectionFixture(t)
			ctx := context.Background()
			var protected []byte
			if e := fixtureOwner.QueryRow(`SELECT profiles FROM catalog_snapshots WHERE id=$1`, snapshot.ID).Scan(&protected); e != nil {
				t.Fatal(e)
			}
			if change == "ciphertext" {
				protected[len(protected)-1] ^= 1
			} else {
				raw, e := reader.open(protected, aad("snapshot", source.ID+"/"+snapshot.ID, snapshot.SourceRevision))
				if e != nil {
					t.Fatal(e)
				}
				var profiles []StoredProfile
				if json.Unmarshal(raw, &profiles) != nil {
					t.Fatal("fixture profiles")
				}
				if change == "profile-id" {
					var node map[string]any
					_ = json.Unmarshal(profiles[0].Outbound, &node)
					node["server"] = "changed.example.invalid"
					profiles[0].Outbound, _ = json.Marshal(node)
				}
				if change == "invalid-outbound" {
					profiles[0].Outbound = json.RawMessage(`{"type":"direct","tag":"forged"}`)
				}
				if change == "budget" {
					profiles[0].Name = strings.Repeat("x", 17*1024*1024)
				}
				raw, _ = json.Marshal(profiles)
				snapshot.Hash = reader.hash(raw)
				protected, e = reader.seal(raw, aad("snapshot", source.ID+"/"+snapshot.ID, snapshot.SourceRevision))
				if e != nil {
					t.Fatal(e)
				}
			}
			// Owned fixture corruption intentionally bypasses only the immutable-row
			// trigger; runtime roles never have this privilege. Restore it before read.
			tx, e := fixtureOwner.Begin()
			if e != nil {
				t.Fatal(e)
			}
			if _, e = tx.Exec(`ALTER TABLE catalog_snapshots DISABLE TRIGGER catalog_snapshot_guard`); e != nil {
				t.Fatal(e)
			}
			if _, e = tx.Exec(`UPDATE catalog_snapshots SET profiles=$2,content_hash=$3 WHERE id=$1`, snapshot.ID, protected, snapshot.Hash); e != nil {
				t.Fatal(e)
			}
			if _, e = tx.Exec(`ALTER TABLE catalog_snapshots ENABLE TRIGGER catalog_snapshot_guard`); e != nil {
				t.Fatal(e)
			}
			if e = tx.Commit(); e != nil {
				t.Fatal(e)
			}
			if _, e = reader.PrepareSelection(ctx, SelectionTarget{source.Owner, "device-a"}, []ProfileReference{ref}, "wifi", now.Unix()+3600, now); e == nil {
				t.Fatal("forged or oversized snapshot selected")
			}
		})
	}
}
func TestSQLSourceSelectionResourceRotationAndDeviceSourceCannotWidenRecipients(t *testing.T) {
	api, worker, actor, now := databaseFixture(t)
	ctx := context.Background()
	reader := *api
	reader.DB = fixturePublisher
	resource, e := api.PutResource(ctx, actor, resourceExample(), resourceSecret("https://panel.example.invalid"), "", "selection-panel", now)
	if e != nil {
		t.Fatal(e)
	}
	draft := sourceExample(now)
	draft.Mode = "resource"
	draft.ResourceID = resource.ID
	draft.ExternalUserID = "42"
	source := mustSource(t, api, actor, draft, "selection-panel-source", now)
	if _, e = api.Queue(ctx, actor, source.ID, source.Revision, "selection-resource-fetch", nil, now); e != nil {
		t.Fatal(e)
	}
	job, e := worker.Claim(ctx, now)
	if e != nil {
		t.Fatal(e)
	}
	_, salt, _, _, e := worker.JobInput(ctx, job, now)
	if e != nil {
		t.Fatal(e)
	}
	profiles, e := subscriptions.Import(source.ID, salt, "uri", []byte("http://resource-proxy.example.invalid:443"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = worker.Complete(ctx, job, profiles, subscriptions.Quota{}, subscriptions.Cache{}, now); e != nil {
		t.Fatal(e)
	}
	ref := ProfileReference{source.ID, profiles[0].ID}
	target := SelectionTarget{source.Owner, "device-a"}
	prepared, e := reader.PrepareSelection(ctx, target, []ProfileReference{ref}, "wifi", now.Unix()+3600, now)
	if e != nil {
		t.Fatal(e)
	}
	r, impact, e := api.GetResource(ctx, actor, resource.ID, now)
	if e != nil {
		t.Fatal(e)
	}
	r = resourceDraft(r)
	r.Enabled = false
	if _, e = api.PutResource(ctx, actor, r, SecretPatch{Operation: "keep"}, impact.Hash, "disable-selection-resource", now); e != nil {
		t.Fatal(e)
	}
	if e = lockSelection(t, prepared, now); e == nil {
		t.Fatal("disabled provider resource passed signer fence")
	}
	device := sourceExample(now)
	device.ID = "device-source"
	device.Mode = "device"
	device.FetchDeviceID = "selection-device"
	device, e = api.PutSource(ctx, actor, device, SecretPatch{Operation: "replace", Value: []byte(`{"url":"https://subscription.example.invalid"}`)}, "selection-device-source", now)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = reader.PrepareSelection(ctx, SelectionTarget{"foreign-user", "foreign-device"}, []ProfileReference{{device.ID, "untrusted-profile"}}, "wifi", now.Unix()+3600, now); !errors.Is(e, ErrDenied) {
		t.Fatal("personal device source shared", e)
	}
}
func TestSQLSourceProfileReferencesSurviveResourceSwitchWithSameExternalID(t *testing.T) {
	api, worker, actor, now := databaseFixture(t)
	ctx := t.Context()
	reader := *api
	reader.DB = fixturePublisher
	target := SelectionTarget{Owner: sourceExample(now).Owner, Device: "device-a"}
	bind := func(panel string) Source {
		t.Helper()
		resource := resourceExample()
		resource.ID = panel
		if _, err := api.PutResource(ctx, actor, resource, resourceSecret("https://"+panel+".example.invalid"), "", "create-"+panel, now); err != nil {
			t.Fatal("register panel", err)
		}
		source := sourceExample(now)
		source.ID, source.Mode, source.ResourceID, source.ExternalUserID = "source-"+panel, "resource", panel, "42"
		return mustSource(t, api, actor, source, "bind-"+panel, now)
	}
	setEnabled := func(panel string, enabled bool) {
		t.Helper()
		resource, impact, err := api.GetResource(ctx, actor, panel, now)
		if err != nil || impact.Sources != 1 || resource.Enabled == enabled {
			t.Fatal("unexpected panel dependencies or state", err)
		}
		resource.Enabled = enabled
		request := fmt.Sprintf("toggle-%s-%d", panel, resource.Revision)
		if _, err = api.PutResource(ctx, actor, resourceDraft(resource), SecretPatch{Operation: "keep"}, impact.Hash, request, now); err != nil {
			t.Fatal("switch panel", err)
		}
	}
	prepare := func(ref ProfileReference) (*PreparedSelection, error) {
		return reader.PrepareSelection(ctx, target, []ProfileReference{ref}, "wifi", now.Unix()+3600, now)
	}
	refresh := func(source Source, request string) (ProfileReference, *PreparedSelection) {
		t.Helper()
		queued, err := api.Queue(ctx, actor, source.ID, source.Revision, request, nil, now)
		if err != nil {
			t.Fatal(err)
		}
		job, err := worker.Claim(ctx, now)
		if err != nil || job.ID != queued.ID || job.SourceID != source.ID {
			t.Fatal("wrong resource job", err)
		}
		input, salt, _, _, err := worker.JobInput(ctx, job, now)
		if err != nil || input.Owner != target.Owner || input.ResourceID != source.ResourceID || input.ExternalUserID != "42" {
			t.Fatal("wrong resource binding", err)
		}
		profiles, err := subscriptions.Import(input.ID, salt, "uri", []byte("http://proxy.example.invalid:443"))
		if err != nil || len(profiles) != 1 {
			t.Fatal("import identical outbound", err)
		}
		snapshot, err := worker.Complete(ctx, job, profiles, subscriptions.Quota{}, subscriptions.Cache{}, now)
		if err != nil || snapshot.State != "active" {
			t.Fatal("activate resource snapshot", err)
		}
		ref := ProfileReference{SourceID: source.ID, ProfileID: profiles[0].ID}
		selected, err := prepare(ref)
		if err != nil {
			t.Fatal("prepare current profile", err)
		}
		if refs := selected.ProfileReferences(); len(refs) != 1 || refs[0] != ref {
			t.Fatal("selection changed the source or profile reference")
		}
		if profile, ok := selected.Profile(ref); !ok || profile.ID != ref.ProfileID {
			t.Fatal("selected profile does not resolve by its original reference")
		}
		deps := selected.Dependencies()
		if len(deps) != 1 || deps[0].SourceID != source.ID || deps[0].SnapshotID != snapshot.ID || deps[0].ResourceRevision != job.ResourceRevision {
			t.Fatal("selected a different source snapshot")
		}
		if err = lockSelection(t, selected, now); err != nil {
			t.Fatal("lock current selection", err)
		}
		return ref, selected
	}

	// Both panels initially have the same revision, owner, external user and URI.
	// Only one panel is active at a time.
	a := bind("panel-a")
	refA, first := refresh(a, "first-a")
	setEnabled(a.ResourceID, false)
	b := bind("panel-b")
	refB, second := refresh(b, "first-b")
	if refA.ProfileID == refB.ProfileID || first.Dependencies()[0].ResourceRevision != second.Dependencies()[0].ResourceRevision {
		t.Fatal("identical inputs must yield independent profile IDs at the same panel revision")
	}
	if _, err := prepare(ProfileReference{SourceID: b.ID, ProfileID: refA.ProfileID}); !errors.Is(err, ErrDenied) {
		t.Fatal("profile from A resolved under B", err)
	}
	if _, err := prepare(refA); !errors.Is(err, ErrStale) {
		t.Fatal("disabled panel A still selectable", err)
	}
	if err := lockSelection(t, first, now); !errors.Is(err, ErrStale) {
		t.Fatal("B substituted for A at the final publication check", err)
	}

	setEnabled(b.ResourceID, false)
	setEnabled(a.ResourceID, true)
	if _, err := prepare(refA); !errors.Is(err, ErrStale) {
		t.Fatal("reactivation reused a snapshot from an earlier panel revision", err)
	}
	restored, current := refresh(a, "refresh-a")
	before, after := first.Dependencies()[0], current.Dependencies()[0]
	if restored != refA || after.ResourceRevision <= before.ResourceRevision || after.SnapshotID == before.SnapshotID {
		t.Fatal("refresh must retain the original reference with a new snapshot and panel revision")
	}
	if _, err := prepare(ProfileReference{SourceID: a.ID, ProfileID: refB.ProfileID}); !errors.Is(err, ErrDenied) {
		t.Fatal("profile from B resolved under A", err)
	}
	if err := lockSelection(t, first, now); !errors.Is(err, ErrConflict) {
		t.Fatal("refresh revived the original publication decision", err)
	}
	if err := lockSelection(t, second, now); !errors.Is(err, ErrStale) {
		t.Fatal("disabled panel B passed the final publication check", err)
	}
}

func TestSQLSourceSelectionCancellationAndStorageOutageFailClosed(t *testing.T) {
	_, _, reader, _, source, _, ref, now := selectionFixture(t)
	ctx := context.Background()
	target := SelectionTarget{source.Owner, "device-a"}
	prepared, e := reader.PrepareSelection(ctx, target, []ProfileReference{ref}, "wifi", now.Unix()+3600, now)
	if e != nil {
		t.Fatal(e)
	}
	hold, e := fixtureOwner.Begin()
	if e != nil {
		t.Fatal(e)
	}
	defer hold.Rollback()
	if _, e = hold.Exec(`SELECT id FROM catalog_sources WHERE id=$1 FOR UPDATE`, source.ID); e != nil {
		t.Fatal(e)
	}
	short, cancel := context.WithTimeout(ctx, 30*time.Millisecond)
	defer cancel()
	tx, e := fixturePublisher.BeginTx(short, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	if e = prepared.Lock(short, tx, now); e == nil {
		t.Fatal("blocked final source lock ignored cancellation")
	}
	if e = hold.Rollback(); e != nil {
		t.Fatal(e)
	}
	lost, e := sql.Open("pgx", "postgres://127.0.0.1:1/postgres?sslmode=disable&connect_timeout=1")
	if e != nil {
		t.Fatal(e)
	}
	defer lost.Close()
	broken := *reader
	broken.DB = lost
	if broken.PublicationRole(ctx) == nil {
		t.Fatal("outage accepted as reader role")
	}
	if _, e = broken.PrepareSelection(ctx, target, []ProfileReference{ref}, "wifi", now.Unix()+3600, now); !errors.Is(e, ErrUnavailable) {
		t.Fatal("storage outage returned usable selection", e)
	}
	var absent *PreparedSelection
	if absent.Lock(ctx, nil, now) == nil {
		t.Fatal("absent source fence accepted")
	}
	if prepared.Lock(ctx, nil, now) == nil {
		t.Fatal("nil publication transaction accepted")
	}
}

func TestSQLSelectionSubscriptionExpiryRechecksOwnerSharesAndActiveSnapshot(t *testing.T) {
	ctx := t.Context()
	api, worker, actor, now := databaseFixture(t)
	reader := *api
	reader.DB = fixturePublisher
	target := SelectionTarget{"owner-a", "device-a"}
	create := func(owner, id string) Source {
		t.Helper()
		source := sourceExample(now)
		source.ID, source.Mode, source.Owner = id, "server", owner
		patch := SecretPatch{Operation: "replace", Value: []byte(`{"url":"https://feed.example.invalid/subscription"}`)}
		stored, err := api.PutSource(ctx, actor, source, patch, "create-"+id, now)
		if err != nil {
			t.Fatal(err)
		}
		return stored
	}
	refresh := func(source Source, request, host, state string, expiry int64) ProfileReference {
		t.Helper()
		queued, err := api.Queue(ctx, actor, source.ID, source.Revision, request, nil, now)
		if err != nil {
			t.Fatal(err)
		}
		job, err := worker.Claim(ctx, now)
		if err != nil || job.ID != queued.ID {
			t.Fatal("expected queued feed", err)
		}
		_, salt, _, _, err := worker.JobInput(ctx, job, now)
		if err != nil {
			t.Fatal(err)
		}
		profiles, err := subscriptions.Import(source.ID, salt, "uri", []byte("http://"+host+".example.invalid:443"))
		if err != nil || len(profiles) != 1 {
			t.Fatal("synthetic feed", err)
		}
		quota := subscriptions.Quota{Known: true, ExpiresAt: expiry, ObservedAt: now.Unix()}
		snapshot, err := worker.Complete(ctx, job, profiles, quota, subscriptions.Cache{}, now)
		if err != nil || snapshot.State != state {
			t.Fatal("unexpected candidate state", state, err)
		}
		return ProfileReference{source.ID, profiles[0].ID}
	}
	locked := func(p *PreparedSelection, want int64) {
		t.Helper()
		tx, err := fixturePublisher.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if got, err := p.LockWithSubscriptionExpiry(ctx, tx, now); err != nil || got != want {
			t.Fatalf("locked expiry got %d, want %d: %v", got, want, err)
		}
	}
	prepare := func(until, want int64, refs ...ProfileReference) *PreparedSelection {
		t.Helper()
		p, err := reader.PrepareSelection(ctx, target, refs, "wifi", until, now)
		if err != nil || p.SubscriptionExpiresMs() != want {
			t.Fatal("incorrect prepared subscription deadline", err)
		}
		locked(p, want)
		return p
	}
	first, second := now.Unix()+300, now.Unix()+600
	a, b := create(target.Owner, "source-a"), create(target.Owner, "source-b")
	refA := refresh(a, "feed-a", "a", "active", second)
	refB := refresh(b, "feed-b", "b", "active", first)
	prepare(first-1, 0, refB, refA)
	prepare(first, first*1000, refA, refB)
	before := prepare(second, first*1000, refB, refA)
	// A quarantined replacement leaves the authorized head and its deadline
	// intact, but the provider's current expiry is no longer unambiguous.
	refresh(b, "pending-b", "replacement", "quarantined", second)
	locked(before, 0)
	if err := lockSelection(t, before, now); err != nil {
		t.Fatal("missing reason denied an otherwise valid publication", err)
	}
	if current := prepare(second, 0, refB); current.ValidUntil() != first {
		t.Fatal("the pending candidate changed the issued limit")
	}
	if next := refresh(b, "renew-b", "b", "active", second); next != refB {
		t.Fatal("renewal changed profile identity")
	}
	if err := lockSelection(t, before, now); !errors.Is(err, ErrConflict) {
		t.Fatal("renewed snapshot reused the old proof", err)
	}
	prepare(second, second*1000, refA, refB)
	other := create("owner-b", "shared-source")
	shared := refresh(other, "feed-shared", "shared", "active", second)
	shares, err := api.SetShares(ctx, actor, other.ID, other.Revision, Shares{Recipients: []Recipient{{Kind: "device", ID: target.Device}}}, "grant-device", now)
	if err != nil {
		t.Fatal(err)
	}
	prepare(second, 0, shared)
	mixed := prepare(second, 0, refA, shared)
	if _, err := api.SetShares(ctx, actor, other.ID, other.Revision, Shares{Revision: shares.Revision}, "remove-device", now); err != nil {
		t.Fatal(err)
	}
	if err := lockSelection(t, mixed, now); !errors.Is(err, ErrDenied) {
		t.Fatal("shared route survived grant revocation", err)
	}
}

func TestSQLSelectionSubscriptionExpiryRequiresProviderDateAfterURLChangeAndRevalidation(t *testing.T) {
	ctx := t.Context()
	api, worker, actor, now := databaseFixture(t)
	reader := *api
	reader.DB = fixturePublisher
	source := sourceExample(now)
	source.Mode = "server"
	target := SelectionTarget{source.Owner, "device-a"}
	deadline := now.Unix() + 300
	cache := subscriptions.Cache{ETag: `"accepted"`}
	var ref ProfileReference
	for _, step := range []struct {
		name, host string
		known      bool
		expires    int64
		wantMs     int64
	}{
		{"initial", "original", true, deadline, deadline * 1000},
		{"new-url-no-date", "replacement", true, 0, 0},
		{"revalidated-with-date", "", true, deadline, deadline * 1000},
		{"revalidated-no-quota", "", false, 0, 0},
		{"revalidated-zero", "", true, 0, 0},
		{"renewed", "", true, deadline + 60, (deadline + 60) * 1000},
	} {
		var sent *subscriptions.Cache
		if step.host != "" {
			patch := SecretPatch{Operation: "replace", Value: []byte(`{"url":"https://` + step.host + `.example.invalid/subscription"}`)}
			updated, err := api.PutSource(ctx, actor, sourceDraft(source), patch, "put-"+step.host, now)
			if err != nil {
				t.Fatal(step.name, err)
			}
			source = updated
		} else {
			sent = &cache
		}
		queued, err := api.Queue(ctx, actor, source.ID, source.Revision, step.name, nil, now)
		if err != nil {
			t.Fatal(step.name, err)
		}
		job, err := worker.Claim(ctx, now)
		if err != nil || job.ID != queued.ID {
			t.Fatal(step.name, "expected queued source", err)
		}
		var profiles []subscriptions.Profile
		if sent == nil {
			_, salt, _, _, err := worker.JobInput(ctx, job, now)
			if err != nil {
				t.Fatal(step.name, err)
			}
			profiles, err = subscriptions.Import(source.ID, salt, "uri", []byte("http://same.example.invalid:443"))
			if err != nil || len(profiles) != 1 {
				t.Fatal(step.name, "profile", err)
			}
			if ref.ProfileID == "" {
				ref = ProfileReference{source.ID, profiles[0].ID}
			}
		}
		quota := subscriptions.Quota{Known: step.known, ExpiresAt: step.expires, ObservedAt: now.Unix()}
		current, err := worker.complete(ctx, job, profiles, quota, cache, sent, now)
		until := max(deadline, step.expires)
		if err != nil || current.State != "active" || current.Quota.ExpiresAt != until || current.ValidUntil != until {
			t.Fatal(step.name, "access limit", err)
		}
		view, err := api.GetSnapshot(ctx, actor, source.ID, current.ID, now)
		if err != nil || view.Snapshot.Quota != current.Quota {
			t.Fatal(step.name, "public quota", err)
		}
		raw, err := json.Marshal(view)
		if err != nil || strings.Contains(string(raw), "providerExpiry") {
			t.Fatal(step.name, "private evidence in public snapshot", err)
		}
		p, err := reader.PrepareSelection(ctx, target, []ProfileReference{ref}, "wifi", deadline+600, now)
		if err != nil || p.ValidUntil() != until || p.SubscriptionExpiresMs() != step.wantMs {
			t.Fatal(step.name, "wrong publication limit or subscription expiry", err)
		}
		tx, err := fixturePublisher.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		got, err := p.LockWithSubscriptionExpiry(ctx, tx, now)
		tx.Rollback()
		if err != nil || got != step.wantMs {
			t.Fatalf("%s: locked expiry got %d, want %d: %v", step.name, got, step.wantMs, err)
		}
		now = now.Add(time.Second)
	}
}
