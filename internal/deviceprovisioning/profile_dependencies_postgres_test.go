//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

func manualProfileRefresh(t *testing.T, n networkFixture) func(string, []string) catalog.Source {
	t.Helper()
	ctx := context.Background()
	store, err := catalog.NewStore(fixtureSourceWorker, bytes.Repeat([]byte{81}, 32))
	if err != nil {
		t.Fatal(err)
	}
	worker := catalog.Worker{Store: store, Clock: func() time.Time { return n.f.now }}
	return func(operation string, lines []string) catalog.Source {
		t.Helper()
		job, err := n.api.Queue(ctx, n.actor, n.source.ID, n.source.Revision, operation, []byte(strings.Join(lines, "\n")), n.f.now)
		if err != nil {
			t.Fatal(err)
		}
		finished, err := worker.ProcessOne(ctx)
		if err != nil || finished.ID != job.ID || finished.Phase != "succeeded" {
			t.Fatal("source sync did not finish", finished.Phase, err)
		}
		source, err := n.api.GetSource(ctx, n.actor, n.source.ID, n.f.now)
		if err != nil {
			t.Fatal(err)
		}
		return source
	}
}

func TestSQLPublishedReferencesSurviveProfileRenameAndReorder(t *testing.T) {
	ctx := t.Context()
	n, control, proposal, publisher := layerPublisherFixture(t)
	refresh := manualProfileRefresh(t, n)
	initial := refresh("initial-chain", []string{
		"http://entry.example.invalid:443#first", "http://proxy.example.invalid:443#second",
	})
	original, err := n.api.GetSnapshot(ctx, n.actor, n.source.ID, initial.ActiveSnapshot, n.f.now)
	if err != nil || len(original.Profiles) != 2 || original.Profiles[0].Name != "first" || original.Profiles[1].Name != "second" {
		t.Fatal("expected two selectable profiles", err)
	}
	entry := configuration.ProfileReference{SourceID: n.source.ID, ProfileID: original.Profiles[0].ID}
	exit := configuration.ProfileReference{SourceID: n.source.ID, ProfileID: original.Profiles[1].ID}
	if entry == exit || exit != n.ref {
		t.Fatal("profile names changed the existing exit or merged the two hops")
	}
	graph, err := json.Marshal(configuration.Graph{
		Profiles:  map[string]configuration.ProfileReference{"entry": entry, "exit": exit},
		Chains:    map[string]configuration.Chain{"tunnel": {DialOrder: []string{"entry", "exit"}}},
		Balancers: map[string]configuration.Balancer{}, Final: "tunnel",
	})
	change := &proposal.Bundles[0].Layers[0].Changes[1]
	if err != nil || change.Path != "/graph" {
		t.Fatal("expected an editable graph layer", err)
	}
	change.Value = graph
	preview := prepareLayerPreview(t, n, control, proposal, publisher, "chain preview")
	queueLayerPublish(t, n, control, preview, "chain publish")
	if err := publisher.RunOnce(ctx, n.f.now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	authority := &NetworkAuthority{Sources: publisher.Sources, Layers: &SQLNetworkLayers{
		Store: publisher.Store, ControlOrigin: control.Origin, Roots: publisher.Roots,
	}}
	n.publisher.Configurations = authority
	issue := func(at time.Time, snapshot string, revision int64) []byte {
		t.Helper()
		target := n.target
		target.CurrentRevision = revision - 1
		prepared, err := authority.Prepare(ctx, target, at)
		if err != nil {
			t.Fatal("prepare the original assignment", err)
		}
		fence, ok := prepared.Fence.(*networkFence)
		if !ok || fence.sources == nil {
			t.Fatal("manual selection lost its source fence")
		}
		if deps := fence.sources.Dependencies(); len(deps) != 1 || deps[0].SourceID != n.source.ID || deps[0].SnapshotID != snapshot {
			t.Fatal("preparation did not resolve the current snapshot")
		}
		if err := n.publisher.RunOnce(ctx, at); err != nil {
			t.Fatal(err)
		}
		var ciphertext []byte
		var actual, sourceRevision int64
		var sourceHash string
		if err := fixtureOwner.QueryRowContext(ctx, `SELECT revision,publication,publication_source_revision,publication_source_hash
			FROM identity_devices WHERE id=$1`, target.Device).Scan(&actual, &ciphertext, &sourceRevision, &sourceHash); err != nil ||
			actual != revision || sourceRevision != 1 || sourceHash != preview.Preview.DraftHash {
			t.Fatal("device policy did not renew from the original approval", err)
		}
		plain, err := n.publisher.Store.Open(ciphertext, fmt.Sprintf("publication/v1/%s/%d", target.Device, revision))
		if err != nil {
			t.Fatal(err)
		}
		verified, err := policy.VerifyBound(string(plain), publisher.Roots, target.Device, target.Thumbprint, at)
		if err != nil || verified.Revision != revision {
			t.Fatal("invalid device-bound policy", err)
		}
		engine, err := base64.RawURLEncoding.Strict().DecodeString(verified.EngineConfigB64)
		if err != nil || !bytes.Equal(engine, prepared.EngineConfig) {
			t.Fatal("signed engine differs from the prepared selection", err)
		}
		return engine
	}
	before := issue(n.f.now.Add(2*time.Second), initial.ActiveSnapshot, 2)

	// Only the provider feed changes. Never rebuild or reapprove the graph.
	n.f.now = n.f.now.Add(3 * time.Second)
	next := refresh("reordered-chain", []string{
		"http://proxy.example.invalid:443#renamed-exit", "http://entry.example.invalid:443#renamed-entry",
	})
	updated, err := n.api.GetSnapshot(ctx, n.actor, n.source.ID, next.ActiveSnapshot, n.f.now)
	if err != nil || next.ActiveSnapshot == initial.ActiveSnapshot || updated.Snapshot.State != "active" || len(updated.Profiles) != 2 ||
		updated.Profiles[0].Name != "renamed-exit" || updated.Profiles[0].ID != exit.ProfileID ||
		updated.Profiles[1].Name != "renamed-entry" || updated.Profiles[1].ID != entry.ProfileID {
		t.Fatal("refresh lost the original manual references", err)
	}
	after := issue(n.f.now.Add(10*time.Minute), next.ActiveSnapshot, 3)
	if !bytes.Equal(before, after) {
		t.Fatal("renaming and reordering changed the signed route")
	}
	var issued struct {
		Route     struct{ Final string }
		Outbounds []struct{ Tag, Server, Detour string }
	}
	if err := json.Unmarshal(after, &issued); err != nil || issued.Route.Final != "tunnel" {
		t.Fatal("signed route lost the selected chain", err)
	}
	var hasEntry, hasExit bool
	for _, out := range issued.Outbounds {
		switch out.Tag {
		case "entry":
			hasEntry = out.Server == "entry.example.invalid" && out.Detour == ""
		case "tunnel":
			hasExit = out.Server == "proxy.example.invalid" && out.Detour == "entry"
		}
	}
	if !hasEntry || !hasExit {
		t.Fatal("signed route substituted or reversed a manually selected hop")
	}
}

func TestSQLPublishedReferencesProtectSourceUntilRouteReplacement(t *testing.T) {
	ctx := context.Background()
	n, c, p, publisher := layerPublisherFixture(t)
	refresh := manualProfileRefresh(t, n)

	lines := []string{
		"http://entry.example.invalid:443#entry", "http://proxy.example.invalid:443",
		"http://one.example.invalid:443", "http://two.example.invalid:443",
		"http://three.example.invalid:443", "http://four.example.invalid:443",
	}
	initial := refresh("chain-feed", lines)
	working, err := n.api.GetSnapshot(ctx, n.actor, n.source.ID, initial.ActiveSnapshot, n.f.now)
	if err != nil || len(working.Profiles) != len(lines) {
		t.Fatal("working feed", err)
	}
	var entry configuration.ProfileReference
	for _, profile := range working.Profiles {
		if profile.Name == "entry" {
			entry = configuration.ProfileReference{SourceID: n.source.ID, ProfileID: profile.ID}
		}
	}
	if entry.ProfileID == "" || entry == n.ref {
		t.Fatal("chain must use distinct entry and exit profiles")
	}
	graph := configuration.Graph{
		Profiles:  map[string]configuration.ProfileReference{"entry": entry, "exit": n.ref},
		Chains:    map[string]configuration.Chain{"tunnel": {DialOrder: []string{"entry", "exit"}}},
		Balancers: map[string]configuration.Balancer{}, Final: "tunnel",
	}
	setGraph := func() {
		t.Helper()
		raw, err := json.Marshal(graph)
		if err != nil {
			t.Fatal(err)
		}
		for i, change := range p.Bundles[0].Layers[0].Changes {
			if change.Path == "/graph" {
				p.Bundles[0].Layers[0].Changes[i].Value = raw
				return
			}
		}
		t.Fatal("missing graph layer")
	}
	setGraph()
	preview := prepareLayerPreview(t, n, c, p, publisher, "initial route preview")
	queueLayerPublish(t, n, c, preview, "initial route publish")
	if err := publisher.RunOnce(ctx, n.f.now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	_, call := configurationHTTPCaller(t, n, c)
	const secondDevice = "synthetic-second-recipient"
	const layer = "synthetic-private-layer"
	assertPreview := func(stage string, published, layers int64, incomplete bool, profiles ...string) {
		t.Helper()
		raw := call("source.get", stage, map[string]string{"id": n.source.ID}, 200)
		var detail catalog.SourceDetail
		if err := json.Unmarshal(raw, &detail); err != nil {
			t.Fatal("invalid source detail", err)
		}
		refs := detail.RouteDependencies
		slices.Sort(profiles)
		if refs.Incomplete != incomplete || refs.PublishedReferences != published || refs.LayerReferences != layers ||
			!slices.Equal(refs.ProfileIDs, profiles) {
			t.Fatal("unexpected dependency preview", stage, refs.PublishedReferences, refs.LayerReferences, refs.Incomplete)
		}
		for _, hidden := range []string{n.target.Device, secondDevice, layer, "foreign-profile"} {
			if bytes.Contains(raw, []byte(hidden)) {
				t.Fatal("source preview exposed unrelated or recipient metadata", stage)
			}
		}
	}
	assertRefs := func(wantEntry, wantExit int) {
		t.Helper()
		var entries, exits int
		if err := fixtureSourceWorker.QueryRow(`SELECT count(*) FILTER(WHERE profile_id=$2), count(*) FILTER(WHERE profile_id=$3)
			FROM catalog_published_references WHERE source_id=$1`, n.source.ID, entry.ProfileID, n.ref.ProfileID).Scan(&entries, &exits); err != nil || entries != wantEntry || exits != wantExit {
			t.Fatal("unexpected published chain dependencies", entries, exits, err)
		}
	}
	assertRefs(1, 1)
	assertPreview("published-chain", 2, 0, false, entry.ProfileID, n.ref.ProfileID)

	// One missing profile out of six is below the mass-removal threshold.
	n.f.now = n.f.now.Add(2 * time.Second)
	current := refresh("remove-only-entry", lines[1:])
	if current.ActiveSnapshot != initial.ActiveSnapshot || current.CandidateSnapshot == "" {
		t.Fatal("removing the published entry replaced the working feed")
	}
	candidate, err := n.api.GetSnapshot(ctx, n.actor, n.source.ID, current.CandidateSnapshot, n.f.now)
	if err != nil || len(candidate.Profiles) != len(lines)-1 || candidate.Snapshot.State != "quarantined" || candidate.Snapshot.Reason != "referenced_profile_removed" {
		t.Fatal("referenced entry removal escaped quarantine", err)
	}
	next := candidate.Snapshot
	review := catalog.Review{SourceID: current.ID, SourceRevision: current.Revision, Active: current.ActiveSnapshot, Candidate: next.ID, Hash: next.Hash, Approve: true}
	if _, err = n.api.ReviewSnapshot(ctx, n.actor, review, "premature-removal", n.f.now); !errors.Is(err, catalog.ErrConflict) {
		t.Fatal("manual approval removed a live dependency", err)
	}

	// Commit an ordinary replacement before the quarantined candidate can be promoted.
	p.Bundles[0].BaseRevision = 1
	p.Bundles[0].BaseHash = preview.Preview.DraftHash
	p.TargetKind = "template"
	p.TargetID = p.Bundles[0].Layers[0].ID
	p.Bundles[0].Layers[0].Revision = 2
	delete(graph.Profiles, "entry")
	delete(graph.Chains, "tunnel")
	graph.Final = "exit"
	setGraph()
	preview = prepareLayerPreview(t, n, c, p, publisher, "replacement route preview")
	queueLayerPublish(t, n, c, preview, "replacement route publish")
	if err = publisher.RunOnce(ctx, n.f.now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	n.f.now = n.f.now.Add(2 * time.Second)
	assertRefs(0, 1)
	assertPreview("replacement-chain", 1, 0, false, n.ref.ProfileID)
	approved, err := n.api.ReviewSnapshot(ctx, n.actor, review, "approved-removal", n.f.now)
	if err != nil || approved.State != "active" {
		t.Fatal("old reference survived current route replacement", err)
	}
	active, err := n.api.GetSource(ctx, n.actor, n.source.ID, n.f.now)
	if err != nil || active.ActiveSnapshot != next.ID || active.CandidateSnapshot != "" {
		t.Fatal("review did not promote the exact candidate", err)
	}
	assertRefs(0, 1)
	assertPreview("retired-entry", 1, 0, false, n.ref.ProfileID)

	// A second head references the same exit. Its unrelated source must not
	// change the preview, and a layer can independently reference that exit.
	seedConfigurationDevice(t, storedLayersFixture{n: n}, secondDevice, true)
	if _, err := fixtureOwner.Exec(`WITH extra AS (
		INSERT INTO managed_configuration_versions(device,revision,owner,jkt,grant_hash,actor,preview,body_hash,approved_at_ms,approval_receipt)
		SELECT d.id,1,d.owner,d.jkt,v.grant_hash,v.actor,v.preview,v.body_hash,v.approved_at_ms,decode(repeat('00',29),'hex')
		FROM managed_configuration_versions v JOIN identity_devices d ON d.id=$2 WHERE v.device=$1 AND v.revision=2
		RETURNING device,revision,body_hash
	) INSERT INTO managed_configuration_heads(device,revision,body_hash,indexed_profile_revision)
	SELECT device,revision,body_hash,revision FROM extra`, n.target.Device, secondDevice); err != nil {
		t.Fatal(err)
	}
	if _, err := fixtureOwner.Exec(`INSERT INTO managed_configuration_profile_refs(device,source_id,profile_id)
		VALUES($1,$2,$3),($1,'foreign-source','foreign-profile')`, secondDevice, n.source.ID, n.ref.ProfileID); err != nil {
		t.Fatal(err)
	}
	if _, err := fixtureOwner.Exec(`INSERT INTO catalog_dependencies(owner,layer_id,layer_revision,source_id,profile_id)
		VALUES($1,$2,1,$3,$4)`, n.source.Owner, layer, n.source.ID, n.ref.ProfileID); err != nil {
		t.Fatal(err)
	}
	assertRefs(0, 2)
	assertPreview("shared-exit", 2, 1, false, n.ref.ProfileID)

	// A legacy writer invalidates the second index. The first head is still
	// known, so show the lower bound without counting stale rows or the marker.
	if _, err := fixtureOwner.Exec(`UPDATE managed_configuration_heads SET indexed_profile_revision=0 WHERE device=$1`, secondDevice); err != nil {
		t.Fatal(err)
	}
	assertRefs(0, 1)
	assertPreview("partial-index", 1, 1, true, n.ref.ProfileID)
}

func TestSQLRecoversLegacyConfigurationReferencesWithoutRenewal(t *testing.T) {
	for _, mode := range []string{"static", "adaptive"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			n, c, p, publisher := layerPublisherFixture(t)
			if mode == "adaptive" {
				seedAdaptiveAvailability(t, &n)
				configureAdaptiveNetworkFixture(t, &n, adaptiveAuthorityPlan(t, []configuration.ProfileReference{n.ref}))
				p.Bundles[0].Layers = n.approved.Layers
			}
			preview := prepareLayerPreview(t, n, c, p, publisher, "historical preview")
			queueLayerPublish(t, n, c, preview, "historical publication")
			if err := publisher.RunOnce(ctx, n.f.now.Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			var before, after string
			readReceipt := func(dst *string) {
				t.Helper()
				if err := fixtureOwner.QueryRow(`SELECT concat_ws(':',v.revision,v.body_hash,v.approved_at_ms,p.expires_at_ms,d.refresh_after,d.jkt)
					FROM managed_configuration_versions v JOIN managed_configuration_previews p ON p.id=v.preview JOIN identity_devices d ON d.id=v.device WHERE v.device=$1`, n.target.Device).Scan(dst); err != nil {
					t.Fatal(err)
				}
			}
			readReceipt(&before)
			if _, err := fixtureOwner.Exec(`DELETE FROM managed_configuration_profile_refs; UPDATE managed_configuration_heads SET indexed_profile_revision=0`); err != nil {
				t.Fatal(err)
			}
			var unknown bool
			if err := fixtureSourceWorker.QueryRow(`SELECT EXISTS(SELECT FROM catalog_published_references WHERE source_id IS NULL)`).Scan(&unknown); err != nil || !unknown {
				t.Fatal("missing legacy fence", err)
			}
			// An idle normal worker can recover a head after the preview and plan expired.
			if err := publisher.RunOnce(ctx, n.f.now.Add(48*time.Hour)); err != nil {
				t.Fatal(err)
			}
			var count int
			if err := fixtureSourceWorker.QueryRow(`SELECT count(*) FILTER(WHERE source_id=$1 AND profile_id=$2),bool_or(source_id IS NULL)
				FROM catalog_published_references`, n.ref.SourceID, n.ref.ProfileID).Scan(&count, &unknown); err != nil || count != 1 || unknown {
				t.Fatal("historical source scope", err, count, unknown)
			}
			readReceipt(&after)
			if before != after {
				t.Fatal("backfill changed an approval, device or clock")
			}
		})
	}
}
