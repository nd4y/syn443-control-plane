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

func sourcePreviewCheck(t *testing.T, n networkFixture, c *ConfigurationControl, hidden ...string) func(string, int64, int64, bool, ...string) {
	t.Helper()
	_, call := configurationHTTPCaller(t, n, c)
	hidden = append(hidden, n.target.Device, "foreign-profile", "foreign-layer")
	return func(stage string, published, layers int64, incomplete bool, profiles ...string) {
		t.Helper()
		raw := call("source.get", stage, map[string]string{"id": n.source.ID}, 200)
		var detail catalog.SourceDetail
		if err := json.Unmarshal(raw, &detail); err != nil {
			t.Fatal("invalid source detail", err)
		}
		refs := detail.RouteDependencies
		slices.Sort(profiles)
		if refs.ProfileIDs == nil || refs.Incomplete != incomplete || refs.PublishedReferences != published || refs.LayerReferences != layers ||
			!slices.Equal(refs.ProfileIDs, profiles) {
			t.Fatal("unexpected dependency preview", stage, refs.PublishedReferences, refs.LayerReferences, refs.Incomplete)
		}
		for _, id := range hidden {
			if bytes.Contains(raw, []byte(id)) {
				t.Fatal("source preview exposed unrelated or recipient metadata", stage)
			}
		}
	}
}

// Each of these fixtures expects every listed layer to own a leaf of every
// listed profile. Check the stored identities as well as the public counts.
func assertLayerProfileOrigins(t *testing.T, n networkFixture, layers []configuration.Layer, profiles ...string) {
	t.Helper()
	type origin struct {
		source, profile, kind, id string
		revision                  int64
	}
	want := make(map[origin]bool)
	for _, layer := range layers {
		for _, profile := range profiles {
			want[origin{n.source.ID, profile, layer.Kind, layer.ID, layer.Revision}] = true
		}
	}
	rows, err := fixtureOwner.Query(`SELECT source_id,profile_id,kind,id,revision
		FROM managed_configuration_layer_profile_refs WHERE device=$1`, n.target.Device)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var row origin
		if err := rows.Scan(&row.source, &row.profile, &row.kind, &row.id, &row.revision); err != nil || !want[row] {
			t.Fatal("unexpected or repeated assigned layer origin", err)
		}
		delete(want, row)
	}
	if err := rows.Err(); err != nil || len(want) != 0 {
		t.Fatal("missing assigned layer origins", len(want), err)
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
	const secondDevice = "synthetic-second-recipient"
	const layer = "synthetic-private-layer"
	assertPreview := sourcePreviewCheck(t, n, c, secondDevice, layer, p.Bundles[0].Layers[0].ID)
	preview := prepareLayerPreview(t, n, c, p, publisher, "initial route preview")
	assertPreview("unpublished-chain", 0, 0, false)
	queueLayerPublish(t, n, c, preview, "initial route publish")
	if err := publisher.RunOnce(ctx, n.f.now.Add(time.Second)); err != nil {
		t.Fatal(err)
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
	assertLayerProfileOrigins(t, n, p.Bundles[0].Layers, entry.ProfileID, n.ref.ProfileID)
	assertPreview("published-chain", 2, 2, false, entry.ProfileID, n.ref.ProfileID)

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
	assertPreview("unpublished-replacement", 2, 2, false, entry.ProfileID, n.ref.ProfileID)
	queueLayerPublish(t, n, c, preview, "replacement route publish")
	if err = publisher.RunOnce(ctx, n.f.now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	n.f.now = n.f.now.Add(2 * time.Second)
	assertRefs(0, 1)
	assertLayerProfileOrigins(t, n, p.Bundles[0].Layers, n.ref.ProfileID)
	assertPreview("replacement-chain", 1, 1, false, n.ref.ProfileID)
	approved, err := n.api.ReviewSnapshot(ctx, n.actor, review, "approved-removal", n.f.now)
	if err != nil || approved.State != "active" {
		t.Fatal("old reference survived current route replacement", err)
	}
	active, err := n.api.GetSource(ctx, n.actor, n.source.ID, n.f.now)
	if err != nil || active.ActiveSnapshot != next.ID || active.CandidateSnapshot != "" {
		t.Fatal("review did not promote the exact candidate", err)
	}
	assertRefs(0, 1)
	assertPreview("retired-entry", 1, 1, false, n.ref.ProfileID)

	// Copy the real template assignment to a second head. Its device revision
	// is different, but the template revision and profile are shared.
	seedConfigurationDevice(t, storedLayersFixture{n: n}, secondDevice, true)
	if _, err := fixtureOwner.Exec(`WITH extra AS (
		INSERT INTO managed_configuration_versions(device,revision,owner,jkt,grant_hash,actor,preview,body_hash,approved_at_ms,approval_receipt)
		SELECT d.id,1,d.owner,d.jkt,v.grant_hash,v.actor,v.preview,v.body_hash,v.approved_at_ms,decode(repeat('00',29),'hex')
		FROM managed_configuration_versions v JOIN identity_devices d ON d.id=$2 WHERE v.device=$1 AND v.revision=2
		RETURNING device,revision,body_hash
	) INSERT INTO managed_configuration_heads(device,revision,body_hash,indexed_profile_revision,indexed_layer_revision)
	SELECT device,revision,body_hash,revision,revision FROM extra`, n.target.Device, secondDevice); err != nil {
		t.Fatal(err)
	}
	if _, err := fixtureOwner.Exec(`INSERT INTO managed_configuration_profile_refs(device,source_id,profile_id)
		VALUES($1,$2,$3),($1,'foreign-source','foreign-profile')`, secondDevice, n.source.ID, n.ref.ProfileID); err != nil {
		t.Fatal(err)
	}
	if _, err := fixtureOwner.Exec(`INSERT INTO managed_configuration_layer_profile_refs(device,source_id,profile_id,kind,id,revision)
		SELECT $1,source_id,profile_id,kind,id,revision FROM managed_configuration_layer_profile_refs WHERE device=$2`,
		secondDevice, n.target.Device); err != nil {
		t.Fatal(err)
	}
	assertRefs(0, 2)
	assertPreview("shared-template", 2, 1, false, n.ref.ProfileID)

	// A recipient still using the older template revision contributes its
	// own reference, even though its profile and template ID are unchanged.
	if _, err := fixtureOwner.Exec(`UPDATE managed_configuration_layer_profile_refs SET revision=1
		WHERE device=$1 AND kind='template' AND revision=2`, secondDevice); err != nil {
		t.Fatal(err)
	}
	assertPreview("two-template-revisions", 2, 2, false, n.ref.ProfileID)

	// A different origin for the same pair does count. An unrelated source
	// does not, and the separate manual registry still contributes one link.
	if _, err := fixtureOwner.Exec(`INSERT INTO managed_configuration_layer_profile_refs(device,source_id,profile_id,kind,id,revision)
		VALUES($1,$2,$3,'device',$1,1),($1,'foreign-source','foreign-profile','template','foreign-layer',1)`,
		secondDevice, n.source.ID, n.ref.ProfileID); err != nil {
		t.Fatal(err)
	}
	if _, err := fixtureOwner.Exec(`INSERT INTO catalog_dependencies(owner,layer_id,layer_revision,source_id,profile_id)
		VALUES($1,$2,1,$3,$4)`, n.source.Owner, layer, n.source.ID, n.ref.ProfileID); err != nil {
		t.Fatal(err)
	}
	assertRefs(0, 2)
	assertPreview("shared-exit", 2, 4, false, n.ref.ProfileID)

	// Either stale marker hides both origins on the second head. The first
	// template and the manual link remain. Device counts have their own fence.
	if _, err := fixtureOwner.Exec(`UPDATE managed_configuration_heads SET indexed_layer_revision=0 WHERE device=$1`, secondDevice); err != nil {
		t.Fatal(err)
	}
	assertRefs(0, 2)
	assertPreview("partial-layer-index", 2, 2, true, n.ref.ProfileID)
	if _, err := fixtureOwner.Exec(`UPDATE managed_configuration_heads SET indexed_profile_revision=0,indexed_layer_revision=revision WHERE device=$1`, secondDevice); err != nil {
		t.Fatal(err)
	}
	assertRefs(0, 1)
	assertPreview("partial-index", 1, 2, true, n.ref.ProfileID)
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
			} else {
				// Both static aliases use the same pair. The template owns each
				// sourceId and the device explicitly sets both profileId leaves.
				profile, err := json.Marshal(n.ref.ProfileID)
				if err != nil {
					t.Fatal(err)
				}
				p.Bundles[0].Layers = append(p.Bundles[0].Layers, configuration.Layer{
					Kind: "device", ID: n.target.Device, Revision: 1,
					Changes: []configuration.Change{
						{Path: "/graph/profiles/alias/profileId", Operation: "set", Value: profile},
						{Path: "/graph/profiles/proxy/profileId", Operation: "set", Value: profile},
					},
				})
			}
			layers := p.Bundles[0].Layers
			assertPreview := sourcePreviewCheck(t, n, c, layers[0].ID)
			checkCurrent := func(stage string) {
				t.Helper()
				assertLayerProfileOrigins(t, n, layers, n.ref.ProfileID)
				assertPreview(stage, 1, int64(len(layers)), false, n.ref.ProfileID)
			}
			preview := prepareLayerPreview(t, n, c, p, publisher, "historical preview")
			queueLayerPublish(t, n, c, preview, "historical publication")
			if err := publisher.RunOnce(ctx, n.f.now.Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			checkCurrent("original-origins")
			var before, after string
			readReceipt := func(dst *string) {
				t.Helper()
				if err := fixtureOwner.QueryRow(`SELECT concat_ws(':',v.revision,v.body_hash,v.approved_at_ms,p.expires_at_ms,d.refresh_after,d.jkt,
					(SELECT count(*) FROM managed_configuration_versions WHERE device=h.device))
					FROM managed_configuration_heads h JOIN managed_configuration_versions v USING(device,revision,body_hash)
					JOIN managed_configuration_previews p ON p.id=v.preview JOIN identity_devices d ON d.id=v.device
					WHERE h.device=$1`, n.target.Device).Scan(dst); err != nil {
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
			assertLayerProfileOrigins(t, n, nil)
			assertPreview("missing-profile-index", 0, 0, true)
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
			checkCurrent("recovered-origins")

			// A previously indexed deployment can have a complete profile index
			// and a missing layer marker. Stale rows must neither leak into the
			// view nor survive the worker's replacement of this head's origins.
			if _, err := fixtureOwner.Exec(`UPDATE managed_configuration_heads SET indexed_layer_revision=0
				WHERE device=$1 AND indexed_profile_revision=revision AND indexed_layer_revision=revision`, n.target.Device); err != nil {
				t.Fatal(err)
			}
			if _, err := fixtureOwner.Exec(`INSERT INTO managed_configuration_layer_profile_refs(device,source_id,profile_id,kind,id,revision)
				VALUES($1,$2,$3,'template','foreign-layer',1)`, n.target.Device, n.ref.SourceID, n.ref.ProfileID); err != nil {
				t.Fatal(err)
			}
			assertPreview("missing-layer-index", 1, 0, true, n.ref.ProfileID)
			if err := publisher.RunOnce(ctx, n.f.now.Add(48*time.Hour+time.Second)); err != nil {
				t.Fatal(err)
			}
			checkCurrent("recovered-layer-only")
			readReceipt(&after)
			if before != after {
				t.Fatal("layer-only recovery changed the publication, approval, device or clock")
			}
		})
	}
}

// The counter display deduplicates shared templates. A reassignment to a
// different recipient can keep the exact same profile, counts and template.
func TestSQLRetirementRechecksRecipientsAfterConcurrentReassignment(t *testing.T) {
	n, c, plan, publisher := layerPublisherFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	review := func(want int64) string {
		t.Helper()
		value, err := n.api.GetSourceDetail(ctx, n.actor, n.source.ID, n.f.now)
		refs := value.RouteDependencies
		if err != nil || !value.Enabled || value.Revision != n.source.Revision || refs.Incomplete ||
			refs.PublishedReferences != want || refs.LayerReferences != want || int64(len(refs.ProfileIDs)) != want ||
			want == 1 && refs.ProfileIDs[0] != n.ref.ProfileID || refs.ImpactHash == "" {
			t.Fatal("unexpected retirement preview", err)
		}
		return refs.ImpactHash
	}
	form := n.source
	form.Enabled = false
	form.State, form.AccessState, form.ActiveSnapshot, form.CandidateSnapshot = "", "", "", ""
	form.LastSync, form.NextSync, form.LastResourceRevision = 0, 0, 0
	retire := func(impact, request string) error {
		_, err := n.api.PutReviewedSource(ctx, n.actor, form, catalog.SecretPatch{Operation: "keep"}, impact, request, n.f.now)
		return err
	}
	empty := review(0)
	preview := prepareLayerPreview(t, n, c, plan, publisher, "retirement preview")
	queueLayerPublish(t, n, c, preview, "retirement publication")
	if err := publisher.RunOnce(ctx, n.f.now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := retire(empty, "before-assignment"); !errors.Is(err, catalog.ErrConflict) {
		t.Fatal("a new route bypassed review", err)
	}
	const next = "recipient-after-reassignment"
	seedConfigurationDevice(t, storedLayersFixture{n: n}, next, true)
	if _, err := fixtureOwner.Exec(`WITH extra AS (
		INSERT INTO managed_configuration_versions(device,revision,owner,jkt,grant_hash,actor,preview,body_hash,approved_at_ms,approval_receipt)
		SELECT d.id,1,d.owner,d.jkt,v.grant_hash,v.actor,v.preview,v.body_hash,v.approved_at_ms,decode(repeat('00',29),'hex')
		FROM managed_configuration_versions v JOIN identity_devices d ON d.id=$2 WHERE v.device=$1 AND v.revision=1
		RETURNING device,revision,body_hash
	) INSERT INTO managed_configuration_heads(device,revision,body_hash,indexed_profile_revision,indexed_layer_revision)
	SELECT device,revision,body_hash,revision,revision FROM extra`, n.target.Device, next); err != nil {
		t.Fatal(err)
	}
	first := review(1)
	tx, err := fixtureSigner.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT device FROM managed_configuration_heads WHERE device IN ($1,$2) ORDER BY device FOR UPDATE`, n.target.Device, next); err != nil {
		t.Fatal(err)
	}
	if err := replaceProfileReferences(ctx, tx, n.target.Device, 1, nil, nil); err != nil {
		t.Fatal(err)
	}
	// The old source stays fenced even when a plan removes its last reference.
	var free bool
	if err := fixtureOwner.QueryRowContext(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended($1,0))`, catalog.SourceMembershipLock+n.source.ID).Scan(&free); err != nil || free {
		t.Fatal("removal released source fence", err)
	}
	ref := catalog.ProfileReference{SourceID: n.source.ID, ProfileID: n.ref.ProfileID}
	layer := plan.Bundles[0].Layers[0]
	rows := []layerProfileReference{{ProfileReference: ref, Origin: configuration.Origin{Kind: layer.Kind, LayerID: layer.ID, Revision: layer.Revision}}}
	if err := replaceProfileReferences(ctx, tx, next, 1, []catalog.ProfileReference{ref}, rows); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { result <- retire(first, "old-recipient") }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		select {
		case err := <-result:
			t.Fatal("retirement did not wait for the pending publisher", err)
		default:
		}
		var blocked bool
		if err := fixtureOwner.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity
			WHERE usename='syn443_control_api' AND wait_event_type='Lock' AND query LIKE 'SELECT pg_advisory_xact_lock(%')`).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no pending retirement lock")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-result; !errors.Is(err, catalog.ErrConflict) {
		t.Fatal("retirement accepted a different recipient", err)
	}
	second := review(1)
	if first == second {
		t.Fatal("composition lost recipient identity")
	}
	if _, err := fixtureOwner.Exec(`UPDATE managed_configuration_layer_profile_refs SET revision=revision+1 WHERE device=$1`, next); err != nil {
		t.Fatal(err)
	}
	if err := retire(second, "prior-layer"); !errors.Is(err, catalog.ErrConflict) {
		t.Fatal("retirement accepted a different origin revision", err)
	}
	if err := retire(review(1), "new-recipient"); err != nil {
		t.Fatal(err)
	}
}
