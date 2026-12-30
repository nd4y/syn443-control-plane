//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/contracts"
	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
)

type conflictEditor struct {
	actor, token string
	key          *ecdsa.PrivateKey
}

func newConflictEditor(t *testing.T, oidc *configurationAdminOIDCFixture, client, subject, fixtureActor string, at time.Time) conflictEditor {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("generate independent proof key", err)
	}
	thumbprint, err := identity.PublicJWK(&key.PublicKey).Thumbprint()
	if err != nil {
		t.Fatal("bind synthetic admin access token", err)
	}
	actor := enrollment.Owner(oidc.adminIssuer, subject)
	grant, err := fixtureOwner.ExecContext(t.Context(), `INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires)
 SELECT $1,action,target_kind,target_id,expires FROM catalog_acl
 WHERE actor=$2 AND action='*' AND target_kind='*' AND target_id='*'`, actor, fixtureActor)
	if err != nil {
		t.Fatal("copy the existing disposable admin fixture grant", err)
	}
	if count, err := grant.RowsAffected(); err != nil || count != 1 {
		t.Fatal("expected exactly the existing fixture grant", err)
	}
	return conflictEditor{actor, oidc.token(t, oidc.adminIssuer, client, subject, thumbprint, at), key}
}

func conflictSourceRefresh(t *testing.T, n networkFixture, clock func() time.Time) catalog.SnapshotView {
	t.Helper()
	ctx := t.Context()
	prior, err := n.api.GetSource(ctx, n.actor, n.source.ID, clock())
	if err != nil || prior.ActiveSnapshot == "" {
		t.Fatal("read the source bound to the captured preview", err)
	}
	const feed = "http://proxy.example.invalid:443\nhttp://unrelated.example.invalid:443"
	job, err := n.api.Queue(ctx, n.actor, prior.ID, prior.Revision, "synthetic-ac27-feed-refresh", []byte(feed), clock())
	if err != nil {
		t.Fatal("queue the genuine manual subscription refresh", err)
	}
	store, err := catalog.NewStore(fixtureSourceWorker, bytes.Repeat([]byte{81}, 32))
	if err != nil {
		t.Fatal("open the existing restricted source worker store", err)
	}
	worker := catalog.Worker{Store: store, Clock: clock}
	completed, err := worker.ProcessOne(ctx)
	if err != nil || completed.ID != job.ID || completed.Phase != "succeeded" {
		t.Fatal("actual catalog worker could not complete the subscription refresh", err)
	}
	current, err := n.api.GetSource(ctx, n.actor, prior.ID, clock())
	if err != nil || current.ActiveSnapshot == "" || current.ActiveSnapshot == prior.ActiveSnapshot {
		t.Fatal("subscription refresh did not advance the active source snapshot", err)
	}
	view, err := n.api.GetSnapshot(ctx, n.actor, current.ID, current.ActiveSnapshot, clock())
	if err != nil || len(view.Profiles) != 2 || view.Snapshot.State != "active" {
		t.Fatal("read real active source contents", err)
	}
	for _, profile := range view.Profiles {
		if profile.ID == n.ref.ProfileID {
			return view
		}
	}
	t.Fatal("source refresh must retain the existing referenced profile")
	return catalog.SnapshotView{}
}

func conflictPublishedState(t *testing.T, device string) string {
	t.Helper()
	var digest string
	if err := fixtureOwner.QueryRowContext(t.Context(), `SELECT encode(sha256(convert_to(jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(h) ORDER BY kind,id) FROM managed_configuration_layer_heads h),
 (SELECT jsonb_agg(to_jsonb(v) ORDER BY kind,id,revision) FROM managed_configuration_layer_versions v),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)) FROM catalog_published_references r),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)) FROM managed_configuration_layer_profile_refs r)
 )::text,'UTF8')),'hex')`).Scan(&digest); err != nil || digest == "" {
		t.Fatal("snapshot layer, approval version and source-reference effects", err)
	}
	return digest + joinedTrialOrdinarySnapshot(t, device)
}

func resolveNativeDNSConflict(t *testing.T, base, current ConfigurationInventory, draft ConfigurationDraft) ConfigurationDraft {
	t.Helper()
	if len(draft.Proposal.Bundles) != 1 || len(current.Layers) != 2 ||
		current.Layers[1].Kind != "device" || current.Layers[1].ID != current.Device {
		t.Fatal("expected one assigned device override")
	}
	bundle := draft.Proposal.Bundles[0]
	if bundle.Device != current.Device || bundle.BaseRevision != base.Revision || bundle.BaseHash != base.Hash {
		t.Fatal("the retained draft lost its original base")
	}
	local, _, err := configuration.MergeNetworkPlan(t.Context(), bundle.Layers)
	if err != nil {
		t.Fatal("read the retained mobile changes", err)
	}
	review, err := configuration.Rebase(t.Context(), base.Effective.Document, local.Document, current.Effective.Document,
		func(raw json.RawMessage) error {
			_, err := configuration.DecodeNetworkPlan(raw)
			return err
		})
	if err != configuration.ErrConflict || len(review.Conflicts) != 1 || !bytes.Equal(review.Document, current.Effective.Document) {
		t.Fatal("unresolved conflict must keep the web value and independent web change for review", err)
	}
	conflict := review.Conflicts[0]
	if conflict.Path != "/network/dnsStrategy" || !conflict.Base.Present || !conflict.Local.Present || !conflict.Server.Present ||
		string(conflict.Base.Value) != `"prefer_ipv4"` || string(conflict.Local.Value) != `"ipv4_only"` || string(conflict.Server.Value) != `"prefer_ipv6"` {
		t.Fatal("the conflict must expose the exact base, mobile and web values")
	}

	// Explicitly choose the mobile value for this path only. Start from the
	// current layers so every other web edit survives without flattening them.
	bundle.BaseRevision, bundle.BaseHash = current.Revision, current.Hash
	bundle.Layers = append([]configuration.Layer(nil), current.Layers...)
	device := &bundle.Layers[1]
	device.Changes = append([]configuration.Change(nil), device.Changes...)
	for i, change := range device.Changes {
		if change.Path == conflict.Path && change.Operation == "set" && bytes.Equal(change.Value, conflict.Server.Value) {
			device.Changes[i].Value = conflict.Local.Value
			device.Revision++
			draft.Proposal.Bundles = []LayerBundle{bundle}
			draft.Proposal.DraftRevision++
			draft.SavedAtMs = 0
			return draft
		}
	}
	t.Fatal("the reviewed DNS conflict did not match the device override")
	return ConfigurationDraft{}
}

func TestConfigurationHTTPRejectsCompetingHeadAndSubscriptionSnapshot(t *testing.T) {
	for _, scenario := range []string{"web-head-advanced", "source-snapshot-advanced", "both-advanced"} {
		t.Run(scenario, func(t *testing.T) {
			n, control, initial, publisher := layerPublisherFixture(t)
			oidc := newConfigurationAdminOIDCFixture(t)
			runtime := runtimeConfiguration(t)
			runtime.Issuer, runtime.ControlOrigin = oidc.adminIssuer, control.Origin
			admins, err := runtime.AdminVerifier(t.Context(), oidc.server.Client().Transport)
			if err != nil {
				t.Fatal("use the actual admin OIDC verifier", err)
			}
			control.Verifier, publisher.Verifier = admins, admins
			api, err := catalog.NewAPI(n.api, admins, control.Origin, control.AssuranceACR, false)
			if err != nil {
				t.Fatal("open the existing catalog action path", err)
			}
			started := time.Now()
			clock := func() time.Time { return n.f.now.Add(time.Since(started)) }
			api.Configurations, api.Clock = control.ControlAction, clock
			web := newConflictEditor(t, oidc, "syn443-control-web", "synthetic-ac27-web", n.actor.ID, clock())
			native := newConflictEditor(t, oidc, "syn443-control-mobile", "synthetic-ac27-native", n.actor.ID, clock())
			if web.actor == native.actor || len(admins) != 2 {
				t.Fatal("the two editors must have separate signed identities and client verifiers")
			}
			for i, verifier := range admins {
				own, other := web, native
				if runtime.ClientIDs[i] == "syn443-control-mobile" {
					own, other = native, web
				}
				verified, err := verifier.Verify(t.Context(), own.token, clock())
				if err != nil || enrollment.Owner(verified.Issuer, verified.Subject) != own.actor {
					t.Fatal("the pinned client verifier rejected its editor", err)
				}
				if _, err := verifier.Verify(t.Context(), other.token, clock()); err == nil {
					t.Fatal("the client verifier accepted a token for the other editor's client")
				}
			}
			call := func(editor conflictEditor, action, op string, payload, out any, wantStatus int, review bool) {
				t.Helper()
				body, err := json.Marshal(payload)
				if err != nil {
					t.Fatal("encode synthetic payload", err)
				}
				raw, err := json.Marshal(invitation.Envelope{Version: 1, Action: action, RequestID: identity.Hash([]byte(op)), Payload: body})
				if err != nil {
					t.Fatal("encode original action envelope", err)
				}
				r := httptest.NewRequest(http.MethodPost, control.Origin+"/v1/control/action", bytes.NewReader(raw))
				r.RemoteAddr = "127.0.0.1:8000"
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set("Authorization", "DPoP "+editor.token)
				r.Header.Set("DPoP", signed(t, editor.key, control.Origin+"/v1/control/action", editor.token, "", raw, clock()))
				if review {
					r.Header.Set(contracts.ConfigurationReviewHeader, "1")
				}
				w := httptest.NewRecorder()
				api.ServeHTTP(w, r)
				if w.Code != wantStatus {
					t.Fatalf("%s: got HTTP %d, want %d", op, w.Code, wantStatus)
				}
				if out != nil && json.Unmarshal(w.Body.Bytes(), out) != nil {
					t.Fatal("decode authenticated HTTP response", op)
				}
			}
			request := func(editor conflictEditor, action, op string, payload any, review bool) ConfigurationRequestView {
				t.Helper()
				var result ConfigurationRequestView
				call(editor, action, op, payload, &result, http.StatusOK, review)
				return result
			}
			preview := func(editor conflictEditor, proposal LayerProposal, name string, webReview bool) configurationPublishInput {
				t.Helper()
				queued := request(editor, "configuration.preview.request", name+" preview", configurationPreviewInput{proposal}, false)
				if queued.State != "queued" {
					t.Fatal("original preview did not queue", name)
				}
				if err := publisher.RunOnce(t.Context(), clock()); err != nil {
					t.Fatal("compile the authenticated preview", name, err)
				}
				result := request(editor, "configuration.request.get", name+" read preview", map[string]string{"id": queued.ID}, webReview)
				var decoded webConfigurationPreview
				if result.State != "ready" || identity.DecodeConfiguration(result.Result, &decoded) != nil ||
					decoded.PreviewID != queued.ID || decoded.Preview.Actor != editor.actor || (decoded.Review != nil) != webReview {
					t.Fatal("preview did not bind the original editor and response shape", name)
				}
				bundle := proposal.Bundles[0]
				recipients := decoded.Preview.Recipients
				if decoded.Preview.DraftID != proposal.DraftID || decoded.Preview.DraftRevision != proposal.DraftRevision ||
					len(recipients) != 1 || recipients[0].Device != bundle.Device ||
					recipients[0].BaseRevision != bundle.BaseRevision || recipients[0].BaseHash != bundle.BaseHash {
					t.Fatal("preview did not bind the reviewed draft and device revision", name)
				}
				return configurationPublishInput{decoded.PreviewID, decoded.Ticket}
			}
			commit := func(editor conflictEditor, input configurationPublishInput, name string) {
				t.Helper()
				queued := request(editor, "configuration.publish", name+" publish", input, false)
				if queued.State != "queued" {
					t.Fatal("publication did not queue", name)
				}
				if err := publisher.RunOnce(t.Context(), clock()); err != nil {
					t.Fatal("publish the reviewed edit", name, err)
				}
				result := request(editor, "configuration.request.get", name+" read publication", map[string]string{"id": queued.ID}, false)
				if result.State != "published" {
					t.Fatal("publication did not reach terminal success", name)
				}
			}
			commit(web, preview(web, initial, "initial", true), "initial")
			var base ConfigurationInventory
			call(native, "configuration.inventory.get", "read captured base", map[string]string{"id": n.target.Device}, &base, http.StatusOK, false)
			if base.Revision != 1 || base.Hash == "" || len(base.Layers) != 1 {
				t.Fatal("the editors must capture the same real assigned base")
			}
			edit := func(id, strategy string) LayerProposal {
				candidate := initial
				candidate.DraftID = id
				layers := append([]configuration.Layer{}, base.Layers...)
				layers = append(layers, configuration.Layer{ID: n.target.Device, Kind: "device", Revision: 1,
					Changes: []configuration.Change{{Path: "/network/dnsStrategy", Operation: "set", Value: json.RawMessage(`"` + strategy + `"`)}}})
				candidate.Bundles = []LayerBundle{{Device: n.target.Device, BaseRevision: base.Revision, BaseHash: base.Hash, Layers: layers}}
				return candidate
			}
			phoneEdit := edit("native-conflict-draft", "ipv4_only")
			var saved ConfigurationDraft
			call(native, "configuration.layers.draft.put", "save native draft", map[string]any{"draft": ConfigurationDraft{ID: phoneEdit.DraftID, Proposal: phoneEdit}}, &saved, http.StatusOK, false)
			old := preview(native, saved.Proposal, "native captured", false)
			wantRevision, wantStrategy := base.Revision, "prefer_ipv4"
			if scenario == "web-head-advanced" || scenario == "both-advanced" {
				webEdit := edit("web-conflict-draft", "prefer_ipv6")
				if scenario == "both-advanced" {
					device := &webEdit.Bundles[0].Layers[1]
					device.Changes = append(device.Changes, configuration.Change{Path: "/activation/timeoutSeconds", Operation: "set", Value: json.RawMessage("45")})
				}
				commit(web, preview(web, webEdit, "web competitor", true), "web competitor")
				wantRevision, wantStrategy = base.Revision+1, "prefer_ipv6"
			}
			var refreshed catalog.SnapshotView
			if scenario == "source-snapshot-advanced" || scenario == "both-advanced" {
				n.f.now = n.f.now.Add(2 * time.Second)
				refreshed = conflictSourceRefresh(t, n, clock)
			}
			preserved := conflictPublishedState(t, n.target.Device)
			queued := request(native, "configuration.publish", "publish old native receipt", old, false)
			if queued.State != "queued" {
				t.Fatal("old native receipt did not reach the real publisher")
			}
			if err := publisher.RunOnce(t.Context(), clock()); err == nil {
				t.Fatal("changed review inputs must not publish")
			}
			result := request(native, "configuration.request.get", "read native conflict", map[string]string{"id": queued.ID}, false)
			replay := request(native, "configuration.publish", "publish old native receipt", old, false)
			if result.ID != queued.ID || result.State != "rejected" || result.Error != "configuration_conflict" || len(result.Result) != 0 || !reflect.DeepEqual(result, replay) {
				t.Fatal("the old signed action and exact replay must expose the same terminal conflict")
			}
			var retained ConfigurationDraft
			call(native, "configuration.layers.draft.get", "read retained native draft", map[string]string{"id": saved.ID}, &retained, http.StatusOK, false)
			call(web, "configuration.layers.draft.get", "deny other editor draft read", map[string]string{"id": saved.ID}, nil, http.StatusForbidden, false)
			if !reflect.DeepEqual(retained, saved) || conflictPublishedState(t, n.target.Device) != preserved {
				t.Fatal("the losing edit changed private draft, signed publication, versions, assignments or source references")
			}
			var current, historical ConfigurationInventory
			call(native, "configuration.inventory.get", "read real current head", map[string]string{"id": n.target.Device}, &current, http.StatusOK, false)
			call(native, "configuration.history.get", "read immutable captured base", map[string]any{"id": n.target.Device, "revision": base.Revision, "hash": base.Hash}, &historical, http.StatusOK, false)
			plan := func(view ConfigurationInventory) configuration.NetworkPlan {
				t.Helper()
				if view.Effective == nil {
					t.Fatal("missing effective configuration")
				}
				document, err := configuration.DecodeNetworkPlan(view.Effective.Document)
				if err != nil {
					t.Fatal("read real effective settings for comparison", err)
				}
				return document
			}
			if current.Revision != wantRevision || plan(current).Network.DNSStrategy != wantStrategy || historical.Revision != base.Revision ||
				historical.Hash != base.Hash || !historical.Historical || historical.CurrentRevision != wantRevision || plan(historical).Network.DNSStrategy != "prefer_ipv4" {
				t.Fatal("server current and historical comparison inputs did not preserve the winning and captured values")
			}
			if scenario != "both-advanced" {
				return
			}
			if plan(historical).Activation.TimeoutSeconds != 30 || plan(current).Activation.TimeoutSeconds != 45 {
				t.Fatal("independent web override missing before rebase")
			}
			resolved := resolveNativeDNSConflict(t, historical, current, retained)
			var rebased ConfigurationDraft
			call(native, "configuration.layers.draft.put", "save resolved mobile draft", map[string]any{"draft": resolved}, &rebased, http.StatusOK, false)
			if rebased.Revision != retained.Revision+1 || !reflect.DeepEqual(rebased.Proposal, resolved.Proposal) {
				t.Fatal("the editor did not save the explicit resolution as the next draft revision")
			}
			fresh := preview(native, rebased.Proposal, "mobile rebased", false)
			if fresh.PreviewID == old.PreviewID || fresh.Ticket == old.Ticket || conflictPublishedState(t, n.target.Device) != preserved {
				t.Fatal("a fresh review must not reuse stale authority or change published state")
			}
			commit(native, fresh, "mobile rebased")
			var final, previous ConfigurationInventory
			call(web, "configuration.inventory.get", "read resolved publication", map[string]string{"id": n.target.Device}, &final, http.StatusOK, false)
			call(native, "configuration.history.get", "read previous web revision", map[string]any{"id": n.target.Device, "revision": current.Revision, "hash": current.Hash}, &previous, http.StatusOK, false)
			published := plan(final)
			if final.Revision != current.Revision+1 || final.Hash == "" || final.Hash == current.Hash ||
				published.Network.DNSStrategy != "ipv4_only" || published.Activation.TimeoutSeconds != 45 ||
				!reflect.DeepEqual(final.Layers, rebased.Proposal.Bundles[0].Layers) {
				t.Fatal("resolved publication lost the mobile choice or an independent web edit")
			}
			if !previous.Historical || previous.CurrentRevision != final.Revision || previous.Revision != current.Revision ||
				previous.Hash != current.Hash || !reflect.DeepEqual(previous.Layers, current.Layers) || !reflect.DeepEqual(previous.Effective, current.Effective) {
				t.Fatal("resolving the conflict rewrote the previous web version")
			}
			active, err := n.api.GetSnapshot(t.Context(), n.actor, n.source.ID, "", clock())
			if err != nil || !reflect.DeepEqual(active, refreshed) {
				t.Fatal("rebased publication changed the active subscription snapshot or its profiles", err)
			}
		})
	}
}
