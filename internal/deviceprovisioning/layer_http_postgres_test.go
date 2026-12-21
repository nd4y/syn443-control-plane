//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/contracts"
	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/subscriptions"
)

func configurationHTTPCaller(t *testing.T, n networkFixture, c *ConfigurationControl) (*catalog.API, func(string, string, any, int, ...string) []byte) {
	t.Helper()
	api, e := catalog.NewAPI(n.api, n.f.v, c.Origin, c.AssuranceACR, false)
	if e != nil {
		t.Fatal(e)
	}
	api.Clock = func() time.Time { return n.f.now }
	call := func(action, operation string, payload any, want int, review ...string) []byte {
		t.Helper()
		raw, token, proof := configurationCall(t, n, c, action, identity.Hash([]byte(operation)), payload)
		req := httptest.NewRequest("POST", c.Origin+"/v1/control/action", bytes.NewReader(raw))
		req.RemoteAddr = "127.0.0.1:8000"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "DPoP "+token)
		req.Header.Set("DPoP", proof)
		for _, value := range review {
			req.Header.Add(contracts.ConfigurationReviewHeader, value)
		}
		w := httptest.NewRecorder()
		api.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%s: HTTP%d %s", action, w.Code, w.Body.String())
		}
		return w.Body.Bytes()
	}
	return api, call
}

func TestConfigurationHTTPRejectsUnsupportedChainWithoutChangingLegacyReceipts(t *testing.T) {
	n, c, p, publisher := layerPublisherFixture(t)
	ctx := t.Context()
	api, call := configurationHTTPCaller(t, n, c)
	api.Configurations = c.ControlAction
	// Resolve both real profiles from a manual, immutable snapshot. The
	// publisher has no upstream provider and cannot order a refresh.
	worker, err := catalog.NewStore(fixtureSourceWorker, bytes.Repeat([]byte{81}, 32))
	if err != nil {
		t.Fatal(err)
	}
	links := []byte("http://proxy.example.invalid:443\nvless://11111111-2222-4333-8444-555555555555@exit.example.invalid:443?type=xhttp&security=tls&alpn=h3&sni=exit.example.invalid")
	job, err := n.api.Queue(ctx, n.actor, n.source.ID, n.source.Revision, "import-chain", links, n.f.now)
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := worker.Claim(ctx, n.f.now)
	if err != nil || claimed.ID != job.ID {
		t.Fatal("claim manual source", err)
	}
	input, salt, _, raw, err := worker.JobInput(ctx, claimed, n.f.now)
	if err != nil {
		t.Fatal(err)
	}
	profiles, err := subscriptions.Import(input.ID, salt, input.Format, raw)
	if err != nil || len(profiles) != 2 || profiles[0].Kind != "http" || profiles[1].Kind != "vless" {
		t.Fatal("import synthetic CONNECT and XHTTP", err)
	}
	if snapshot, err := worker.Complete(ctx, claimed, profiles, subscriptions.Quota{}, subscriptions.Cache{}, n.f.now); err != nil || snapshot.State != "active" {
		t.Fatal("activate manual source", err)
	}
	graph := configuration.Graph{
		Profiles: map[string]configuration.ProfileReference{
			"entry": {SourceID: input.ID, ProfileID: profiles[0].ID},
			"exit":  {SourceID: input.ID, ProfileID: profiles[1].ID},
		},
		Chains:    map[string]configuration.Chain{"tunnel": {DialOrder: []string{"entry", "exit"}}},
		Balancers: map[string]configuration.Balancer{},
		Final:     "tunnel",
	}
	change := &p.Bundles[0].Layers[0].Changes[1]
	if change.Path != "/graph" {
		t.Fatal("graph path missing")
	}
	if change.Value, err = json.Marshal(graph); err != nil {
		t.Fatal(err)
	}
	before := conflictPublishedState(t, n.target.Device)
	read := func(id, op, expected string, review ...string) {
		t.Helper()
		body := call("configuration.request.get", op, map[string]string{"id": id}, 200, review...)
		var view ConfigurationRequestView
		if identity.DecodeConfiguration(body, &view) != nil || view.ID != id || view.State != "rejected" || view.Error != expected || view.Result != nil {
			t.Fatal("unexpected terminal job shape", op)
		}
	}
	reject := func(op, expected string) string {
		t.Helper()
		payload := configurationPreviewInput{Proposal: p}
		original, _, _ := configurationCall(t, n, c, "configuration.preview.request", identity.Hash([]byte(op)), payload)
		var queued ConfigurationRequestView
		if json.Unmarshal(call("configuration.preview.request", op, payload, 200), &queued) != nil || queued.State != "queued" {
			t.Fatal("queue authenticated request")
		}
		if err := publisher.RunOnce(ctx, n.f.now); !errors.Is(err, configuration.ErrUnsupportedChain) {
			t.Fatal("wrong publisher rejection", err)
		}
		read(queued.ID, op+" web", expected, "1")
		read(queued.ID, op+" native reasons", expected, "reasons")
		read(queued.ID, op+" mixed", "configuration_denied", "reasons", "1")
		read(queued.ID, op+" invalid", "configuration_denied", "reason")
		read(queued.ID, op+" native", "configuration_denied")
		read(queued.ID, op+" duplicate", "configuration_denied", "1", "1")
		legacy := ConfigurationRequestView{ID: queued.ID, State: "rejected", Error: "configuration_denied"}
		var replay ConfigurationRequestView
		if identity.DecodeConfiguration(call("configuration.preview.request", op, payload, 200, "1"), &replay) != nil || !reflect.DeepEqual(replay, legacy) {
			t.Fatal("exact retry changed the old response")
		}
		outcome, err := reconcileCall(t, n, c, original, "lookup")
		if err != nil || outcome.Outcome != "RECORDED" || !reflect.DeepEqual(outcome.Job, &legacy) {
			t.Fatal("operation reconciliation changed the old receipt", err)
		}
		var previews, jobs int
		if err := fixtureOwner.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM managed_configuration_previews),
			(SELECT count(*) FROM catalog_jobs WHERE source_id=$1 AND phase IN ('queued','running'))`, n.source.ID).Scan(&previews, &jobs); err != nil ||
			previews != 0 || jobs != 0 || conflictPublishedState(t, n.target.Device) != before {
			t.Fatal("unsupported chain produced a preview, provider job, publication or activation", err)
		}
		return queued.ID
	}
	if _, err := fixtureOwner.Exec(`ALTER TABLE managed_configuration_requests DROP COLUMN unsupported_chain`); err != nil {
		t.Fatal(err)
	}
	restored := false
	restore := func() {
		if !restored {
			if _, err := fixtureOwner.Exec(configurationSchema + "\n" + configurationRoles); err != nil {
				t.Fatal("restore current configuration schema and roles", err)
			}
			restored = true
		}
	}
	t.Cleanup(restore)
	old := reject("prior schema", "configuration_denied")
	restore()
	read(old, "unclassified after migration", "configuration_denied", "1")
	id := reject("current schema", "unsupported")
	if _, err := fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1`, n.actor.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := fixtureOwner.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES
		($1,'configuration.requests.read','device',$2,$3)`, n.actor.ID, p.TargetID, n.f.now.Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	read(id, "lost preview grant", "configuration_denied", "1")
	read(id, "lost native preview grant", "configuration_denied", "reasons")
}

func TestConfigurationHTTPOriginalReceiptPreviewPublishAndPoll(t *testing.T) {
	n, c, p, publisher := layerPublisherFixture(t)
	api, call := configurationHTTPCaller(t, n, c)
	var e error
	// Feature opt-in is fail closed even when the generic API schema knows it.
	call("configuration.preview.request", "disabled preview", configurationPreviewInput{p}, 403)
	call("configuration.layers.drafts.list", "disabled private inventory", map[string]string{"targetKind": p.TargetKind, "targetId": p.TargetID}, 403)
	api.Configurations = c.ControlAction
	// Actor-private draft persistence goes through the same closed HTTP schema,
	// proof verification and live ACL boundary; it does not queue publication.
	inputDraft := ConfigurationDraft{ID: p.DraftID, Proposal: p}
	var savedDraft ConfigurationDraft
	if json.Unmarshal(call("configuration.layers.draft.put", "HTTP draft save", map[string]any{"draft": inputDraft}, 200), &savedDraft) != nil || savedDraft.Revision != 1 {
		t.Fatal("HTTP draft save")
	}
	var privateInventory ConfigurationDraftInventory
	if json.Unmarshal(call("configuration.layers.drafts.list", "HTTP private inventory", map[string]string{"targetKind": p.TargetKind, "targetId": p.TargetID}, 200), &privateInventory) != nil || len(privateInventory.Drafts) != 1 || privateInventory.Drafts[0].ID != p.DraftID {
		t.Fatal("HTTP private inventory")
	}
	call("configuration.layers.drafts.list", "HTTP inventory unknown field", map[string]any{"targetKind": p.TargetKind, "targetId": p.TargetID, "actor": "foreign"}, 400)
	if json.Unmarshal(call("configuration.layers.draft.get", "HTTP draft read", map[string]string{"id": p.DraftID}, 200), &savedDraft) != nil || savedDraft.Revision != 1 {
		t.Fatal("HTTP draft read")
	}
	call("configuration.layers.draft.put", "HTTP draft stale edit", map[string]any{"draft": inputDraft}, 409)
	call("configuration.layers.draft.get", "HTTP draft unknown field", map[string]any{"id": p.DraftID, "approved": true}, 400)
	inputDraft.SavedAtMs = 1
	call("configuration.layers.draft.put", "HTTP draft forged observation", map[string]any{"draft": inputDraft}, 400)
	var queued ConfigurationRequestView
	if json.Unmarshal(call("configuration.preview.request", "HTTP preview", configurationPreviewInput{p}, 200), &queued) != nil || queued.State != "queued" {
		t.Fatal("HTTP queue")
	}
	if e = publisher.RunOnce(context.Background(), n.f.now); e != nil {
		t.Fatal(e)
	}
	var ready ConfigurationRequestView
	if json.Unmarshal(call("configuration.request.get", "HTTP read preview", map[string]string{"id": queued.ID}, 200), &ready) != nil || ready.State != "ready" {
		t.Fatal("HTTP ready")
	}
	var result ConfigurationPreviewResult
	if identity.DecodeConfiguration(ready.Result, &result) != nil {
		t.Fatal("HTTP preview result")
	}
	var mobile ConfigurationRequestView
	if json.Unmarshal(call("configuration.request.get", "mobile read preview", map[string]string{"id": queued.ID}, 200, "reasons"), &mobile) != nil || !reflect.DeepEqual(ready, mobile) {
		t.Fatal("rejection-only negotiation changed the signed native preview")
	}
	// The previous Control API returned this SQL value verbatim. Verify the
	// exact installed Android shape even when only the publisher is upgraded.
	var priorAPIResult []byte
	if e = fixtureOwner.QueryRow(`SELECT result FROM managed_configuration_requests WHERE id=$1`, queued.ID).
		Scan(&priorAPIResult); e != nil || !bytes.Equal(priorAPIResult, ready.Result) {
		t.Fatal("old reader received a changed raw result from the new publisher", e)
	}
	assertNativeResult := func(data []byte) {
		t.Helper()
		var view ConfigurationRequestView
		var fields map[string]json.RawMessage
		if json.Unmarshal(data, &view) != nil || view.State != "ready" ||
			json.Unmarshal(view.Result, &fields) != nil || len(fields) != 3 ||
			fields["previewId"] == nil || fields["ticket"] == nil || fields["preview"] == nil ||
			!bytes.Equal(view.Result, ready.Result) {
			t.Fatal("legacy native preview does not match its exact original result shape")
		}
	}
	read := map[string]string{"id": queued.ID}
	var web ConfigurationRequestView
	var extended webConfigurationPreview
	if json.Unmarshal(call("configuration.request.get", "HTTP web preview", read, 200, "1"), &web) != nil ||
		web.State != "ready" || identity.DecodeConfiguration(web.Result, &extended) != nil ||
		extended.PreviewID != result.PreviewID || extended.Ticket != result.Ticket ||
		extended.Review == nil || len(extended.Review.Layers) < 1 || len(extended.Review.Assignments) != 1 {
		t.Fatal("web opt-in did not return review for the same preview")
	}
	assertNativeResult(call("configuration.request.get", "HTTP duplicate web header", read, 200, "1", "1"))
	assertNativeResult(call("configuration.preview.request", "HTTP preview", configurationPreviewInput{p}, 200, "1"))
	originalPreview, _, _ := configurationCall(t, n, c, "configuration.preview.request",
		identity.Hash([]byte("HTTP preview")), configurationPreviewInput{p})
	outcome, err := reconcileCall(t, n, c, originalPreview, "lookup")
	if err != nil || outcome.Outcome != "RECORDED" || outcome.Job == nil || !bytes.Equal(ready.Result, outcome.Job.Result) {
		t.Fatal("historical reconciliation exposed the web review", err)
	}
	call("configuration.publish", "HTTP null publication comment", map[string]any{"previewId": result.PreviewID, "ticket": result.Ticket, "comment": nil}, 400)
	call("configuration.publish", "HTTP over-budget UTF-8 comment", map[string]any{"previewId": result.PreviewID, "ticket": result.Ticket, "comment": strings.Repeat("é", 129)}, 403)
	var publish ConfigurationRequestView
	if json.Unmarshal(call("configuration.publish", "HTTP publish", configurationPublishInput{result.PreviewID, result.Ticket}, 200), &publish) != nil || publish.State != "queued" {
		t.Fatal("HTTP publish queue")
	}
	if e = publisher.RunOnce(context.Background(), n.f.now.Add(time.Second)); e != nil {
		t.Fatal(e)
	}
	var done ConfigurationRequestView
	if json.Unmarshal(call("configuration.request.get", "HTTP read publication", map[string]string{"id": publish.ID}, 200), &done) != nil || done.State != "published" {
		t.Fatal("HTTP desired publication")
	}
	var view ConfigurationInventory
	if json.Unmarshal(call("configuration.inventory.get", "HTTP desired inventory", map[string]string{"id": n.target.Device}, 200), &view) != nil || view.Revision != 1 || view.State != "assigned" || view.Effective == nil {
		t.Fatal("HTTP desired view")
	}
	if json.Unmarshal(call("configuration.history.get", "HTTP historical inventory", map[string]any{"id": n.target.Device, "revision": 1, "hash": view.Hash}, 200), &view) != nil || !view.Historical || view.CurrentRevision != 1 {
		t.Fatal("HTTP historical view")
	}
	call("configuration.history.get", "HTTP unbound historical inventory", map[string]any{"id": n.target.Device, "revision": 0, "hash": view.Hash}, 400)
	call("configuration.publish", "HTTP mismatched ticket", configurationPublishInput{result.PreviewID, result.Ticket + "x"}, 403)
	changed := p
	changed.DraftRevision++
	call("configuration.preview.request", "HTTP preview", configurationPreviewInput{changed}, 409)
	original := c.Store
	badStore, e := enrollment.NewStore(fixtureControl, bytes.Repeat([]byte{92}, 32))
	if e != nil {
		t.Fatal(e)
	}
	c.Store = badStore
	call("configuration.publish", "HTTP unreadable encrypted artifact", configurationPublishInput{result.PreviewID, result.Ticket}, 503)
	c.Store = original
	call("configuration.request.get", "HTTP invalid envelope", map[string]any{"id": publish.ID, "ready": true}, 400)
	call("configuration.preview.request", "HTTP untrusted recipients", map[string]any{"proposal": p, "approved": true}, 400)
	inputDiscard := ConfigurationDraftDiscard{ID: p.DraftID, Revision: 1, TargetKind: p.TargetKind, TargetID: p.TargetID}
	call("configuration.layers.draft.discard", "HTTP unknown discard field", map[string]any{"id": p.DraftID, "revision": 1, "targetKind": p.TargetKind, "targetId": p.TargetID, "approved": true}, 400)
	var discarded ConfigurationDraftDiscarded
	if json.Unmarshal(call("configuration.layers.draft.discard", "HTTP discard", inputDiscard, 200), &discarded) != nil || !discarded.Discarded || discarded.ID != p.DraftID {
		t.Fatal("HTTP discard receipt")
	}
	call("configuration.layers.draft.discard", "HTTP discard", inputDiscard, 200)
	call("configuration.layers.draft.get", "HTTP discarded read", map[string]string{"id": p.DraftID}, 403)
	if json.Unmarshal(call("configuration.inventory.get", "HTTP unchanged desired after discard", map[string]string{"id": n.target.Device}, 200), &view) != nil || view.Revision != 1 || view.State != "assigned" {
		t.Fatal("discard changed desired state")
	}

	layer := extended.Review.Layers[0]
	if _, e = fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1`, n.actor.ID); e != nil {
		t.Fatal("drop synthetic wildcard for scoped grant test", e)
	}
	expires := n.f.now.Add(time.Hour).Unix()
	if _, e = fixtureOwner.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES
		($1,'configuration.requests.read','device',$2,$3),($1,'configuration.preview','device',$2,$3),
		($1,'configuration.assignments.write','device',$2,$3)`, n.actor.ID, p.TargetID, expires); e != nil {
		t.Fatal("give exact job and assignment grants without layer read", e)
	}
	assertNativeResult(call("configuration.request.get", "HTTP web no layer read", read, 200, "1"))
	if _, e = fixtureOwner.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires)
		VALUES($1,'configuration.layers.read',$2,$3,$4)`, n.actor.ID, layer.Kind, layer.ID, expires); e != nil {
		t.Fatal("restore the synthetic layer read grant", e)
	}
	var restored ConfigurationRequestView
	if json.Unmarshal(call("configuration.request.get", "HTTP web with layer read restored", read, 200, "1"), &restored) != nil || !bytes.Equal(restored.Result, web.Result) {
		t.Fatal("restored layer grant did not expose the original bounded review")
	}
	n.f.now = time.UnixMilli(result.Preview.ExpiresAtMs).Add(time.Second)
	assertNativeResult(call("configuration.request.get", "HTTP web expired preview", read, 200, "1"))

	if _, e = fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1`, n.actor.ID); e != nil {
		t.Fatal(e)
	}
	call("configuration.request.get", "HTTP revoked read", map[string]string{"id": publish.ID}, 403)
}

func TestConfigurationHTTPPublishedPolicyRollbackAppearsOnScopedDeviceCard(t *testing.T) {
	n, control, proposal, publisher := layerPublisherFixture(t)
	device := n.target.Device
	body, code := n.f.deviceCall(t, n.deviceStore, "/v1/invitations/complete", n.claim,
		identity.Hash([]byte("AC32 synthetic device completion")))
	var completed invitation.Completion
	if code != http.StatusOK || json.Unmarshal(body, &completed) != nil || completed.Session.DeviceID != device {
		t.Fatal("the authorized fixture did not complete the original device binding", code)
	}
	session := completed.Session
	deviceAPI := n.f.invitationAPI(t, n.deviceStore)
	deviceCall := func(method, path string, raw []byte, want int) []byte {
		t.Helper()
		target := deviceAPI.Origin + path
		request := httptest.NewRequest(method, target, bytes.NewReader(raw))
		request.RemoteAddr = "127.0.0.1:12345"
		if len(raw) > 0 {
			request.Header.Set("Content-Type", "application/json")
		}
		request.Header.Set("Authorization", "DPoP "+session.AccessToken)
		request.Header.Set("DPoP", signedMethod(t, n.f.phone, method, target, session.AccessToken, session.Nonce, raw, n.f.now))
		response := httptest.NewRecorder()
		deviceAPI.ServeHTTP(response, request)
		if response.Code != want {
			t.Fatalf("device %s %s: status %d, expected %d", method, path, response.Code, want)
		}
		return response.Body.Bytes()
	}
	readPolicy := func(revision int64) ([]byte, policy.Payload) {
		t.Helper()
		envelope := deviceCall(http.MethodGet, "/v1/device/policy", nil, http.StatusOK)
		value, err := policy.VerifyBound(string(envelope), publisher.Roots, device, n.target.Thumbprint, n.f.now)
		if err != nil || value.Operation != "configure" || value.Revision != revision {
			t.Fatal("issued policy did not verify for the original device and key", err)
		}
		return envelope, value
	}
	report := func(value enrollment.ActivationReport, want int) {
		t.Helper()
		body, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		deviceCall(http.MethodPost, "/v1/device/policy/status", body, want)
	}
	baselineEnvelope, baseline := readPolicy(1)
	previous := enrollment.ActivationReport{Version: 1, PolicyRevision: baseline.Revision,
		EnvelopeHash: identity.Hash(baselineEnvelope), ActivationGeneration: 1, Outcome: "committed", ActivePolicyRevision: baseline.Revision}
	report(previous, http.StatusNoContent)

	proposal.Bundles[0].Layers = append(proposal.Bundles[0].Layers, configuration.Layer{
		Kind: "device", ID: device, Revision: 1,
		Changes: []configuration.Change{{Path: "/network/dnsStrategy", Operation: "set", Value: json.RawMessage(`"ipv4_only"`)}},
	})
	preview := prepareLayerPreview(t, n, control, proposal, publisher, "AC32 preview change")
	queued := queueLayerPublish(t, n, control, preview, "AC32 confirmed change")
	if err := publisher.RunOnce(t.Context(), n.f.now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	n.f.now = n.f.now.Add(2 * time.Second)
	n.publisher.Configurations = &NetworkAuthority{Sources: publisher.Sources,
		Layers: &SQLNetworkLayers{Store: publisher.Store, ControlOrigin: control.Origin, Roots: publisher.Roots}}
	if err := n.publisher.RunOnce(t.Context(), n.f.now); err != nil {
		t.Fatal(err)
	}
	issuedEnvelope, issued := readPolicy(2)
	var engine struct {
		DNS struct {
			Strategy string `json:"strategy"`
		} `json:"dns"`
	}
	engineBytes, err := base64.RawURLEncoding.Strict().DecodeString(issued.EngineConfigB64)
	if err != nil || json.Unmarshal(engineBytes, &engine) != nil || engine.DNS.Strategy != "ipv4_only" || issued.ContentHash == baseline.ContentHash {
		t.Fatal("actual issuance did not include the approved DNS change")
	}

	controlAPI, err := catalog.NewAPI(n.api, n.f.v, control.Origin, control.AssuranceACR, false)
	if err != nil {
		t.Fatal(err)
	}
	controlAPI.Clock = func() time.Time { return n.f.now }
	controlAPI.Configurations = control.ControlAction
	if _, err := fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1`, n.actor.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := fixtureOwner.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires)
		VALUES($1,'configuration.drafts.read','device',$2,$3)`, n.actor.ID, device, n.f.now.Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	readInventory := func(label string, want int) ConfigurationInventory {
		t.Helper()
		raw, token, proof := configurationCall(t, n, control, "configuration.inventory.get", identity.Hash([]byte(label)), map[string]string{"id": device})
		request := httptest.NewRequest(http.MethodPost, control.Origin+"/v1/control/action", bytes.NewReader(raw))
		request.RemoteAddr = "127.0.0.1:8000"
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "DPoP "+token)
		request.Header.Set("DPoP", proof)
		response := httptest.NewRecorder()
		controlAPI.ServeHTTP(response, request)
		if response.Code != want {
			t.Fatal("scoped device card returned the wrong status", label, response.Code, want)
		}
		var view ConfigurationInventory
		if want != http.StatusOK {
			return view
		}
		if json.Unmarshal(response.Body.Bytes(), &view) != nil || view.Activation == nil ||
			view.Revision != 1 || view.Hash != preview.Preview.DraftHash || view.PolicyRevision != issued.Revision ||
			view.Device != device || view.PublicationSource != "matches_desired" {
			t.Fatal("scoped device card lost the desired revision or its matching issued policy", label, response.Code)
		}
		if bytes.Contains(response.Body.Bytes(), []byte(identity.Hash(issuedEnvelope))) {
			t.Fatal("control response exposed a private policy envelope digest")
		}
		return view
	}
	layers := proposal.Bundles[0].Layers
	for i, layer := range layers {
		if i == len(layers)-1 {
			readInventory("AC32 missing one layer read scope", http.StatusForbidden)
		}
		if _, err := fixtureOwner.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires)
			VALUES($1,'configuration.layers.read',$2,$3,$4)`, n.actor.ID, layer.Kind, layer.ID, n.f.now.Add(time.Hour).Unix()); err != nil {
			t.Fatal(err)
		}
	}
	old := readInventory("AC32 historical activation", http.StatusOK)
	if old.Activation.State != "historical" || old.Activation.Outcome != "committed" ||
		old.Activation.PolicyRevision != baseline.Revision || old.Activation.ActivePolicyRevision != baseline.Revision {
		t.Fatal("prior activation was presented as observed for the newly issued policy")
	}
	rollback := enrollment.ActivationReport{Version: 1, PolicyRevision: issued.Revision, EnvelopeHash: identity.Hash(issuedEnvelope),
		ActivationGeneration: 2, Outcome: "rolled_back", ActivePolicyRevision: baseline.Revision}
	wrongEnvelope := rollback
	wrongEnvelope.EnvelopeHash = previous.EnvelopeHash
	report(wrongEnvelope, http.StatusConflict)
	report(rollback, http.StatusNoContent)
	view := readInventory("AC32 current rollback", http.StatusOK)
	if view.Activation.State != "reported" || view.Activation.Outcome != "rolled_back" ||
		view.Activation.PolicyRevision != issued.Revision || view.Activation.ActivePolicyRevision != baseline.Revision {
		t.Fatal("scoped device card conflated rollout with the prior active policy after rollback")
	}
	if current, _ := readPolicy(issued.Revision); !bytes.Equal(current, issuedEnvelope) {
		t.Fatal("device observation changed the signed issuance")
	}
	var state string
	var revisions, assignments int
	if err := fixtureOwner.QueryRow(`SELECT state,(SELECT count(*) FROM managed_configuration_versions WHERE device=$2),
		(SELECT count(*) FROM managed_configuration_assignments WHERE device=$2)
		FROM managed_configuration_requests WHERE id=$1`, queued.ID, device).Scan(&state, &revisions, &assignments); err != nil {
		t.Fatal(err)
	}
	if state != "published" || revisions != 1 || assignments != len(layers) {
		t.Fatalf("rollback changed the confirmed publication: state=%s revisions=%d layer assignments=%d", state, revisions, assignments)
	}
	for _, layer := range layers {
		var exists bool
		if err := fixtureOwner.QueryRow(`SELECT EXISTS(SELECT 1 FROM managed_configuration_assignments
			WHERE device=$1 AND kind=$2 AND id=$3 AND revision=$4 AND configuration_revision=$5)`,
			device, layer.Kind, layer.ID, layer.Revision, view.Revision).Scan(&exists); err != nil || !exists {
			t.Fatal("the confirmed revision lost an assigned layer", err)
		}
	}
}

func TestConfigurationRuntimeStoresPreserveActualRestrictedProcessRoles(t *testing.T) {
	n, c, _, _ := layerPublisherFixture(t)
	r := runtimeConfiguration(t)
	if _, e := r.LayerStore(context.Background(), fixtureControl, false); e != nil {
		t.Fatal("API layer store", e)
	}
	if _, e := r.LayerStore(context.Background(), fixtureSigner, true); e != nil {
		t.Fatal("publisher layer store", e)
	}
	if _, e := r.SourceStore(context.Background(), fixtureSigner); e != nil {
		t.Fatal("publisher source composition", e)
	}
	for _, db := range []*sql.DB{fixtureOwner, fixtureControl, fixtureSourceWorker} {
		if _, e := r.LayerStore(context.Background(), db, true); e == nil {
			t.Fatal("wrong process obtained publisher authority")
		}
	}
	for _, db := range []*sql.DB{fixtureControl, fixtureSourceWorker, fixtureSigner, fixtureDevice} {
		rows, e := db.Query(`SELECT body FROM identity_overlay_resource_versions`)
		if e == nil {
			rows.Close()
			t.Fatal("control/source/identity process obtained overlay management PAT history")
		}
	}
	if _, e := r.SourceStore(context.Background(), fixtureSourceWorker); e == nil {
		t.Fatal("source worker obtained independent publication authority")
	}
	bad := r
	bad.LayerEncryptionKey = "invalid"
	if _, e := bad.LayerStore(context.Background(), fixtureControl, false); e == nil {
		t.Fatal("constructor bypassed protected-file validation")
	}
	if _, e := bad.SourceStore(context.Background(), fixtureSigner); e == nil {
		t.Fatal("source constructor bypassed validation")
	}
	// Bad ciphertext remains unavailable, rather than being surfaced as a SQL
	// or credential-bearing error through the administrative HTTP adapter.
	raw, token, proof := configurationCall(t, n, c, "configuration.request.get", identity.Hash([]byte("missing request")), map[string]string{"id": identity.Hash([]byte("absent"))})
	if _, e := c.ControlAction(context.Background(), token, proof, raw, n.f.now); e != catalog.ErrDenied {
		t.Fatal("unsafe error adapter", e)
	}
}
