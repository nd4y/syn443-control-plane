//go:build keycloak && nativepublication

package keycloak_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

// One actual native-contract OAuth/OTP -> HTTPS admission -> independent SQL
// publisher -> lost reply -> explicit lookup. This does not execute Android UI.
func TestNativeKeycloakMFAScopedPublicationLostReplyReconcilesOnce(t *testing.T) {
	f := setup(t)
	owner, deviceDB, signerDB, controlDB := nativePublicationDatabases(t)
	identityKey, layerKey, sourceKey := ephemeralBox(t), ephemeralBox(t), ephemeralBox(t)
	deviceStore, err := enrollment.NewStore(deviceDB, identityKey)
	if err != nil {
		t.Fatal("device store failed")
	}
	identityStore, err := enrollment.NewStore(signerDB, identityKey)
	if err != nil {
		t.Fatal("identity signer store failed")
	}
	deviceVerifier, err := identity.NewProvider(t.Context(), f.issuer, "syn443-api", "syn443-android", nil, true)
	if err != nil {
		t.Fatal("device issuer failed")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("publication fixture key failed")
	}
	roots := map[string]*ecdsa.PublicKey{"native-fixture": &key.PublicKey}
	deviceServer := httptest.NewUnstartedServer(nil)
	deviceOrigin := "http://" + deviceServer.Listener.Addr().String()
	deviceAPI, err := enrollment.NewAPI(deviceStore, deviceVerifier, deviceOrigin, roots, true)
	if err != nil {
		t.Fatal("device API fixture failed")
	}
	deviceServer.Config.Handler = deviceAPI
	deviceServer.Start()
	t.Cleanup(deviceServer.Close)
	grant := issuanceGrant(f, "native-before")
	if enrollment.Authorize(t.Context(), owner, grant, time.Now()) != nil {
		t.Fatal("synthetic device grant failed")
	}
	device := enrollWithKeycloak(t, f, deviceServer, grant)
	issuer := enrollment.Publisher{Store: identityStore, Verifier: deviceVerifier,
		Grants: map[string]enrollment.Grant{enrollment.Owner(grant.Issuer, grant.Subject): grant}, KeyID: "native-fixture", Key: key, Origin: deviceOrigin}
	initialTime, err := identityStore.Now(t.Context(), time.Now())
	if err != nil || issuer.RunOnce(t.Context(), initialTime) != nil {
		t.Fatal("initial real device publication failed")
	}
	var beforeOwner, beforeKey string
	var beforeRequest, beforePublication []byte
	var beforeRevision int64
	if owner.QueryRowContext(t.Context(), `SELECT owner,jkt,request_body,publication,revision FROM identity_devices WHERE id=$1`, device.session.DeviceID).
		Scan(&beforeOwner, &beforeKey, &beforeRequest, &beforePublication, &beforeRevision) != nil {
		t.Fatal("device witness failed")
	}

	authorization := prepareNativeAuthorization(t, f)
	weak := authorization.login(t, false).access
	strong := authorization.login(t, true).access
	actor := enrollment.Owner(f.issuer, f.userID)
	// Exact actor/device rights only; no wildcard actor, target or action grant.
	actions := []string{"configuration.preview", "configuration.publish", "configuration.assignments.write",
		"configuration.layers.read", "configuration.layers.create", "configuration.drafts.read", "configuration.drafts.write", "configuration.requests.read"}
	for _, action := range actions {
		if _, err = owner.ExecContext(t.Context(), `INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES($1,$2,'device',$3,$4)`,
			actor, action, device.session.DeviceID, time.Now().Add(time.Hour).Unix()); err != nil {
			t.Fatal("scoped fixture ACL failed")
		}
	}
	const templateID = "native-base-template"
	for _, action := range []string{"configuration.layers.read", "configuration.layers.create"} {
		if _, err = owner.ExecContext(t.Context(), `INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES($1,$2,'template',$3,$4)`,
			actor, action, templateID, time.Now().Add(time.Hour).Unix()); err != nil {
			t.Fatal("scoped fixture template ACL failed")
		}
	}
	apiSource, err := catalog.NewStore(controlDB, sourceKey)
	if err != nil {
		t.Fatal("API source store failed")
	}
	signerSource, err := catalog.NewStore(signerDB, sourceKey)
	if err != nil || signerSource.PublicationRole(t.Context()) != nil {
		t.Fatal("restricted source reader failed")
	}
	apiLayers, err := enrollment.NewStore(controlDB, layerKey)
	if err != nil {
		t.Fatal("API layer store failed")
	}
	signerLayers, err := enrollment.NewStore(signerDB, layerKey)
	if err != nil {
		t.Fatal("publisher layer store failed")
	}
	server := httptest.NewUnstartedServer(nil)
	origin := "https://" + server.Listener.Addr().String()
	control := &deviceprovisioning.ConfigurationControl{Store: apiLayers, Verifier: authorization.provider, Origin: origin, AssuranceACR: "2", ConfigurationRequestVersion: 2}
	publisher := &deviceprovisioning.ConfigurationPublisher{Store: signerLayers, Sources: signerSource, Verifier: authorization.provider,
		Origin: origin, AssuranceACR: "2", KeyID: "native-fixture", Key: key, Roots: roots}
	api, err := catalog.NewAPI(apiSource, authorization.provider, origin, "2", false)
	if err != nil {
		t.Fatal("public native control API failed")
	}
	api.Configurations, api.ConfigurationReconcile = control.ControlAction, control.ReconcileAction
	var drop atomic.Bool
	committed := make(chan bool, 1)
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !drop.CompareAndSwap(true, false) {
			api.ServeHTTP(w, r)
			return
		}
		// Record only this owned publish response. Acknowledge neither queue nor
		// terminal result until the independent publisher has really committed.
		recorder := httptest.NewRecorder()
		api.ServeHTTP(recorder, r)
		ok := recorder.Code == 200 && publisher.RunOnce(r.Context(), time.Now()) == nil
		var states int
		if ok {
			ok = owner.QueryRowContext(r.Context(), `SELECT count(*) FROM managed_configuration_requests WHERE state='published'`).Scan(&states) == nil && states == 1
		}
		committed <- ok
		if !ok {
			http.Error(w, "fixture commit failed", 500)
			return
		}
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "fixture transport failed", 500)
			return
		}
		connection, _, err := hijacker.Hijack()
		if err == nil {
			connection.Close()
		}
	})
	server.StartTLS()
	t.Cleanup(server.Close)
	client := server.Client()
	client.Timeout = 15 * time.Second
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	post := func(token, path string, raw []byte) reply {
		return nativePost(t, client, origin, path, token, authorization.key, raw, false)
	}
	const actionPath = "/v1/control/action"
	const reconcilePath = "/v1/control/configuration/reconcile"

	plan := configuration.NetworkPlan{SchemaVersion: 1,
		Graph:      configuration.Graph{Profiles: map[string]configuration.ProfileReference{}, Chains: map[string]configuration.Chain{}, Balancers: map[string]configuration.Balancer{}, Final: "direct"},
		Network:    configuration.NetworkSettings{SchemaVersion: 1, RequiredNetworks: []string{"tcp"}, DNSFinal: "system", DNSStrategy: "prefer_ipv4"},
		Activation: policy.Gate{TimeoutSeconds: 30, Checks: []policy.Check{{ID: "internet", Type: "https_204", Target: "https://health.example.invalid/generate_204", Required: true}}}}
	encoded, err := json.Marshal(plan)
	if err != nil {
		t.Fatal("direct proposal encoding failed")
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(encoded, &fields) != nil {
		t.Fatal("direct proposal fields failed")
	}
	changes := []configuration.Change{}
	for _, name := range []string{"schemaVersion", "graph", "network", "activation"} {
		changes = append(changes, configuration.Change{Path: "/" + name, Operation: "set", Value: fields[name]})
	}
	deviceLayer := configuration.Layer{ID: device.session.DeviceID, Kind: "device", Revision: 1, Changes: changes}
	// The old fixture omitted the mandatory service template. Keep that exact
	// invalid shape as a regression before exercising the public mutation path.
	if _, err = configuration.EffectiveNetworkPlanHash(t.Context(), []configuration.LayerBundle{{Device: device.session.DeviceID, Layers: []configuration.Layer{deviceLayer}}}); err == nil {
		t.Fatal("template-free device proposal became admissible")
	}
	templateLayer := configuration.Layer{ID: templateID, Kind: "template", Revision: 1, Changes: changes[:1]}
	deviceLayer.Changes = changes[1:]
	proposal := deviceprovisioning.LayerProposal{DraftID: "native-scoped-draft", DraftRevision: 1, TargetKind: "device", TargetID: device.session.DeviceID,
		Mode: "wifi", ApprovalUntilMs: time.Now().Add(time.Hour).UnixMilli(), Bundles: []deviceprovisioning.LayerBundle{{Device: device.session.DeviceID,
			Layers: []configuration.Layer{templateLayer, deviceLayer}}}}
	if _, err = configuration.EffectiveNetworkPlanHash(t.Context(), proposal.Bundles); err != nil {
		t.Fatal("scoped template and device proposal is inadmissible")
	}
	previewBody := nativeBody(t, "configuration.preview.request", random(), map[string]any{"proposal": proposal})
	t.Run("password_only_native_token_cannot_queue_or_publish", func(t *testing.T) {
		nativeStatus(t, "password_only", post(weak, actionPath, previewBody), 403)
		var count int
		if owner.QueryRowContext(t.Context(), `SELECT count(*) FROM managed_configuration_requests`).Scan(&count) != nil || count != 0 {
			t.Fatal("weak authentication caused a queue effect")
		}
	})
	if t.Failed() {
		return
	}
	draft := deviceprovisioning.ConfigurationDraft{ID: proposal.DraftID, Proposal: proposal}
	saved := post(strong, actionPath, nativeBody(t, "configuration.layers.draft.put", random(), map[string]any{"draft": draft}))
	nativeStatus(t, "draft_save", saved, 200)
	var savedDraft deviceprovisioning.ConfigurationDraft
	if json.Unmarshal(saved.body, &savedDraft) != nil || savedDraft.Revision != 1 {
		t.Fatal("actual scoped draft missing")
	}
	queuedReply := post(strong, actionPath, previewBody)
	nativeStatus(t, "preview_queue", queuedReply, 200)
	var queued deviceprovisioning.ConfigurationRequestView
	if json.Unmarshal(queuedReply.body, &queued) != nil || queued.State != "queued" || publisher.RunOnce(t.Context(), time.Now()) != nil {
		t.Fatal("actual preview worker failed")
	}
	// Read preview through the public route, never fabricate a ready ticket.
	readBody := nativeEnvelope(t, 1, "configuration.request.get", random(), map[string]string{"id": queued.ID})
	readyReply := post(strong, actionPath, readBody)
	nativeStatus(t, "preview_read", readyReply, 200)
	var ready deviceprovisioning.ConfigurationRequestView
	var preview deviceprovisioning.ConfigurationPreviewResult
	if json.Unmarshal(readyReply.body, &ready) != nil || ready.State != "ready" || json.Unmarshal(ready.Result, &preview) != nil {
		t.Fatal("actual signed preview missing")
	}
	if _, err = configuration.VerifyPreview(t.Context(), preview.Ticket, roots, origin, actor, time.Now()); err != nil {
		t.Fatal("actual preview signature failed")
	}
	publishID := random()
	publishBody := nativeBody(t, "configuration.publish", publishID, map[string]string{"previewId": preview.PreviewID, "ticket": preview.Ticket})
	t.Run("committed_publication_reply_is_lost_on_actual_tls_socket", func(t *testing.T) {
		drop.Store(true)
		nativePost(t, client, origin, actionPath, strong, authorization.key, publishBody, true)
		select {
		case ok := <-committed:
			if !ok {
				t.Fatal("independent SQL publication did not commit")
			}
		case <-time.After(time.Second):
			t.Fatal("commit witness missing")
		}
	})
	if t.Failed() {
		return
	}
	var lookupSession nativeTokenPair
	t.Run("explicit_lookup_returns_original_published_head_without_republication", func(t *testing.T) {
		// A fresh login must not change the original operation's actor or bytes.
		lookupSession = authorization.login(t, true)
		current := lookupSession.access
		for i := 0; i < 2; i++ {
			result := post(current, reconcilePath, nativeLookup(publishBody))
			nativeStatus(t, "lookup", result, 200)
			var receipt deviceprovisioning.ConfigurationOperationOutcome
			sum := sha256.Sum256(publishBody)
			if json.Unmarshal(result.body, &receipt) != nil || receipt.Outcome != "RECORDED" || receipt.Actor != actor || receipt.RequestID != publishID ||
				receipt.BodyHash != hex.EncodeToString(sum[:]) || receipt.TargetID != device.session.DeviceID || receipt.Job == nil || receipt.Job.State != "published" {
				t.Fatal("lookup did not bind the original committed publication")
			}
		}
		var heads, publications, operations int
		if owner.QueryRowContext(t.Context(), `SELECT count(*) FROM managed_configuration_heads WHERE revision=1`).Scan(&heads) != nil || heads != 1 ||
			owner.QueryRowContext(t.Context(), `SELECT count(*) FROM managed_configuration_requests WHERE state='published'`).Scan(&publications) != nil || publications != 1 ||
			owner.QueryRowContext(t.Context(), `SELECT count(*) FROM managed_configuration_operations WHERE action='configuration.publish'`).Scan(&operations) != nil || operations != 1 {
			t.Fatal("lookup duplicated the desired publication")
		}
		var afterOwner, afterKey string
		var afterRequest, afterPublication []byte
		var afterRevision int64
		if owner.QueryRowContext(t.Context(), `SELECT owner,jkt,request_body,publication,revision FROM identity_devices WHERE id=$1`, device.session.DeviceID).
			Scan(&afterOwner, &afterKey, &afterRequest, &afterPublication, &afterRevision) != nil || afterOwner != beforeOwner || afterKey != beforeKey || afterRevision != beforeRevision ||
			!bytes.Equal(beforeRequest, afterRequest) || !bytes.Equal(beforePublication, afterPublication) {
			t.Fatal("configuration publication changed device enrollment or issued an unrequested device lease")
		}
	})
	if t.Failed() {
		return
	}
	t.Run("native_refresh_rotates_same_dpop_key_and_reads_scoped_inventory", func(t *testing.T) {
		rotated := authorization.refresh(t, lookupSession)
		payload := map[string]any{"after": "", "includeReportExpiry": true}
		raw := nativeEnvelope(t, 1, "configuration.devices.list", random(), payload)
		result := nativePost(t, client, origin, actionPath, rotated.access, authorization.key, raw, false)
		nativeStatus(t, "refresh_read", result, 200)
		var page deviceprovisioning.DeviceInventory
		if len(result.body) > 32768 || identity.Decode(result.body, &page, true) != nil ||
			!page.ReportExpiry || page.ObservedAtMs <= 0 || page.Next != "" || len(page.Devices) != 1 ||
			page.Devices[0].Device != device.session.DeviceID || page.Devices[0].PolicyRevision != beforeRevision ||
			page.Devices[0].DesiredRevision != 1 {
			t.Fatal("rotated token failed the exact scoped inventory read")
		}
	})
	t.Run("changed_original_and_revoked_scope_cannot_reconcile", func(t *testing.T) {
		changed := append(append([]byte(nil), publishBody...), ' ')
		reply := post(strong, reconcilePath, nativeLookup(changed))
		if reply.status != 403 && reply.status != 409 {
			t.Fatal("changed original acquired a recorded receipt")
		}
		if _, err := owner.ExecContext(t.Context(), `DELETE FROM catalog_acl WHERE actor=$1 AND target_kind='device' AND target_id=$2`, actor, device.session.DeviceID); err != nil {
			t.Fatal("fixture revoke failed")
		}
		nativeStatus(t, "revoked_lookup", post(strong, reconcilePath, nativeLookup(publishBody)), 403)
	})
	// No signed documents, identifiers, callback, keys or response contents are
	// written to output. The evidence checker retains exact outcome names only.
}
