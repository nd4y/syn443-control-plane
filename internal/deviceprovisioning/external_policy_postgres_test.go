//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/subscriptions"
)

// Keep the provider HTTP boundary synthetic. The job, snapshot, preview,
// publication and device API use the ordinary restricted database roles.
func importExternalRoute(t *testing.T, n networkFixture, panelID string) configuration.ProfileReference {
	t.Helper()
	ctx, now := t.Context(), n.f.now
	secret, err := json.Marshal(catalog.ResourceCredential{
		Endpoint: "https://" + panelID + ".example.invalid", Token: "synthetic-fixture-for-" + panelID,
	})
	if err != nil {
		t.Fatal(err)
	}
	panel, err := n.api.PutResource(ctx, n.actor, catalog.Resource{
		ID: panelID, Name: "Synthetic panel", ProviderType: "panel.remnawave", APIVersion: "3.4", Enabled: true,
	}, catalog.SecretPatch{Operation: "replace", Value: secret}, "", "register-"+panelID, now)
	if err != nil {
		t.Fatal("register external resource", err)
	}
	source, err := n.api.PutSource(ctx, n.actor, catalog.Source{
		ID: "feed-" + panelID, Owner: n.target.Owner, Name: "Synthetic feed", Mode: "resource", Format: "uri",
		ResourceID: panel.ID, ExternalUserID: "42", Enabled: true, ValidUntil: now.Add(2 * time.Hour).Unix(),
		RefreshSeconds: 3600, MaxStaleSeconds: 3600, NetworkModes: []string{"wifi"},
	}, catalog.SecretPatch{Operation: "keep"}, "bind-"+panelID, now)
	if err != nil {
		t.Fatal("bind external feed", err)
	}
	worker, err := catalog.NewStore(fixtureSourceWorker, bytes.Repeat([]byte{81}, 32))
	if err != nil {
		t.Fatal(err)
	}
	job, err := n.api.Queue(ctx, n.actor, source.ID, source.Revision, "sync-"+panelID, nil, now)
	if err != nil {
		t.Fatal("queue external feed", err)
	}
	claimed, err := worker.Claim(ctx, now)
	if err != nil || claimed.ID != job.ID || claimed.ResourceRevision != panel.Revision {
		t.Fatal("claim external feed", err)
	}
	input, salt, _, _, err := worker.JobInput(ctx, claimed, now)
	if err != nil || input.ID != source.ID || input.ResourceID != panelID || input.ExternalUserID != "42" || input.Owner != n.target.Owner {
		t.Fatal("import selected the wrong external binding", err)
	}
	profiles, err := subscriptions.Import(input.ID, salt, input.Format, []byte("http://external-edge.example.invalid:443"))
	if err != nil || len(profiles) != 1 {
		t.Fatal("import external profile", err)
	}
	snapshot, err := worker.Complete(ctx, claimed, profiles, subscriptions.Quota{}, subscriptions.Cache{}, now)
	if err != nil || snapshot.State != "active" || snapshot.ResourceRevision != panel.Revision {
		t.Fatal("activate external snapshot", err)
	}
	return configuration.ProfileReference{SourceID: source.ID, ProfileID: profiles[0].ID}
}

func TestConfigurationHTTPExternalSourceReplacementPreservesDeviceContract(t *testing.T) {
	ctx := t.Context()
	n, control, proposal, publisher := layerPublisherFixture(t)
	device := n.target.Device
	body, code := n.f.deviceCall(t, n.deviceStore, "/v1/invitations/complete", n.claim,
		identity.Hash([]byte("external route device completion")))
	var completed invitation.Completion
	if code != http.StatusOK || json.Unmarshal(body, &completed) != nil || completed.Session.DeviceID != device {
		t.Fatal("complete the original device binding", code)
	}
	session := completed.Session
	api := n.f.invitationAPI(t, n.deviceStore)
	n.publisher.Configurations = &NetworkAuthority{Sources: publisher.Sources,
		Layers: &SQLNetworkLayers{Store: publisher.Store, ControlOrigin: control.Origin, Roots: publisher.Roots}}

	read := func(revision int64, ref configuration.ProfileReference) policy.Payload {
		t.Helper()
		target := api.Origin + "/v1/device/policy"
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set("Authorization", "DPoP "+session.AccessToken)
		req.Header.Set("DPoP", signedMethod(t, n.f.phone, req.Method, target, session.AccessToken, session.Nonce, nil, n.f.now))
		res := httptest.NewRecorder()
		api.ServeHTTP(res, req)
		if res.Code != http.StatusOK || res.Header().Get("Content-Type") != "application/jose" {
			t.Fatal("device policy contract changed", res.Code)
		}
		envelope := res.Body.String()
		value, err := policy.VerifyBound(envelope, publisher.Roots, device, n.target.Thumbprint, n.f.now)
		if err != nil || value.Operation != "configure" || value.Revision != revision {
			t.Fatal("wrong policy revision or device binding", revision, err)
		}
		payload, err := base64.RawURLEncoding.Strict().DecodeString(strings.Split(envelope, ".")[1])
		if err != nil {
			t.Fatal(err)
		}
		engine, err := base64.RawURLEncoding.Strict().DecodeString(value.EngineConfigB64)
		type outbound struct{ Tag, Server string }
		var config struct {
			Route     struct{ Final string }
			Outbounds []outbound
		}
		if err != nil || json.Unmarshal(engine, &config) != nil || config.Route.Final != "proxy" ||
			!slices.ContainsFunc(config.Outbounds, func(o outbound) bool {
				return o.Tag == "proxy" && o.Server == "external-edge.example.invalid"
			}) {
			t.Fatal("device did not receive the external route")
		}
		for _, marker := range []string{
			ref.SourceID, ref.ProfileID, "panel-west", "panel-east", "synthetic-fixture-for-",
			"resourceId", "externalUserId", "sourceId", "profileId", `"42"`,
		} {
			if bytes.Contains(payload, []byte(marker)) || bytes.Contains(engine, []byte(marker)) {
				t.Fatal("device received private catalog metadata")
			}
		}
		return value
	}
	checkRef := func(ref configuration.ProfileReference) {
		t.Helper()
		var count, exact int
		err := fixtureOwner.QueryRowContext(ctx, `SELECT count(*), count(*) FILTER (WHERE source_id=$2 AND profile_id=$3)
			FROM managed_configuration_profile_refs WHERE device=$1`, device, ref.SourceID, ref.ProfileID).Scan(&count, &exact)
		if err != nil || count != 1 || exact != 1 {
			t.Fatal("expected only the explicitly approved device reference", count, exact, err)
		}
	}
	preview := func(ref configuration.ProfileReference) ConfigurationPreviewResult {
		t.Helper()
		graph, err := json.Marshal(configuration.Graph{
			Profiles: map[string]configuration.ProfileReference{"proxy": ref}, Final: "proxy",
			Chains: map[string]configuration.Chain{}, Balancers: map[string]configuration.Balancer{},
		})
		if err != nil {
			t.Fatal(err)
		}
		changes := proposal.Bundles[0].Layers[0].Changes
		for i := range changes {
			if changes[i].Path == "/graph" {
				changes[i].Value = graph
				return prepareLayerPreview(t, n, control, proposal, publisher, "preview-"+ref.SourceID)
			}
		}
		t.Fatal("missing graph layer")
		return ConfigurationPreviewResult{}
	}
	publish := func(ref configuration.ProfileReference, ticket ConfigurationPreviewResult) {
		t.Helper()
		queueLayerPublish(t, n, control, ticket, "publish-"+ref.SourceID)
		if err := publisher.RunOnce(ctx, n.f.now.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		n.f.now = n.f.now.Add(2 * time.Second)
		if err := n.publisher.RunOnce(ctx, n.f.now); err != nil {
			t.Fatal(err)
		}
		checkRef(ref)
	}

	first := importExternalRoute(t, n, "panel-west")
	initial := preview(first)
	publish(first, initial)
	a := read(2, first)

	// The adapter permits only one enabled panel. Neither replacing the
	// active panel nor preparing a new preview may rebind an existing head.
	west, impact, err := n.api.GetResource(ctx, n.actor, "panel-west", n.f.now)
	if err != nil || impact.Sources != 1 {
		t.Fatal("first resource impact", err)
	}
	west.Enabled, west.State, west.LastSync = false, "", 0
	if _, err := n.api.PutResource(ctx, n.actor, west, catalog.SecretPatch{Operation: "keep"}, impact.Hash, "disable-west", n.f.now); err != nil {
		t.Fatal("retire first panel", err)
	}
	checkRef(first)
	second := importExternalRoute(t, n, "panel-east")
	if first.SourceID == second.SourceID || first.ProfileID == second.ProfileID {
		t.Fatal("external profile aliases another resource")
	}
	checkRef(first)
	bundle := &proposal.Bundles[0]
	bundle.BaseRevision, bundle.BaseHash = 1, initial.Preview.DraftHash
	proposal.TargetKind, proposal.TargetID = "template", bundle.Layers[0].ID
	bundle.Layers[0].Revision = 2
	next := preview(second)
	checkRef(first)
	publish(second, next)
	b := read(3, second)
	if a.EngineConfigB64 != b.EngineConfigB64 || !slices.Equal(a.RequiredCapabilities, b.RequiredCapabilities) {
		t.Fatal("replacing the external resource changed the device contract")
	}
}
