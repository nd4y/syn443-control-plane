//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/overlay"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

// Two independently approved SQL layer revisions for the same installation.
// The policy publisher reads the signed previews through SQLNetworkLayers.
// No prepared engine, broker reference or HTTP response is injected.
func TestSQLApprovedRestrictedNetBirdReturnTargetReachesOnlyOptedInDevice(t *testing.T) {
	const (
		service    = "service-a"
		origin     = "https://overlay.example.invalid"
		resource   = "overlay-resource"
		cellular   = "X-SYN443-Accept-Cellular-Detection"
		restricted = "X-SYN443-Accept-NetBird-Restricted"
	)
	ctx := t.Context()
	f := newFixture(t)
	f.overlayGroups = map[string][]string{resource: {"group-a"}}
	n, control, proposal, publisher := layerPublisherForNetwork(t, networkFixtureWithSource(t, f,
		"vless://11111111-2222-4333-8444-555555555555@exit.example.invalid:443"))
	device := n.target.Device
	body, code := f.deviceCall(t, n.deviceStore, "/v1/invitations/complete", n.claim,
		identity.Hash([]byte("approved overlay device completion")))
	var completed invitation.Completion
	if code != http.StatusOK || json.Unmarshal(body, &completed) != nil || completed.Session.DeviceID != device {
		t.Fatal("complete original device enrollment", code)
	}
	api := f.invitationAPI(t, n.deviceStore)
	api.OverlayServiceID = service
	call := func(method, path string, raw []byte, headers ...string) *httptest.ResponseRecorder {
		t.Helper()
		u := api.Origin + path
		r := httptest.NewRequest(method, u, bytes.NewReader(raw))
		r.RemoteAddr = "127.0.0.1:12345"
		if len(raw) != 0 {
			r.Header.Set("Content-Type", "application/json")
		}
		session := completed.Session
		r.Header.Set("Authorization", "DPoP "+session.AccessToken)
		r.Header.Set("DPoP", signedMethod(t, f.phone, method, u, session.AccessToken, session.Nonce, raw, f.now))
		for _, name := range headers {
			r.Header.Add(name, "1")
		}
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		return w
	}

	// The device declares availability before the administrator asks for a preview.
	const capabilitiesPath = "/v1/device/capabilities"
	snapshot := func() enrollment.CapabilitySnapshot {
		t.Helper()
		w := call(http.MethodGet, capabilitiesPath, nil)
		var s enrollment.CapabilitySnapshot
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &s) != nil {
			t.Fatal("read device capabilities", w.Code)
		}
		return s
	}
	caps := append(adaptiveAuthorityCapabilities(), policy.CellularDetectionCapability,
		"overlay.credentials.v1", "netbird.direct", "netbird.vless", policy.NetBirdRestricted)
	slices.Sort(caps)
	input, err := json.Marshal(enrollment.CapabilityInput{RequestID: identity.Hash([]byte("overlay capability approval")),
		PreviousHash: snapshot().Hash, Capabilities: caps})
	if err != nil {
		t.Fatal(err)
	}
	if w := call(http.MethodPost, capabilitiesPath, input); w.Code != http.StatusOK {
		t.Fatal("queue capability approval", w.Code)
	}
	if err := n.publisher.ApproveCapabilitiesOnce(ctx, f.now); err != nil {
		t.Fatal("approve device capabilities", err)
	}
	if current := snapshot(); current.Version != 1 || !slices.Equal(current.Capabilities, caps) {
		t.Fatal("approved inventory does not match the device request")
	}

	authority := &NetworkAuthority{Sources: publisher.Sources,
		Layers: &SQLNetworkLayers{Store: publisher.Store, ControlOrigin: control.Origin, Roots: publisher.Roots}}
	n.publisher.Configurations = authority
	n.publisher.Brokers, err = enrollment.NewBrokerPolicies(n.publisher.Store, service, []enrollment.BrokerPolicyResource{{
		ResourceID: resource, Revision: 1, AccountID: "account-a", ManagementOrigin: origin, NetworkID: "tenant",
		Groups: []string{"group-a"},
	}})
	if err != nil {
		t.Fatal("configure broker metadata", err)
	}
	plan := adaptiveAuthorityPlan(t, []configuration.ProfileReference{n.ref})
	plan.Graph.Profiles["exit"] = n.ref
	plan.Graph.NetBird = &configuration.NetBirdNode{Tag: "home", OverlayID: "home", ResourceID: resource, NetworkID: "tenant",
		IdentityEpoch: 1, ManagementURL: origin, Mode: "direct", RestrictedDetour: "exit"}
	plan.Network.CellularDetection = adaptiveCellularGrant()
	namespace, err := overlay.Namespace(overlay.Address{ServiceID: service, OwnerTag: completed.OwnerTag, DeviceID: device,
		OverlayID: "home", Provider: "netbird", ResourceID: resource, NetworkID: "tenant", IdentityEpoch: 1, ManagementURL: origin})
	if err != nil {
		t.Fatal("derive namespace from the authenticated account", err)
	}
	var original enrollment.ManagedOverlayReference
	for i, address := range []string{"", "8.8.4.4"} {
		revision := int64(i + 1)
		plan.Graph.NetBird.DirectReturnIPv4 = address
		raw, err := json.Marshal(plan)
		var fields map[string]json.RawMessage
		if err != nil || json.Unmarshal(raw, &fields) != nil {
			t.Fatal("encode portable plan")
		}
		bundle := &proposal.Bundles[0]
		layer := &bundle.Layers[0]
		layer.Revision = revision
		layer.Changes = nil
		for _, name := range []string{"schemaVersion", "graph", "network", "activation", "adaptive"} {
			layer.Changes = append(layer.Changes, configuration.Change{Path: "/" + name, Operation: "set", Value: fields[name]})
		}
		preview := prepareLayerPreview(t, n, control, proposal, publisher, "preview return "+address)
		queueLayerPublish(t, n, control, preview, "publish return "+address)
		if err := publisher.RunOnce(ctx, f.now.Add(time.Second)); err != nil {
			t.Fatal("publish approved layer", revision, err)
		}
		f.now = f.now.Add(2 * time.Second)
		target := n.target
		target.Capabilities, target.CurrentRevision = slices.Clone(caps), revision
		prepared, err := authority.Prepare(ctx, target, f.now)
		if err != nil || prepared == nil || prepared.Source.Revision != revision ||
			prepared.Source.Hash != preview.Preview.DraftHash || configuration.ValidateAdaptiveIssuedEngine(prepared.EngineConfig) != nil {
			t.Fatal("independently prepare the exact approved SQL layer", revision, err)
		}
		if before := checkReturnTarget(t, prepared.EngineConfig, address); before.SetupReference != "" || before.SetupVersion != 0 {
			t.Fatal("portable plan supplied its own broker reference", revision)
		}
		if err := n.publisher.RunOnce(ctx, f.now); err != nil {
			t.Fatal("materialize the approved policy", revision, err)
		}
		for _, headers := range [][]string{nil, {cellular}, {restricted}, {cellular, restricted, restricted}} {
			w := call(http.MethodGet, "/v1/device/policy", nil, headers...)
			if w.Code != http.StatusConflict || w.Body.String() != "{\"code\":\"client_capability_required\"}\n" ||
				w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("ETag") != "" {
				t.Fatal("unqualified reader received policy data", revision, w.Code)
			}
		}
		w := call(http.MethodGet, "/v1/device/policy", nil, cellular, restricted)
		envelope := w.Body.String()
		if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/jose" ||
			w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("ETag") != "\""+identity.Hash(w.Body.Bytes())+"\"" {
			t.Fatal("qualified reader did not receive the signed policy", revision, w.Code)
		}
		assigned, err := policy.VerifyBound(envelope, publisher.Roots, device, target.Thumbprint, f.now)
		if err != nil || assigned.Operation != "configure" || assigned.Revision != revision+1 ||
			!slices.Equal(slices.Sorted(slices.Values(assigned.RequiredCapabilities)), caps) {
			t.Fatal("device binding, capability set or policy revision changed", revision, err)
		}
		if _, err := policy.VerifyBound(envelope, publisher.Roots, device, identity.Hash([]byte("other key")), f.now); err == nil {
			t.Fatal("the same policy verified with another device key")
		}
		issued, err := base64.RawURLEncoding.Strict().DecodeString(assigned.EngineConfigB64)
		if err != nil || configuration.ValidateAdaptiveIssuedEngine(issued) != nil {
			t.Fatal("invalid adaptive engine after broker materialization", revision)
		}
		ref := checkReturnTarget(t, issued, address)
		if ref.SetupReference == "" || ref.SetupVersion != 1 || i > 0 && ref != original {
			t.Fatal("lost or rotated broker reference", revision)
		}
		original = ref
		var heads, reservations, exact int
		err = fixtureOwner.QueryRowContext(ctx, `SELECT
			(SELECT count(*) FROM identity_overlay_reference_heads WHERE device=$1),
			(SELECT count(*) FROM identity_overlay_broker WHERE device=$1),
			(SELECT count(*) FROM identity_overlay_reference_heads h JOIN identity_overlay_broker b
			 USING (device,owner,jkt,namespace,reference,version)
			 WHERE device=$1 AND owner=$2 AND jkt=$3 AND namespace=$4 AND reference=$5 AND version=$6
			 AND NOT h.retired AND NOT h.obsolete)`,
			device, target.Owner, target.Thumbprint, namespace, ref.SetupReference, ref.SetupVersion).Scan(&heads, &reservations, &exact)
		if err != nil || heads != 1 || reservations != 1 || exact != 1 {
			t.Fatal("unexpected namespace, duplicate reservation or retired identity", revision, err)
		}
		bundle.BaseRevision, bundle.BaseHash = revision, preview.Preview.DraftHash
		proposal.TargetKind, proposal.TargetID = "template", layer.ID
	}
}

func checkReturnTarget(t *testing.T, raw []byte, address string) enrollment.ManagedOverlayReference {
	t.Helper()
	for _, key := range []string{`"hold_`, `"setup_key"`, `"managed_namespace"`, `"state_directory"`} {
		if bytes.Contains(raw, []byte(key)) {
			t.Fatal("private launch material appeared in a portable engine")
		}
	}
	var engine struct {
		Outbounds []struct {
			Type    string                             `json:"type"`
			Mode    string                             `json:"connection_mode"`
			Origin  string                             `json:"management_url"`
			Detour  string                             `json:"restricted_detour"`
			Target  json.RawMessage                    `json:"direct_return_ipv4"`
			Managed enrollment.ManagedOverlayReference `json:"managed"`
		} `json:"outbounds"`
	}
	if json.Unmarshal(raw, &engine) != nil {
		t.Fatal("decode NetBird configuration")
	}
	var ref enrollment.ManagedOverlayReference
	peers := 0
	for _, node := range engine.Outbounds {
		if node.Type != "netbird" {
			if node.Target != nil {
				t.Fatal("return target escaped its managed peer")
			}
			continue
		}
		peers++
		ref = node.Managed
		var got string
		if node.Mode != "direct" || node.Detour != "exit" || node.Origin != "https://overlay.example.invalid" ||
			ref.OverlayID != "home" || ref.ResourceID != "overlay-resource" || ref.NetworkID != "tenant" || ref.IdentityEpoch != 1 ||
			(address == "" && node.Target != nil) || (address != "" && (json.Unmarshal(node.Target, &got) != nil || got != address)) {
			t.Fatal("incorrect peer, fallback or explicit direct return target")
		}
	}
	if peers != 1 {
		t.Fatal("expected one managed NetBird peer")
	}
	return ref
}
