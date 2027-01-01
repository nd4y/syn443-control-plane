//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/overlay"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

func TestSQLApprovedRestrictedNetBirdReturnTargetReachesOnlyOptedInDevice(t *testing.T) {
	checkRestrictedNetBirdDelivery(t, false, false)
}

func TestSQLRestrictedNetBirdDeviceLayerChangesReserveWithoutRotatingIdentity(t *testing.T) {
	checkRestrictedNetBirdDelivery(t, true, false)
}

func TestSQLNetBirdReviewFencesRecipientBeforePublication(t *testing.T) {
	checkRestrictedNetBirdDelivery(t, false, true)
}

// Two independently approved SQL layer revisions for the same installation.
// The policy publisher reads the signed previews through SQLNetworkLayers.
// No prepared engine, broker reference or HTTP response is injected.
func checkRestrictedNetBirdDelivery(t *testing.T, deviceLayer, reviewOnly bool) {
	t.Helper()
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
	source := "vless://11111111-2222-4333-8444-555555555555@exit.example.invalid:443"
	if deviceLayer {
		source += "\nvless://22222222-3333-4444-8555-666666666666@reserve.example.invalid:443"
	}
	n, control, proposal, publisher := layerPublisherForNetwork(t, networkFixtureWithSource(t, f, source))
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
	broker := enrollment.BrokerPolicyResource{
		ResourceID: resource, Revision: 1, AccountID: "account-a", ManagementOrigin: origin, NetworkID: "tenant",
		Groups: []string{"group-a"},
	}
	n.publisher.Brokers, err = enrollment.NewBrokerPolicies(n.publisher.Store, service, []enrollment.BrokerPolicyResource{broker})
	if err != nil {
		t.Fatal("configure broker metadata", err)
	}
	review, err := n.publisher.OverlayReview()
	if err != nil || review == nil {
		t.Fatal("prepare recipient overlay review", err)
	}
	publisher.OverlayReview = review
	plan := adaptiveAuthorityPlan(t, []configuration.ProfileReference{n.ref})
	plan.Graph.Profiles["exit"] = n.ref
	plan.Graph.NetBird = &configuration.NetBirdNode{Tag: "home", OverlayID: "home", ResourceID: resource, NetworkID: "tenant",
		IdentityEpoch: 1, ManagementURL: origin, Mode: "direct", RestrictedDetour: "exit"}
	plan.Network.CellularDetection = adaptiveCellularGrant()
	addresses := []string{"", "8.8.4.4"}
	if deviceLayer {
		snapshot, err := n.api.GetSnapshot(ctx, n.actor, n.source.ID, "", f.now)
		if err != nil || len(snapshot.Profiles) != 2 || snapshot.Profiles[0].ID != n.ref.ProfileID ||
			snapshot.Profiles[1].ID == n.ref.ProfileID {
			t.Fatal("expected two distinct VLESS exits", err)
		}
		plan.Graph.Profiles["reserve"] = configuration.ProfileReference{SourceID: n.source.ID, ProfileID: snapshot.Profiles[1].ID}
		addresses[0] = "1.1.1.1"
	}
	namespace, err := overlay.Namespace(overlay.Address{ServiceID: service, OwnerTag: completed.OwnerTag, DeviceID: device,
		OverlayID: "home", Provider: "netbird", ResourceID: resource, NetworkID: "tenant", IdentityEpoch: 1, ManagementURL: origin})
	if err != nil {
		t.Fatal("derive namespace from the authenticated account", err)
	}
	var original enrollment.ManagedOverlayReference
	for i, address := range addresses {
		revision := int64(i + 1)
		detour := "exit"
		plan.Graph.NetBird.DirectReturnIPv4 = address
		if deviceLayer && i == 1 {
			detour = "reserve"
			plan.Graph.NetBird.RestrictedDetour = detour
			proposal = deviceReserveDraft(t, n, control, proposal, plan)
		} else {
			raw, err := json.Marshal(plan)
			var fields map[string]json.RawMessage
			if err != nil || json.Unmarshal(raw, &fields) != nil {
				t.Fatal("encode portable plan")
			}
			bundle := &proposal.Bundles[0]
			layer := &bundle.Layers[0]
			names := []string{"schemaVersion", "graph", "network", "activation", "adaptive"}
			if deviceLayer {
				bundle.Layers = append(bundle.Layers, configuration.Layer{Kind: "device", ID: device})
				layer = &bundle.Layers[1]
				names = []string{"graph", "network", "adaptive"}
			}
			layer.Revision = revision
			layer.Changes = nil
			for _, name := range names {
				layer.Changes = append(layer.Changes, configuration.Change{Path: "/" + name, Operation: "set", Value: fields[name]})
			}
		}
		bundle := &proposal.Bundles[0]
		if reviewOnly {
			checkNetBirdRecipientReview(t, n, control, proposal, publisher, service, broker)
			return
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
		if before := checkReturnTarget(t, prepared.EngineConfig, detour, address); before.SetupReference != "" || before.SetupVersion != 0 {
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
		ref := checkReturnTarget(t, issued, detour, address)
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
		if deviceLayer {
			view, err := inventoryCall(t, n, control, device, "device layers after "+address)
			if err != nil || view.State != "assigned" || view.Device != device || view.Revision != revision ||
				view.Hash != bundle.BaseHash || !reflect.DeepEqual(view.Layers, bundle.Layers) {
				t.Fatal("published device layers differ from approved proposal", revision, err)
			}
		} else {
			proposal.TargetKind, proposal.TargetID = "template", bundle.Layers[0].ID
		}
	}
}

func checkNetBirdRecipientReview(t *testing.T, n networkFixture, control *ConfigurationControl, proposal LayerProposal, publisher *ConfigurationPublisher, service string, broker enrollment.BrokerPolicyResource) {
	t.Helper()
	ctx := t.Context()
	assertUnpublished := func() {
		t.Helper()
		var changed bool
		err := fixtureOwner.QueryRowContext(ctx, `SELECT
			EXISTS (SELECT 1 FROM managed_configuration_heads WHERE device=$1) OR
			EXISTS (SELECT 1 FROM managed_configuration_versions WHERE device=$1) OR
			EXISTS (SELECT 1 FROM managed_configuration_assignments WHERE device=$1) OR
			EXISTS (SELECT 1 FROM identity_overlay_reference_heads WHERE device=$1) OR
			EXISTS (SELECT 1 FROM identity_overlay_broker WHERE device=$1) OR
			EXISTS (SELECT 1 FROM identity_overlay_grants WHERE device=$1)`, n.target.Device).Scan(&changed)
		if err != nil || changed {
			t.Fatal("review changed the desired configuration or reserved an overlay identity", err)
		}
	}
	denyPreview := func(name string, review *enrollment.OverlayReview) {
		t.Helper()
		candidate := *publisher
		candidate.OverlayReview = review
		got, err := candidate.compile(ctx, n.actor.ID, "configuration.preview", proposal, n.f.now)
		if got != nil || !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal(name, "expected recipient denial before preview", err)
		}
		assertUnpublished()
	}
	denyPreview("missing review", nil)
	// Preserve the same broker, groups and resource. Only another owner has
	// the assignment in this snapshot. Leave the actual recipient untouched.
	other := n.publisher
	grant, ok := other.Grants[n.target.Owner]
	if !ok || grant.Hash() != n.target.GrantHash || !slices.Equal(grant.OverlayGroups[broker.ResourceID], broker.Groups) {
		t.Fatal("missing recipient grant in fixture")
	}
	grant.Subject = "other-overlay-user"
	owner := enrollment.Owner(grant.Issuer, grant.Subject)
	if owner == n.target.Owner {
		t.Fatal("expected distinct owners")
	}
	other.Grants = map[string]enrollment.Grant{owner: grant}
	foreign, err := other.OverlayReview()
	if err != nil || foreign == nil {
		t.Fatal("prepare alternate owner review", err)
	}
	denyPreview("assignment for another owner", foreign)

	actualGrant := n.publisher.Grants[n.target.Owner]
	compile := func(worker *ConfigurationPublisher, action string, now time.Time) *compiledLayerProposal {
		t.Helper()
		compiled, err := worker.compile(ctx, n.actor.ID, action, proposal, now)
		if err != nil || compiled == nil {
			t.Fatal("assigned overlay plan refused", err)
		}
		return compiled
	}
	writeReview := func() {
		t.Helper()
		blob, err := enrollment.FingerprintOverlayReview(service, []enrollment.BrokerPolicyResource{broker}, []enrollment.Grant{actualGrant}, n.f.now)
		if err != nil {
			t.Fatal("build standalone review snapshot", err)
		}
		next := publisher.overlayReviewFile + ".next"
		if err := os.WriteFile(next, blob, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(next, publisher.overlayReviewFile); err != nil {
			t.Fatal(err)
		}
	}
	embedded := *publisher
	publisher.OverlayReview = nil
	publisher.overlayReviewFile = filepath.Join(t.TempDir(), "overlay-review.json")
	writeReview()
	if compile(&embedded, "configuration.preview", n.f.now).dependencyHash != compile(publisher, "configuration.preview", n.f.now).dependencyHash {
		t.Fatal("embedded and standalone workers did not bind the same assignment")
	}
	preview := prepareLayerPreview(t, n, control, proposal, publisher, "preview assigned overlay")
	assertUnpublished()
	job := queueLayerPublish(t, n, control, preview, "publish before broker revision change")
	broker.Revision++
	n.publisher.Brokers, err = enrollment.NewBrokerPolicies(n.publisher.Store, service, []enrollment.BrokerPolicyResource{broker})
	if err != nil {
		t.Fatal("advance broker revision", err)
	}
	embedded.OverlayReview, err = n.publisher.OverlayReview()
	if err != nil || embedded.OverlayReview == nil {
		t.Fatal("refresh embedded overlay review", err)
	}
	writeReview()
	// The same grant still authorizes the plan. Only the dependency changed.
	at := n.f.now.Add(time.Second)
	next, err := publisher.compile(ctx, n.actor.ID, "configuration.publish", proposal, at)
	if err != nil || next == nil || next.effectiveHash != preview.Preview.EffectiveHash ||
		next.draftHash != preview.Preview.DraftHash || next.dependencyHash == preview.Preview.DependencyHash ||
		next.dependencyHash != compile(&embedded, "configuration.publish", at).dependencyHash {
		t.Fatal("resource revision was not bound independently of the unchanged draft", err)
	}
	if err = publisher.RunOnce(ctx, at); !errors.Is(err, enrollment.ErrConflict) {
		t.Fatal("expected rejection of stale resource revision", err)
	}
	var rejected bool
	err = fixtureOwner.QueryRowContext(ctx, `SELECT state='rejected' AND error_code='configuration_conflict'
		AND result IS NULL AND lease='' AND lease_until_ms=0 FROM managed_configuration_requests WHERE id=$1`, job.ID).Scan(&rejected)
	if err != nil || !rejected {
		t.Fatal("stale publication did not end in a terminal conflict", err)
	}
	assertUnpublished()
}

func deviceReserveDraft(t *testing.T, n networkFixture, control *ConfigurationControl, proposal LayerProposal, plan configuration.NetworkPlan) LayerProposal {
	t.Helper()
	ctx, device := t.Context(), n.target.Device
	current, err := inventoryCall(t, n, control, device, "assigned device before reserve edit")
	if err != nil || current.State != "assigned" || current.Device != device || current.Revision != 1 || current.Historical ||
		current.Hash != proposal.Bundles[0].BaseHash || len(current.Layers) != 2 || current.Layers[0].Kind != "template" {
		t.Fatal("load assigned device layers", err)
	}
	draft := catalog.NetworkDraft{ID: "mesh-source", TargetKind: "device", TargetID: device, Plan: plan,
		BaseRevision: current.Revision, BaseHash: current.Hash}
	if _, err := n.api.PutNetworkDraft(ctx, n.actor, draft, "save-reserve", n.f.now); err != nil {
		t.Fatal("save device-bound network draft", err)
	}
	saved, err := n.api.GetNetworkDraft(ctx, n.actor, draft.ID, n.f.now)
	if err != nil || saved.Revision != 1 || saved.TargetKind != "device" || saved.TargetID != current.Device ||
		saved.BaseRevision != current.Revision || saved.BaseHash != current.Hash || saved.Plan.Graph.NetBird == nil {
		t.Fatal("network draft lost its device or base", err)
	}
	// Start with the actual assigned layer. Never replace the peer or copy
	// unrelated fields out of the private draft.
	own := &current.Layers[1]
	if own.Kind != "device" || own.ID != device || own.Revision != 1 || len(own.Changes) != 3 {
		t.Fatal("missing device-owned network sections")
	}
	for i, path := range []string{"/graph", "/network", "/adaptive"} {
		if own.Changes[i].Path != path || own.Changes[i].Operation != "set" {
			t.Fatal("expected a whole section set by the device layer", path)
		}
	}
	network, err := json.Marshal(saved.Plan.Network)
	adaptive, adaptiveErr := json.Marshal(saved.Plan.Adaptive)
	if err != nil || adaptiveErr != nil || !bytes.Equal(network, own.Changes[1].Value) || !bytes.Equal(adaptive, own.Changes[2].Value) {
		t.Fatal("network or adaptive settings differ from the assigned device")
	}
	var graph configuration.Graph
	if json.Unmarshal(own.Changes[0].Value, &graph) != nil || graph.NetBird == nil ||
		graph.NetBird.RestrictedDetour != "exit" || graph.NetBird.DirectReturnIPv4 != "1.1.1.1" {
		t.Fatal("unexpected original reserve")
	}
	graph.NetBird.RestrictedDetour = saved.Plan.Graph.NetBird.RestrictedDetour
	graph.NetBird.DirectReturnIPv4 = saved.Plan.Graph.NetBird.DirectReturnIPv4
	if !reflect.DeepEqual(graph, saved.Plan.Graph) {
		t.Fatal("reserve edit changed other graph fields")
	}
	own.Changes[0].Value, err = json.Marshal(graph)
	if err != nil {
		t.Fatal(err)
	}
	own.Revision++
	previous := proposal.Bundles[0].Layers
	proposal.DraftID = "mesh-device"
	proposal.Bundles[0].Layers = current.Layers
	layerDraft := ConfigurationDraft{ID: proposal.DraftID, Proposal: proposal}
	stored, err := draftCall(t, n, control, "configuration.layers.draft.put", "save device reserve layer", map[string]any{"draft": layerDraft})
	if err != nil || stored.Revision != 1 || !reflect.DeepEqual(stored.Proposal, proposal) {
		t.Fatal("private layer draft changed the proposal", err)
	}
	before, err := inventoryCall(t, n, control, device, "private draft not yet published")
	if err != nil || before.Revision != current.Revision || before.Hash != current.Hash || !reflect.DeepEqual(before.Layers, previous) ||
		!reflect.DeepEqual(previous[0], current.Layers[0]) || !reflect.DeepEqual(previous[1].Changes[1:], own.Changes[1:]) {
		t.Fatal("saving the draft changed the assignment, template or other device settings", err)
	}
	return stored.Proposal
}

func checkReturnTarget(t *testing.T, raw []byte, detour, address string) enrollment.ManagedOverlayReference {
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
		if node.Mode != "direct" || node.Detour != detour || node.Origin != "https://overlay.example.invalid" ||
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
