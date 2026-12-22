//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

// Exercise the preparation boundary with a synthetic target. This test does
// not grant an enrolled device any capabilities or publish a policy.
func TestSQLNetworkAuthorityRejectsIncompleteRestrictedNetBirdTargets(t *testing.T) {
	n := networkFixtureWithSource(t, newFixture(t), "vless://11111111-2222-4333-8444-555555555555@exit.example.invalid:443")
	plan := adaptiveAuthorityPlan(t, []configuration.ProfileReference{n.ref})
	plan.Graph.Profiles["exit"] = n.ref
	plan.Graph.NetBird = &configuration.NetBirdNode{Tag: "home", OverlayID: "home", ResourceID: "overlay-resource", NetworkID: "tenant",
		IdentityEpoch: 1, ManagementURL: "https://overlay.example.invalid", Mode: "direct", RestrictedDetour: "exit"}
	plan.Network.CellularDetection = adaptiveCellularGrant()
	configureAdaptiveNetworkFixture(t, &n, plan)
	overlay := []string{"overlay.credentials.v1", "netbird.direct", "netbird.vless", policy.NetBirdRestricted}
	target := n.target
	target.Capabilities = slices.Concat(adaptiveAuthorityCapabilities(), []string{policy.CellularDetectionCapability}, overlay)
	for _, missing := range overlay {
		old := target
		old.Capabilities = slices.DeleteFunc(slices.Clone(target.Capabilities), func(c string) bool { return c == missing })
		if got, err := n.authority.Prepare(t.Context(), old, n.f.now); got != nil || !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("unsupported target received a configuration", missing, err)
		}
	}
	prepared, err := n.authority.Prepare(t.Context(), target, n.f.now)
	if err != nil || prepared == nil || !bytes.Contains(prepared.EngineConfig, []byte(`"restricted_detour":"exit"`)) {
		t.Fatal("capable target lost the approved alternative", err)
	}
	got, want := slices.Clone(prepared.RequiredCapabilities), slices.Clone(target.Capabilities)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatal("prepared requirements did not bind the exact capabilities")
	}
	if bytes.Contains(prepared.EngineConfig, []byte("direct_return_ipv4")) {
		t.Fatal("an emergency exit alone authorized a direct probe")
	}

	// Re-read the approved portable layer through the same source selection.
	// The operator's explicit address must survive without granting capabilities.
	plan.Graph.NetBird.DirectReturnIPv4 = "8.8.4.4"
	configureAdaptiveNetworkFixture(t, &n, plan)
	withProbe, err := n.authority.Prepare(t.Context(), target, n.f.now)
	if err != nil || withProbe == nil ||
		!bytes.Contains(withProbe.EngineConfig, []byte(`"direct_return_ipv4":"8.8.4.4"`)) ||
		configuration.ValidateAdaptiveIssuedEngine(withProbe.EngineConfig) != nil {
		t.Fatal("approved return probe did not survive preparation", err)
	}
	got = slices.Clone(withProbe.RequiredCapabilities)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatal("return probe changed the target's capabilities")
	}
	unsupported := target
	unsupported.Capabilities = slices.DeleteFunc(slices.Clone(target.Capabilities), func(c string) bool { return c == policy.NetBirdRestricted })
	if result, err := n.authority.Prepare(t.Context(), unsupported, n.f.now); result != nil || !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("return probe bypassed the restricted capability gate", err)
	}
}

func TestSQLApprovedNetworkNetBirdRequiresAdvertisedCredentialModuleAndRetainsSourceFence(t *testing.T) {
	n := newNetworkFixture(t)
	found := false
	for i, change := range n.approved.Layers[0].Changes {
		if change.Path != "/graph" {
			continue
		}
		var graph configuration.Graph
		if json.Unmarshal(change.Value, &graph) != nil {
			t.Fatal("fixture graph")
		}
		graph.NetBird = &configuration.NetBirdNode{Tag: "home", OverlayID: "home", ResourceID: "overlay-resource", NetworkID: "tenant", IdentityEpoch: 1, ManagementURL: "https://overlay.example.invalid", Mode: "direct"}
		graph.Final = "home"
		raw, e := json.Marshal(graph)
		if e != nil {
			t.Fatal(e)
		}
		n.approved.Layers[0].Changes[i].Value = raw
		found = true
	}
	if !found {
		t.Fatal("fixture graph layer missing")
	}
	if _, e := n.authority.Prepare(context.Background(), n.target, n.f.now); !errors.Is(e, enrollment.ErrDenied) {
		t.Fatal("unadvertised overlay credentials accepted", e)
	}
	target := n.target
	target.Capabilities = append(append([]string(nil), target.Capabilities...), "overlay.credentials.v1")
	approved := *n.approved
	approved.Target = target
	authority := *n.authority
	authority.Layers = networkLayersFunc(func(_ context.Context, actual enrollment.ConfigurationTarget, _ time.Time) (*ApprovedNetworkLayers, error) {
		if !sameNetworkTarget(actual, target) {
			t.Fatal("independent recipient/capability substitution")
		}
		return &approved, nil
	})
	prepared, e := authority.Prepare(context.Background(), target, n.f.now)
	if e != nil || !slices.Contains(prepared.RequiredCapabilities, "overlay.credentials.v1") || !bytes.Contains(prepared.EngineConfig, []byte(`"type":"netbird"`)) || bytes.Contains(prepared.EngineConfig, []byte(`"setup_key"`)) {
		t.Fatal("typed overlay capability handoff", e)
	}
	if prepared.UntilMs != n.f.now.Add(time.Hour).UnixMilli() {
		t.Fatal("overlay bypassed shorter source freshness")
	}
	tx, e := fixtureSigner.Begin()
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	if e = prepared.Fence.Lock(context.Background(), tx, n.f.now); e != nil {
		t.Fatal("composed source/layer fence", e)
	}
	// This component test advertises capabilities at the independent reader
	// boundary. Actual enrolled capability/broker publication is separately
	// required by TestSQLPortableNetBirdPublicationRequiresBrokerAndKeepsIdentityAcrossEmergencyTransport.
}
