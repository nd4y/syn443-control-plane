package chatweb

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/configuration"
)

func groupReviewReference(t *testing.T) (map[string]map[string]json.RawMessage, configuration.NetworkSettings) {
	t.Helper()
	raw, err := os.ReadFile("../../docs/examples/first-device-reference-plans.json")
	if err != nil {
		t.Fatal(err)
	}
	var plans map[string]map[string]json.RawMessage
	if err := json.Unmarshal(raw, &plans); err != nil {
		t.Fatal(err)
	}
	network, err := configuration.DecodeNetworkSettings(plans["personal"]["network"])
	if err != nil {
		t.Fatal(err)
	}
	return plans, network
}

func TestGroupReviewChecksEffectivePlansAndNeverFetchesPrivateResources(t *testing.T) {
	plans, network := groupReviewReference(t)
	server := network.DNSServers["resolver"]
	server.Address = "127.0.0.1"
	network.DNSServers["resolver"] = server
	network.Rules[0].IPPrefixes = []string{"fd00:1::/64"}
	template := groupReviewTemplate(t, plans["personal"], network)
	// The second device replaces inherited private routes and DNS.
	override := configuration.Layer{ID: "device-b", Kind: "device", Revision: 1}
	for _, field := range []string{"graph", "network"} {
		override.Changes = append(override.Changes, configuration.Change{Path: "/" + field, Operation: "set", Value: plans["invited"][field]})
	}
	checkGroupReviewEndpoint(t, template, override,
		`[{"device":"device-a","netbird":true,"overlayDns":true,"homeProof":false},{"device":"device-b","netbird":false,"overlayDns":false,"homeProof":false}]`,
		`[{"device":"device-a","netbird":true,"overlayDns":true,"homeProof":false,"literalNetworks":{"dnsAddress":true,"routePrefix":true}},{"device":"device-b","netbird":false,"overlayDns":false,"homeProof":false,"literalNetworks":{"dnsAddress":false,"routePrefix":false}}]`, false, false)
}

func TestGroupReviewNumericMeshResolverPerRecipient(t *testing.T) {
	plans, network := groupReviewReference(t)
	personal := plans["personal"]
	graph, err := configuration.DecodeGraph(personal["graph"])
	if err != nil || graph.NetBird == nil {
		t.Fatal("missing reference overlay")
	}
	graph.Chains["home-alias"] = configuration.Chain{DialOrder: []string{graph.NetBird.Tag}}
	graph.Balancers["home-pool"] = configuration.Balancer{
		Type: "selector", Members: []string{"home-alias", graph.NetBird.Tag}, Default: "home-alias",
	}
	graph.Chains["dns-path"] = configuration.Chain{DialOrder: []string{"home-pool"}}
	personal["graph"], err = json.Marshal(graph)
	if err != nil {
		t.Fatal(err)
	}
	// Both recipients keep the same overlay and IP route. Only
	// the numeric TLS resolver's effective outbound changes on device B.
	network.DNSServers = map[string]configuration.DNSServer{
		"resolver": {Transport: "tls", Address: "198.51.100.53", Port: 853, ServerName: "resolver.example.invalid", Outbound: "dns-path"},
	}
	network.DNSRules = nil
	network.DNSFinal = "resolver"
	template := groupReviewTemplate(t, personal, network)
	override := configuration.Layer{ID: "device-b", Kind: "device", Revision: 1,
		Changes: []configuration.Change{{
			Path: "/network/dnsServers/resolver/outbound", Operation: "set", Value: json.RawMessage(`"direct"`),
		}},
	}
	checkGroupReviewEndpoint(t, template, override,
		`[{"device":"device-a","netbird":true,"overlayDns":true,"homeProof":false},{"device":"device-b","netbird":true,"overlayDns":false,"homeProof":false}]`,
		`[{"device":"device-a","netbird":true,"overlayDns":true,"homeProof":false,"literalNetworks":{"dnsAddress":false,"routePrefix":false}},{"device":"device-b","netbird":true,"overlayDns":false,"homeProof":false,"literalNetworks":{"dnsAddress":false,"routePrefix":false}}]`, false, false)
}

func TestGroupReviewInternalRoutesPerRecipient(t *testing.T) {
	plans, _ := groupReviewReference(t)
	invited := plans["invited"]
	network, err := configuration.DecodeNetworkSettings(invited["network"])
	if err != nil {
		t.Fatal(err)
	}
	// The draft advertises a private use of an ordinary name. The review
	// must be safe even before the selector itself is ready to publish.
	original := invited["network"]
	network.RouteFailover = &configuration.RouteFailoverPlan{NetworkMode: "wifi", Intent: "INTERNAL", Selector: "private-backup"}
	template := groupReviewTemplate(t, invited, network)
	override := configuration.Layer{ID: "device-b", Kind: "device", Revision: 1,
		Changes: []configuration.Change{{
			Path: "/network", Operation: "set", Value: original,
		}},
	}
	checkGroupReviewEndpoint(t, template, override,
		`[{"device":"device-a","netbird":false,"overlayDns":false,"homeProof":false},{"device":"device-b","netbird":false,"overlayDns":false,"homeProof":false}]`,
		`[{"device":"device-a","netbird":false,"overlayDns":false,"homeProof":false,"literalNetworks":{"dnsAddress":false,"routePrefix":false}},{"device":"device-b","netbird":false,"overlayDns":false,"homeProof":false,"literalNetworks":{"dnsAddress":false,"routePrefix":false}}]`, true, false)
}

func TestGroupReviewProbeTargetsPerRecipient(t *testing.T) {
	plans, _ := groupReviewReference(t)
	invited := plans["invited"]
	network, err := configuration.DecodeNetworkSettings(invited["network"])
	if err != nil {
		t.Fatal(err)
	}
	original := invited["activation"]
	invited["activation"] = json.RawMessage(strings.Replace(string(original), "health.example.invalid", "[fd12::7]", 1))
	if string(original) == string(invited["activation"]) {
		t.Fatal("missing probe fixture")
	}
	template := groupReviewTemplate(t, invited, network)
	override := configuration.Layer{ID: "device-b", Kind: "device", Revision: 1,
		Changes: []configuration.Change{{
			Path: "/activation", Operation: "set", Value: original,
		}},
	}
	checkGroupReviewEndpoint(t, template, override,
		`[{"device":"device-a","netbird":false,"overlayDns":false,"homeProof":false},{"device":"device-b","netbird":false,"overlayDns":false,"homeProof":false}]`,
		`[{"device":"device-a","netbird":false,"overlayDns":false,"homeProof":false,"literalNetworks":{"dnsAddress":false,"routePrefix":false}},{"device":"device-b","netbird":false,"overlayDns":false,"homeProof":false,"literalNetworks":{"dnsAddress":false,"routePrefix":false}}]`, false, true)
}

func groupReviewTemplate(t *testing.T, personal map[string]json.RawMessage, network configuration.NetworkSettings) configuration.Layer {
	t.Helper()
	raw, err := json.Marshal(network)
	if err != nil {
		t.Fatal(err)
	}
	personal["network"] = raw
	template := configuration.Layer{ID: "template-a", Kind: "template", Revision: 1}
	for _, field := range []string{"schemaVersion", "graph", "network", "activation"} {
		template.Changes = append(template.Changes, configuration.Change{Path: "/" + field, Operation: "set", Value: personal[field]})
	}
	return template
}

func checkGroupReviewEndpoint(t *testing.T, template, override configuration.Layer, recipients, withLiterals string, firstInternal, firstProbe bool) {
	t.Helper()
	bundles := []configuration.LayerBundle{
		{Device: "device-a", Layers: []configuration.Layer{template}},
		{Device: "device-b", Layers: []configuration.Layer{template, override}},
	}
	var manifest []struct{ Device, Hash string }
	for _, bundle := range bundles {
		effective, _, err := configuration.MergeNetworkPlan(context.Background(), bundle.Layers)
		if err != nil {
			t.Fatal(err)
		}
		manifest = append(manifest, struct{ Device, Hash string }{bundle.Device, fmt.Sprintf("%x", sha256.Sum256(effective.Document))})
	}
	encoded, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(encoded))
	body := func(hash string) string {
		payload, err := json.Marshal(map[string]any{"bundles": bundles, "effectiveHash": hash})
		if err != nil {
			t.Fatal(err)
		}
		return string(payload)
	}
	s, _, principal := webFixture(t)
	const path = "/control/group-network-impact"
	chat := loginWeb(t, s)
	issuerTransport := s.client.Transport
	denyFetch := consoleTransportFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("unexpected upstream request")
		return nil, nil
	})
	s.client.Transport = denyFetch
	if got := webCall(s, path, body(digest), chat); got.Code != 404 {
		t.Fatal("available in user chat", got.Code)
	}
	s.client.Transport = issuerTransport
	s.config.ControlConsole = true
	principal.Scope = "syn443.control"
	session := loginWeb(t, s)
	s.client.Transport = denyFetch
	got := webCall(s, path, body(digest), session)
	want := `{"effectiveHash":"` + digest + `","recipients":` + recipients + `}`
	if got.Code != 200 || strings.TrimSpace(got.Body.String()) != want {
		t.Fatalf("incorrect projection: %d %s", got.Code, got.Body.String())
	}
	extended := strings.TrimSuffix(body(digest), "}") + `,"includeLiteralNetworks":true}`
	want = `{"effectiveHash":"` + digest + `","recipients":` + withLiterals + `}`
	if got := webCall(s, path, extended, session); got.Code != 200 || strings.TrimSpace(got.Body.String()) != want {
		t.Fatalf("unexpected literal review: %d %s", got.Code, got.Body.String())
	}
	// Require exact per-device booleans. A response without the requested
	// field must not silently appear as a clean review.
	internal := strings.TrimSuffix(extended, "}") + `,"includeInternalRoutes":true}`
	annotated := strings.ReplaceAll(withLiterals, "}}", `},"internalRoutes":false}`)
	if firstInternal {
		annotated = strings.Replace(annotated, `"internalRoutes":false`, `"internalRoutes":true`, 1)
	}
	want = `{"effectiveHash":"` + digest + `","recipients":` + annotated + `}`
	if got := webCall(s, path, internal, session); got.Code != 200 || strings.TrimSpace(got.Body.String()) != want {
		t.Fatalf("unexpected internal impact: %d %s", got.Code, got.Body.String())
	}
	if got := webCall(s, path, strings.Replace(internal, digest, strings.Repeat("a", 64), 1), session); got.Code != 400 {
		t.Fatal("mismatched internal review", got.Code)
	}
	if got := webCall(s, path, strings.TrimSuffix(extended, "}")+`,"includeInternalRoutes":"true"}`, session); got.Code != 400 {
		t.Fatal("non-boolean projection flag", got.Code)
	}
	probed := strings.TrimSuffix(internal, "}") + `,"includePrivateProbeTargets":true}`
	extendedRecipients := strings.ReplaceAll(annotated, `"internalRoutes":false}`, `"internalRoutes":false,"privateProbeTargets":false}`)
	extendedRecipients = strings.ReplaceAll(extendedRecipients, `"internalRoutes":true}`, `"internalRoutes":true,"privateProbeTargets":false}`)
	if firstProbe {
		extendedRecipients = strings.Replace(extendedRecipients, `"privateProbeTargets":false`, `"privateProbeTargets":true`, 1)
	}
	want = `{"effectiveHash":"` + digest + `","recipients":` + extendedRecipients + `}`
	if got := webCall(s, path, probed, session); got.Code != 200 || strings.TrimSpace(got.Body.String()) != want {
		t.Fatalf("unexpected probe impact: %d %s", got.Code, got.Body.String())
	}
	if got := webCall(s, path, strings.Replace(probed, digest, strings.Repeat("a", 64), 1), session); got.Code != 400 {
		t.Fatal("mismatched probe review", got.Code)
	}
	if got := webCall(s, path, strings.TrimSuffix(internal, "}")+`,"includePrivateProbeTargets":"true"}`, session); got.Code != 400 {
		t.Fatal("non-boolean probe flag", got.Code)
	}
	if got := webCall(s, path, body(strings.Repeat("a", 64)), session); got.Code != 400 {
		t.Fatal("mismatched manifest", got.Code)
	}
	bundles[1].Layers = []configuration.Layer{template}
	if got := webCall(s, path, body(digest), session); got.Code != 400 {
		t.Fatal("changed effective plan", got.Code)
	}
	if got := webCall(s, path, probed, nil); got.Code != 401 {
		t.Fatal("missing session for probes", got.Code)
	}
	if got := webCall(s, path, internal, nil); got.Code != 401 {
		t.Fatal("missing session for internal routes", got.Code)
	}
	if got := webCall(s, path, body(digest), nil); got.Code != 401 {
		t.Fatal("missing session", got.Code)
	}
	s.sessions[session.Value].principal.Scope = "openid"
	if got := webCall(s, path, probed, session); got.Code != 403 {
		t.Fatal("missing scope for probes", got.Code)
	}
	if got := webCall(s, path, internal, session); got.Code != 403 {
		t.Fatal("missing scope for internal routes", got.Code)
	}
	if got := webCall(s, path, body(digest), session); got.Code != 403 {
		t.Fatal("missing control scope", got.Code)
	}
}
