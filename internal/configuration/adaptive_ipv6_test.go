package configuration

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/subscriptions"
)

var adaptiveIPv6Requirements = []struct {
	shape, version string
	reject         bool
}{
	{"single", "4", true}, {"single", "4a", true},
	{"mixed", "4", true}, {"mixed", "4a", true}, {"mixed", "5", false},
	{"last-hop", "4a", true}, {"prefix", "4a", false},
	{"disconnected", "4", false}, {"ineligible", "4a", false}, {"tcp-only", "4", false},
}

// Leave the SSH banner probe on a hostname and use no IPv6 literals anywhere.
// Only the group's declared requirement can reject an incompatible exit.
func setAdaptiveIPv6Requirement(graph map[string]any, shape string) {
	features := []string{"TCP", "IPV6"}
	if shape == "tcp-only" {
		features = []string{"TCP"}
	}
	graph["groups"].([]any)[0].(map[string]any)["features"] = features
	hops := graph["hops"].([]any)
	for _, hop := range hops {
		hop.(map[string]any)["features"] = features
	}
	template := graph["templates"].([]any)[0].(map[string]any)
	switch shape {
	case "single":
		template["slots"] = [][]string{{"hop-000"}}
	case "ineligible":
		hops[0].(map[string]any)["features"] = []string{"TCP"}
	case "prefix", "last-hop", "disconnected":
		first, last := "hop-000", "hop-001"
		if shape == "last-hop" {
			first, last = last, first
		}
		exits := []string{last}
		if shape == "disconnected" {
			// The template mentions the IPv4-only exit but no edge reaches it.
			first = "hop-002"
			exits = append(exits, "hop-000")
		}
		template["slots"] = [][]string{{first}, exits}
		graph["edges"] = []any{map[string]any{"from": first, "to": last, "features": features}}
	}
}

func TestAdaptiveCompilerEnforcesGroupIPv6WithoutLiteralTargets(t *testing.T) {
	for _, tc := range adaptiveIPv6Requirements {
		t.Run(tc.shape+"/"+tc.version, func(t *testing.T) {
			plan, profiles := adaptiveCompilerFixture(t, 3, "INTERNAL")
			raw, err := base64.RawURLEncoding.DecodeString(plan.Adaptive.MetadataB64)
			if err != nil {
				t.Fatal(err)
			}
			graph := adaptiveIssuedDecode(t, raw)
			setAdaptiveIPv6Requirement(graph, tc.shape)
			plan.Adaptive.MetadataB64 = base64.RawURLEncoding.EncodeToString(adaptiveIssuedMarshal(t, graph))
			for i, kind := range []string{"socks", "http"} {
				ref := ProfileReference{"source-a", fmt.Sprintf("source-a_profile-%03d", i)}
				node := graphNode(kind)
				node["tag"], node["server"] = ref.ProfileID, fmt.Sprintf("192.0.2.%d", i+1)
				if i == 0 {
					node["version"] = tc.version
				}
				profiles[ref] = subscriptions.Profile{ID: ref.ProfileID, Kind: kind, Outbound: adaptiveIssuedMarshal(t, node)}
			}
			compiled, err := CompileNetworkPlan(t.Context(), plan, adaptiveCompilerResolver(profiles))
			if tc.reject {
				if !errors.Is(err, ErrUnsupportedChain) || len(compiled.EngineConfig) != 0 {
					t.Fatal("unusable IPv6 exit did not prevent compilation", err)
				}
			} else if err != nil || ValidateAdaptiveIssuedEngine(compiled.EngineConfig) != nil {
				t.Fatal("compatible adaptive exit rejected", err)
			}
		})
	}
}

func TestAdaptiveIssuerEnforcesGroupIPv6WithoutLiteralTargets(t *testing.T) {
	// Mutate a valid wire document directly, bypassing profile resolution and
	// compilation of the incompatible configuration.
	base := adaptiveIssuedFixture(t, 3, "INTERNAL")
	for _, tc := range adaptiveIPv6Requirements {
		t.Run(tc.shape+"/"+tc.version, func(t *testing.T) {
			root := adaptiveIssuedDecode(t, base)
			wire, catalogue, graph := adaptiveIssuedParts(t, root)
			setAdaptiveIPv6Requirement(graph, tc.shape)
			node := catalogue["hop-000"].(map[string]any)
			node["type"], node["version"], node["server"] = "socks", tc.version, "192.0.2.1"
			catalogue["hop-001"].(map[string]any)["server"] = "192.0.2.2"
			raw := adaptiveIssuedRewrap(t, root, wire, catalogue, graph)
			issued, checks := ValidateAdaptiveIssuedEngine(raw), ValidateIssuedCheckPlans(raw)
			var want error
			if tc.reject {
				want = ErrInvalid
			}
			if issued != want || checks != want {
				t.Fatal("issued IPv6 requirement disagrees with reachable exits", issued, checks)
			}
		})
	}
}

func TestAdaptiveCompilerRejectsExplicitIPv6RoutesThroughReachableSOCKS4Exit(t *testing.T) {
	for _, tc := range []struct {
		shape, version string
		blocked        bool
	}{
		{"mixed", "4", true}, {"mixed", "4a", true}, {"mixed", "5", false}, {"mixed", "", false},
		{"prefix", "4a", false}, {"disconnected", "4", false}, {"other-group", "4", false},
		{"selector", "4a", true}, {"nested-selector", "4", true},
	} {
		t.Run(tc.shape+"/"+tc.version, func(t *testing.T) {
			plan, profiles := adaptiveCompilerFixture(t, 3, "INTERNAL")
			for i, kind := range []string{"socks", "vless"} {
				ref := ProfileReference{SourceID: "source-a", ProfileID: fmt.Sprintf("source-a_profile-%03d", i)}
				node := graphNode(kind)
				node["tag"] = ref.ProfileID
				if kind == "socks" && tc.version != "" {
					node["version"] = tc.version
				}
				if kind == "vless" {
					node["server"] = "192.0.2.45"
				}
				profiles[ref] = subscriptions.Profile{ID: ref.ProfileID, Kind: kind, Outbound: adaptiveIssuedMarshal(t, node)}
			}
			raw, err := base64.RawURLEncoding.DecodeString(plan.Adaptive.MetadataB64)
			if err != nil {
				t.Fatal(err)
			}
			graph := adaptiveIssuedDecode(t, raw)
			templates := graph["templates"].([]any)
			tag := "adaptive-foreign"
			switch tc.shape {
			case "prefix", "disconnected":
				first, last := "hop-000", "hop-001"
				if tc.shape == "disconnected" {
					first = "hop-002"
				}
				templates[0].(map[string]any)["slots"] = [][]string{{first}, {"hop-000", last}}
				graph["edges"] = []any{map[string]any{"from": first, "to": last, "features": []string{"TCP"}}}
			case "other-group":
				tag = "adaptive-office"
				graph["templates"] = append(templates, map[string]any{"id": "office", "slots": [][]string{{"hop-001"}}})
				graph["groups"] = append(graph["groups"].([]any), map[string]any{
					"id": "office", "intent": "INTERNAL", "features": []string{"TCP"}, "templates": []string{"office"}})
				plan.Adaptive.Groups["office"] = tag
				plan.Network.RouteChecks = append(plan.Network.RouteChecks, OutboundCheckPlan{
					Outbound: tag, Checks: []OutboundCheck{{Method: "ssh_banner", Target: "office.example.invalid:22"}}})
			case "selector", "nested-selector":
				tag = "adaptive-office"
				plan.Graph.Balancers[tag] = Balancer{Type: "selector", Members: []string{"direct", "adaptive-foreign"}}
				if tc.shape == "nested-selector" {
					plan.Graph.Balancers["adaptive-nested"] = Balancer{Type: "selector", Members: []string{"direct", tag}}
					tag = "adaptive-nested"
				}
			}
			plan.Adaptive.MetadataB64 = base64.RawURLEncoding.EncodeToString(adaptiveIssuedMarshal(t, graph))
			plan.Network.Rules = []RouteRule{{ID: "family", IPPrefixes: []string{"192.0.2.0/24"}, Networks: []string{"tcp"}, Action: "route", Outbound: tag}}
			// The adaptive route and the independent bootstrap resolver have
			// separate address-family requirements, even in the same policy.
			ref := graphRef("socks")
			resolver := graphNode("socks")
			resolver["server"] = "192.0.2.87"
			if tc.version != "" {
				resolver["version"] = tc.version
			}
			profiles[ref] = subscriptions.Profile{ID: ref.ProfileID, Kind: "socks", Outbound: adaptiveIssuedMarshal(t, resolver)}
			plan.Graph.Profiles["dns-exit"] = ref
			plan.Network.DNSServers = map[string]DNSServer{"owned-resolver": {Transport: "tcp", Address: "192.0.2.53", Port: 53, Outbound: "dns-exit"}}
			plan.Network.DNSFinal = "owned-resolver"
			resolve := adaptiveCompilerResolver(profiles)
			base, err := CompileNetworkPlan(t.Context(), plan, resolve)
			if err != nil || ValidateAdaptiveIssuedEngine(base.EngineConfig) != nil || ValidateIssuedCheckPlans(base.EngineConfig) != nil {
				t.Fatal("valid IPv4 rule and DNS baseline rejected", err)
			}
			check := func(label, old, next string, blocked bool) {
				t.Helper()
				if bytes.Count(base.EngineConfig, []byte(old)) != 1 {
					t.Fatal("ambiguous fixture field", label)
				}
				forged := bytes.Replace(base.EngineConfig, []byte(old), []byte(next), 1)
				_, compileErr := CompileNetworkPlan(t.Context(), plan, resolve)
				for _, decision := range []error{compileErr, ValidateAdaptiveIssuedEngine(forged), ValidateIssuedCheckPlans(forged)} {
					if blocked && decision != ErrInvalid || !blocked && decision != nil {
						t.Fatal("IPv6 publication boundary diverged", label, decision)
					}
				}
			}
			plan.Network.Rules[0].IPPrefixes[0] = "2001:db8::/32"
			check("route", "192.0.2.0/24", "2001:db8::/32", tc.blocked)
			plan.Network.Rules[0].IPPrefixes[0] = "192.0.2.0/24"
			dns := plan.Network.DNSServers["owned-resolver"]
			dns.Address = "2001:db8::53"
			plan.Network.DNSServers["owned-resolver"] = dns
			check("DNS", "192.0.2.53", "2001:db8::53", tc.version == "4" || tc.version == "4a")
		})
	}
}

func TestAdaptiveIssuedRouteRejectsUnrepresentableIPVersionAndInvert(t *testing.T) {
	base := adaptiveIssuedFixture(t, 1, "INTERNAL")
	for _, fields := range []map[string]any{
		{"ip_version": json.Number("6")},
		{"ip_version": json.Number("4"), "invert": true},
	} {
		for _, tag := range []string{"adaptive-foreign", "direct"} {
			root := adaptiveIssuedDecode(t, base)
			route := root["route"].(map[string]any)
			rule := map[string]any{"action": "route", "outbound": tag, "network": []string{"tcp"}}
			for key, value := range fields {
				rule[key] = value
			}
			route["rules"] = append([]any{rule}, route["rules"].([]any)...)
			forged := adaptiveIssuedMarshal(t, root)
			if ValidateAdaptiveIssuedEngine(forged) != ErrInvalid || ValidateIssuedCheckPlans(forged) != ErrInvalid {
				t.Fatal("unsupported address-family rule bypassed issued validation")
			}
		}
	}
	root := adaptiveIssuedDecode(t, base)
	route := root["route"].(map[string]any)
	rule := map[string]any{"action": "route", "outbound": "direct", "network": []string{"tcp"}, "ip_cidr": []string{"2001:db8::/32"}}
	route["rules"] = append([]any{rule}, route["rules"].([]any)...)
	valid := adaptiveIssuedMarshal(t, root)
	if ValidateAdaptiveIssuedEngine(valid) != nil || ValidateIssuedCheckPlans(valid) != nil {
		t.Fatal("supported explicit IPv6 rule was rejected")
	}
}
