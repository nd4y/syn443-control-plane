package configuration

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/contracts"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

func TestNetworkPlanOpenAPIReferencePlans(t *testing.T) {
	type object = map[string]any
	const base = "https://contracts.example.invalid/control-openapi.json"
	compiler := jsonschema.NewCompiler()
	raw, err := contracts.Files.ReadFile("v1/control-openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := compiler.AddResource(base, networkValue(t, raw)); err != nil {
		t.Fatal(err)
	}
	schema, err := compiler.Compile(base + "#/components/schemas/NetworkPlan")
	if err != nil {
		t.Fatal(err)
	}

	raw, err = os.ReadFile("../../docs/examples/first-device-reference-plans.json")
	if err != nil {
		t.Fatal(err)
	}
	var examples map[string]json.RawMessage
	if err := json.Unmarshal(raw, &examples); err != nil {
		t.Fatal(err)
	}
	restricted, profiles := restrictedNetBirdFixture(t)
	if restricted.Graph.NetBird == nil || restricted.Graph.NetBird.RestrictedDetour == "" ||
		restricted.Network.CellularDetection == nil || restricted.Adaptive == nil {
		t.Fatal("restricted fixture no longer exercises automatic NetBird fallback")
	}

	marshal := func(t *testing.T, value any) []byte {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	check := func(t *testing.T, data []byte, accept bool) {
		t.Helper()
		// Validate the full untyped document before any Go round trip can
		// discard an unknown member or fill an omitted field with a zero.
		if err := schema.Validate(networkValue(t, data)); (err == nil) != accept {
			t.Errorf("OpenAPI acceptance want %t, validation error: %v", accept, err)
		}
		plan, err := DecodeNetworkPlan(data)
		if err == nil {
			resolve := defaultGraphResolver()
			if plan.Adaptive != nil {
				resolve = adaptiveCompilerResolver(profiles)
			}
			_, err = CompileNetworkPlan(t.Context(), plan, resolve)
		}
		if (err == nil) != accept {
			t.Errorf("portable plan acceptance want %t, validation error: %v", accept, err)
		}
	}

	for _, name := range []string{"invited", "personal"} {
		t.Run("raw_"+name, func(t *testing.T) {
			check(t, examples[name], true)
		})
		t.Run("normalized_"+name, func(t *testing.T) {
			plan, err := DecodeNetworkPlan(examples[name])
			if err != nil {
				t.Fatal(err)
			}
			check(t, marshal(t, plan), true)
		})
	}

	label := strings.Repeat("a", 63)
	longest := strings.Repeat(label+".", 3) + strings.Repeat("a", 61)
	for _, tc := range []struct {
		name, field string
		values      []string
		accept      bool
	}{
		{"match_blank", "domains", []string{""}, false},
		{"match_repeat", "domains", []string{"a.invalid", "a.invalid"}, false},
		{"match_upper", "domains", []string{"Site.invalid"}, false},
		{"match_ip", "domains", []string{"192.0.2.1"}, false},
		{"match_empty_suffix", "domainSuffixes", []string{""}, false},
		{"match_ip_suffix", "domainSuffixes", []string{".192.0.2.1"}, false},
		{"match_repeated_suffix", "domainSuffixes", []string{".a.invalid", ".a.invalid"}, false},
		{"match_long_suffix", "domainSuffixes", []string{"." + longest}, true},
		{"match_long_domain", "domains", []string{longest}, true},
		{"match_too_long_domain", "domains", []string{longest + "a"}, false},
		{"match_too_long_suffix", "domainSuffixes", []string{longest + "a"}, false},
		{"match_empty_keyword", "domainKeywords", []string{""}, false},
		{"match_keyword_repeat", "domainKeywords", []string{"foo", "foo"}, false},
		{"match_keyword_upper", "domainKeywords", []string{"Key"}, false},
		{"match_keywords", "domainKeywords", []string{"abc", "xyz"}, true},
		{"match_regex_repeat", "domainRegex", []string{"^a", "^a"}, false},
		{"match_regex_empty", "domainRegex", []string{""}, false},
		{"match_regex", "domainRegex", []string{"^a", "^b"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value := networkValue(t, examples["invited"])
			value["network"].(object)["dnsRules"] = []any{
				object{"id": "host", "match": object{tc.field: tc.values}, "server": "resolver"},
			}
			check(t, marshal(t, value), tc.accept)
		})
	}

	for _, name := range []string{"missing_collections", "null_collections", "null_profiles", "null_chains", "null_balancers", "invalid_collection"} {
		t.Run(name, func(t *testing.T) {
			value := networkValue(t, examples["invited"])
			graph := object{"final": "direct"}
			value["graph"] = graph
			dns := value["network"].(object)["dnsServers"].(object)["resolver"].(object)
			delete(dns, "outbound")
			switch name {
			case "null_collections":
				graph["profiles"], graph["chains"], graph["balancers"] = nil, nil, nil
			case "null_profiles", "null_chains", "null_balancers":
				graph[strings.TrimPrefix(name, "null_")] = nil
			case "invalid_collection":
				graph["chains"] = []any{}
			}
			if name != "missing_collections" {
				check(t, marshal(t, value), false)
				return
			}
			raw := marshal(t, value)
			check(t, raw, true)
			plan, err := DecodeNetworkPlan(raw)
			if err != nil || plan.Graph.Profiles == nil || plan.Graph.Chains == nil || plan.Graph.Balancers == nil {
				t.Fatal("empty graph maps were not normalized")
			}
			check(t, marshal(t, plan), true)
		})
	}

	reserve := marshal(t, restricted)
	t.Run("restricted", func(t *testing.T) {
		check(t, reserve, true)
	})
	t.Run("restricted_without_detection", func(t *testing.T) {
		value := networkValue(t, reserve)
		delete(value["network"].(object), "cellularDetection")
		check(t, marshal(t, value), false)
	})
	t.Run("restricted_without_adaptive", func(t *testing.T) {
		value := networkValue(t, reserve)
		delete(value, "adaptive")
		check(t, marshal(t, value), false)
	})

	personal, err := DecodeNetworkPlan(examples["personal"])
	if err != nil {
		t.Fatal(err)
	}
	home := restricted
	pin := sha256.Sum256([]byte("public test certificate"))
	home.Network.HomeProof = &policy.HomeProof{
		Hostname: "gateway.example.invalid", Address: netip.AddrFrom4([4]byte{10, 55, 1, 67}).String(),
		Port: 443, SPKISHA256: base64.RawURLEncoding.EncodeToString(pin[:]),
	}
	home.Network.ModeSelection = &policy.NetworkModePolicy{
		PreferredMode: "AUTO", UserModes: []string{"HOME_WIFI"}, MaxOverrideMinutes: 10,
	}
	t.Run("home_mode", func(t *testing.T) {
		check(t, marshal(t, home), true)
	})
	t.Run("home_mode_without_proof", func(t *testing.T) {
		plan := home
		plan.Network.HomeProof = nil
		check(t, marshal(t, plan), false)
	})
	t.Run("home_proof_without_adaptive", func(t *testing.T) {
		// Start from the accepted static plan. No adaptive group, mode,
		// restricted detour or cellular detector can cause this rejection.
		plan := personal
		plan.Network.HomeProof = home.Network.HomeProof
		check(t, marshal(t, plan), false)
	})
	t.Run("empty_modes_with_ttl", func(t *testing.T) {
		plan := home
		mode := *plan.Network.ModeSelection
		mode.UserModes = []string{}
		plan.Network.ModeSelection = &mode
		check(t, marshal(t, plan), false)
	})
	t.Run("invalid_cellular_path", func(t *testing.T) {
		plan := restricted
		grant := *plan.Network.CellularDetection
		grant.Control.Path = "//probe"
		plan.Network.CellularDetection = &grant
		check(t, marshal(t, plan), false)
	})
	t.Run("invalid_pin", func(t *testing.T) {
		plan := home
		proof := *plan.Network.HomeProof
		proof.SPKISHA256 = base64.RawURLEncoding.EncodeToString(pin[:31])
		plan.Network.HomeProof = &proof
		check(t, marshal(t, plan), false)
	})

	for _, tc := range []struct {
		name   string
		accept bool
		edit   func(object)
	}{
		{"query_only", true, func(n object) {
			n["dnsRules"] = []any{object{"id": "only-a", "queryTypes": []string{"A"}, "server": "resolver"}}
		}},
		{"query_empty", false, func(n object) {
			n["dnsRules"] = []any{object{"id": "none", "match": object{}, "server": "resolver"}}
		}},
		{"query_blank_suffix", false, func(n object) {
			n["dnsRules"] = []any{object{"id": "none", "match": object{"domainSuffixes": []string{}}, "server": "resolver"}}
		}},
		{"dns_system", false, func(n object) { n["dnsServers"].(object)["system"] = object{"transport": "local"} }},
		{"dns_direct", false, func(n object) { n["dnsServers"].(object)["direct"] = object{"transport": "local"} }},
		{"dns_internal", false, func(n object) { n["dnsServers"].(object)["syn443_private"] = object{"transport": "local"} }},
		{"dns_local", true, func(n object) { n["dnsServers"].(object)["device"] = object{"transport": "local"} }},
		{"dns_url_address", false, func(n object) {
			n["dnsServers"].(object)["resolver"].(object)["address"] = "https://resolver.example.invalid"
		}},
		{"dns_uppercase", false, func(n object) {
			n["dnsServers"].(object)["resolver"].(object)["serverName"] = "Resolver.example.invalid"
		}},
		{"dns_numeric_name", false, func(n object) { n["dnsServers"].(object)["resolver"].(object)["serverName"] = "192.0.2.53" }},
		{"route_empty", false, func(n object) {
			n["rules"] = []any{object{"id": "empty", "matchAll": false, "action": "route", "outbound": "internet"}}
		}},
		{"route_unconditional", true, func(n object) {
			n["rules"] = []any{object{"id": "all", "matchAll": true, "networks": []string{}, "action": "reject", "outbound": ""}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value := networkValue(t, examples["invited"])
			tc.edit(value["network"].(object))
			check(t, marshal(t, value), tc.accept)
		})
	}

	// Reuse the private DNS rule, switching only its SDK resolver. No
	// physical lookup or network access is required to compile these plans.
	for _, kind := range []string{"udp", "tcp", "tls", "quic", "https", "h3"} {
		for _, valid := range []bool{true, false} {
			name := "resolver_" + kind
			if !valid {
				name += "_invalid"
			}
			t.Run(name, func(t *testing.T) {
				value := networkValue(t, examples["personal"])
				dns := object{"transport": kind, "address": "192.0.2.53", "port": 53, "outbound": "home"}
				switch kind {
				case "udp", "tcp":
					if !valid {
						dns["serverName"] = "resolver.example.invalid"
					}
				case "tls", "quic":
					dns["port"], dns["serverName"] = 853, "resolver.example.invalid"
					if !valid {
						dns["path"] = "/dns-query"
					}
				case "https", "h3":
					dns["port"], dns["serverName"], dns["path"] = 443, "resolver.example.invalid", "/dns-query"
					if !valid {
						dns["path"] = "/dns-query?extra"
					}
				}
				value["network"].(object)["dnsServers"].(object)["home"] = dns
				check(t, marshal(t, value), valid)
			})
		}
	}

	normalized := marshal(t, personal)
	peer := func(p object) object { return p["graph"].(object)["netbird"].(object) }
	resolver := func(p object, tag string) object {
		return p["network"].(object)["dnsServers"].(object)[tag].(object)
	}
	// Keep the required HTTPS check so the only difference between the
	// positive and negative banner examples is the expected prefix.
	addBanner := func(p object) object {
		activation := p["activation"].(object)
		banner := object{"id": "banner", "type": "tcp_banner", "target": "banner.example.invalid",
			"port": 22, "expected": "SSH-", "required": true}
		activation["checks"] = append(activation["checks"].([]any), banner)
		return banner
	}
	for _, tc := range []struct {
		name   string
		accept bool
		edit   func(object)
	}{
		{"netbird_without_tag", false, func(p object) { delete(peer(p), "tag") }},
		{"netbird_without_overlay_id", false, func(p object) { delete(peer(p), "overlayId") }},
		{"netbird_without_mode", false, func(p object) { delete(peer(p), "mode") }},
		{"direct_with_detour", false, func(p object) { peer(p)["detour"] = "internet" }},
		{"direct_with_empty_detour", false, func(p object) { peer(p)["detour"] = "" }},
		{"direct_with_null_detour", false, func(p object) { peer(p)["detour"] = nil }},
		{"vless", true, func(p object) {
			peer(p)["mode"] = "vless"
			peer(p)["detour"] = "internet"
		}},
		{"vless_without_detour", false, func(p object) { peer(p)["mode"] = "vless" }},
		{"netbird_dns_without_outbound", false, func(p object) { delete(resolver(p, "home"), "outbound") }},
		{"netbird_dns_with_address", false, func(p object) { resolver(p, "home")["address"] = "192.0.2.53" }},
		{"netbird_dns_with_port", false, func(p object) { resolver(p, "home")["port"] = 53 }},
		{"tls_without_port", false, func(p object) { delete(resolver(p, "resolver"), "port") }},
		{"ip_route_without_match", true, func(p object) {
			delete(p["network"].(object)["rules"].([]any)[0].(object), "match")
		}},
		{"https_204_without_port_or_expected", true, func(p object) {
			https := p["activation"].(object)["checks"].([]any)[0].(object)
			delete(https, "port")
			delete(https, "expected")
		}},
		{"tcp_banner", true, func(p object) { addBanner(p) }},
		{"tcp_banner_without_expected", false, func(p object) { delete(addBanner(p), "expected") }},
		{"unknown_plan_field", false, func(p object) { p["unknown"] = true }},
		{"unknown_netbird_field", false, func(p object) { peer(p)["unknown"] = true }},
		{"unknown_dns_field", false, func(p object) { resolver(p, "home")["unknown"] = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value := networkValue(t, normalized)
			tc.edit(value)
			check(t, marshal(t, value), tc.accept)
		})
	}
}
