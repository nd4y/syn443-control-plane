package configuration

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestManagedMeshNamesRequirePrivateDNSBeforeFirstPublicMatch(t *testing.T) {
	const zone = "home.example.invalid"
	const host = "nas.home.example.invalid"
	exact := HostMatch{Domains: []string{host}}
	suffix := HostMatch{DomainSuffixes: []string{zone}}
	names := func(server string, m HostMatch, types ...string) DNSRule {
		return DNSRule{ID: "selected", HostMatch: m, Server: server, QueryTypes: types}
	}
	untrusted := func(m HostMatch, types ...string) DNSRule {
		return DNSRule{ID: "public", HostMatch: m, Server: "system", QueryTypes: types}
	}
	route := func(m HostMatch) RouteRule {
		return RouteRule{ID: "private-service", HostMatch: m, Action: "route", Outbound: "home", Networks: []string{"tcp"}, Ports: []PortRange{{First: 443, Last: 443}}}
	}
	covered := names("home-dns", suffix)
	for _, mode := range []string{"direct", "vless"} {
		for _, tc := range []struct {
			name     string
			target   HostMatch
			rules    []DNSRule
			fallback string
			ok       bool
		}{
			{"suffix protects apex and child", HostMatch{Domains: []string{zone, host}}, []DNSRule{covered}, "system", true},
			{"no namespace", exact, nil, "system", false},
			{"only A", exact, []DNSRule{names("home-dns", suffix, "A")}, "system", false},
			{"narrow before private default", exact, []DNSRule{names("home-dns", suffix, "A")}, "home-dns", true},
			{"public earlier suffix", exact, []DNSRule{untrusted(HostMatch{DomainSuffixes: []string{"example.invalid"}}), covered}, "system", false},
			{"single shadowed query", suffix, []DNSRule{untrusted(exact, "HTTPS"), covered}, "home-dns", false},
			{"query-only public rule", suffix, []DNSRule{untrusted(HostMatch{}, "TXT"), covered}, "system", false},
			{"child before public", exact, []DNSRule{covered, untrusted(exact)}, "system", true},
			{"child cannot cover whole zone", suffix, []DNSRule{names("home-dns", exact)}, "system", false},
			{"label boundary", exact, []DNSRule{untrusted(HostMatch{DomainSuffixes: []string{"otherhome.example.invalid"}}), covered}, "system", true},
			{"leading dot excludes apex", HostMatch{Domains: []string{zone}}, []DNSRule{names("home-dns", HostMatch{DomainSuffixes: []string{"." + zone}})}, "system", false},
			{"leading dot child", exact, []DNSRule{names("home-dns", HostMatch{DomainSuffixes: []string{"." + zone}})}, "system", true},
			{"keyword overlap", exact, []DNSRule{untrusted(HostMatch{DomainKeywords: []string{"nas"}}), covered}, "system", false},
			{"expression overlap", suffix, []DNSRule{untrusted(HostMatch{DomainRegex: []string{"^nas[.]"}}), covered}, "system", false},
			{"matching expression", HostMatch{DomainRegex: []string{"^nas[.]"}}, []DNSRule{names("home-dns", HostMatch{DomainRegex: []string{"^nas[.]"}})}, "system", true},
			{"numeric resolver behind peer", exact, nil, "private-ip", true},
			{"public resolver", exact, nil, "external-ip", false},
		} {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				plan := netbirdPlan()
				if mode == "vless" {
					plan.Graph.NetBird.Mode = "vless"
					plan.Graph.NetBird.Detour = "tunnel"
				}
				plan.Network.Rules = append(plan.Network.Rules, route(tc.target))
				plan.Network.DNSRules = tc.rules
				plan.Network.DNSFinal = tc.fallback
				plan.Network.DNSServers["private-ip"] = DNSServer{Transport: "udp", Address: "192.0.2.53", Port: 53, Outbound: "home"}
				plan.Network.DNSServers["external-ip"] = DNSServer{Transport: "udp", Address: "192.0.2.54", Port: 53, Outbound: "direct"}
				result, err := CompileNetworkPlan(context.Background(), plan, defaultGraphResolver())
				if (err == nil) != tc.ok || (len(result.EngineConfig) > 0) != tc.ok {
					t.Fatal("unexpected DNS coverage outcome", err)
				}
			})
		}
	}
}

func TestMeshDNSRejectsHiddenSystemBootstrapAndShadowedDNSOnlyZone(t *testing.T) {
	p := netbirdPlan()
	if _, err := CompileNetworkPlan(context.Background(), p, defaultGraphResolver()); err != nil {
		t.Fatal(err)
	}
	// A numeric DNS endpoint routed through the peer also owns its explicit zone.
	numeric := netbirdPlan()
	numeric.Network.DNSServers["home-dns"] = DNSServer{Transport: "udp", Address: "192.0.2.53", Port: 53, Outbound: "home"}
	if _, err := CompileNetworkPlan(context.Background(), numeric, defaultGraphResolver()); err != nil {
		t.Fatal(err)
	}
	numeric.Network.DNSRules[0].QueryTypes = []string{"A"}
	if _, err := CompileNetworkPlan(context.Background(), numeric, defaultGraphResolver()); err == nil {
		t.Fatal("other record types could use the public resolver")
	}
	// This plan uses an IP route and assigns its private zone only in DNS.
	p.Network.DNSRules = append([]DNSRule{{ID: "earlier", HostMatch: HostMatch{Domains: []string{"nas.home.example.invalid"}}, Server: "system"}}, p.Network.DNSRules...)
	if _, err := CompileNetworkPlan(context.Background(), p, defaultGraphResolver()); err == nil {
		t.Fatal("public exception in mesh DNS zone")
	}
	p = netbirdPlan()
	p.Network.DNSServers["bootstrap"] = DNSServer{Transport: "tls", Address: "resolver.home.example.invalid", Port: 853, Outbound: "home"}
	if _, err := CompileNetworkPlan(context.Background(), p, defaultGraphResolver()); err == nil {
		t.Fatal("private resolver bootstrapped via system DNS")
	}
}

func TestAdaptiveIssuedMeshRouteCannotLoseItsDNSBoundary(t *testing.T) {
	plan, profiles := adaptiveCompilerFixture(t, 1, "NON_RU")
	plan.Graph.NetBird = managedNetBird()
	plan.Network.DNSServers = map[string]DNSServer{"mesh-dns": {Transport: "netbird", Outbound: "home"}}
	plan.Network.DNSFinal = "system"
	plan.Network.DNSRules = []DNSRule{{ID: "zone", HostMatch: HostMatch{DomainSuffixes: []string{"home.example.invalid"}}, Server: "mesh-dns"}}
	plan.Network.Rules = []RouteRule{{ID: "home-rule", HostMatch: HostMatch{Domains: []string{"nas.home.example.invalid"}}, Action: "route", Outbound: "home"}}
	result, err := CompileNetworkPlan(context.Background(), plan, adaptiveCompilerResolver(profiles))
	if err != nil || ValidateAdaptiveIssuedEngine(result.EngineConfig) != nil {
		t.Fatal("valid mesh DNS route", err)
	}
	var wire map[string]any
	if err := json.Unmarshal(result.EngineConfig, &wire); err != nil {
		t.Fatal(err)
	}
	dns := wire["dns"].(map[string]any)
	dns["rules"].([]any)[0].(map[string]any)["server"] = "syn443_dns_system"
	if ValidateAdaptiveIssuedEngine(adaptiveIssuedMarshal(t, wire)) == nil {
		t.Fatal("public fallback in issued policy")
	}
}

func TestMeshDNSFollowsNestedSelectorsAndAliasButNotTransit(t *testing.T) {
	for _, tag := range []string{"alias", "pool", "choose", "exit"} {
		plan := netbirdPlan()
		plan.Graph.Chains["alias"] = Chain{DialOrder: []string{"home"}}
		plan.Graph.Balancers["pool"] = Balancer{Type: "selector", Members: []string{"exit", "alias"}, Default: "exit"}
		plan.Graph.Balancers["choose"] = Balancer{Type: "urltest", Members: []string{"pool", "socks"}, URL: "https://health.example.invalid/check", IntervalSeconds: 60}
		plan.Network.Rules = append(plan.Network.Rules, RouteRule{ID: "test-name", HostMatch: HostMatch{Domains: []string{"nas.home.example.invalid"}}, Action: "route", Networks: []string{"tcp"}, Outbound: tag})
		if _, err := CompileNetworkPlan(context.Background(), plan, defaultGraphResolver()); err != nil {
			t.Fatal("explicit mesh resolver", tag, err)
		}
		plan.Network.DNSRules = nil
		_, err := CompileNetworkPlan(context.Background(), plan, defaultGraphResolver())
		if (err == nil) != (tag == "exit") {
			t.Fatal("lost nested mesh selector or overblocked independent exit", tag, err)
		}
	}
}

func TestMeshDNSNumericResolverSelectorCoverage(t *testing.T) {
	for _, tc := range []struct {
		name, detour, final string
		types               []string
		exception           string
		valid               bool
	}{
		{"alias_all_types", "alias", "system", nil, "", true},
		{"alias_A_only", "alias", "system", []string{"A"}, "", false},
		{"alias_A_private_final", "alias", "private", []string{"A"}, "", true},
		{"nested_all_mesh", "nested", "system", nil, "", true},
		{"nested_A_AAAA_only", "nested", "system", []string{"A", "AAAA"}, "", false},
		{"nested_private_final", "nested", "home-dns", []string{"A"}, "", true},
		{"nested_public_HTTPS_first", "nested", "home-dns", nil, "early", false},
		{"alias_system_bootstrap", "alias", "system", nil, "bootstrap", false},
		{"mixed_direct_mesh_default", "mixed", "system", nil, "", false},
		{"nested_mixed_exit_default", "outer", "system", nil, "", false},
		{"mixed_A_private_final", "mixed", "private", []string{"A"}, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The only declaration of the private name is in DNS. The IP rule
			// cannot make the coverage check pass by protecting the zone itself.
			plan := netbirdPlan()
			plan.Network.Rules[0].IPPrefixes = []string{"192.0.2.53/32"}
			plan.Graph.Chains["alias"] = Chain{DialOrder: []string{"home"}}
			plan.Graph.Balancers["nested"] = Balancer{Type: "selector", Members: []string{"alias", "home"}, Default: "alias"}
			plan.Graph.Balancers["mixed"] = Balancer{Type: "selector", Members: []string{"nested", "direct"}, Default: "nested"}
			plan.Graph.Balancers["outer"] = Balancer{Type: "selector", Members: []string{"exit", "nested"}, Default: "exit"}
			server := DNSServer{Transport: "udp", Address: "192.0.2.53", Port: 53, Outbound: "exit"}
			plan.Network.DNSServers["home-dns"] = server
			plan.Network.DNSServers["private"] = DNSServer{Transport: "netbird", Outbound: "home"}
			plan.Network.DNSFinal = tc.final
			plan.Network.DNSRules[0].QueryTypes = tc.types
			switch tc.exception {
			case "early":
				earlier := DNSRule{ID: "earlier", HostMatch: HostMatch{Domains: []string{"nas.home.example.invalid"}}, QueryTypes: []string{"HTTPS"}, Server: "system"}
				plan.Network.DNSRules = append([]DNSRule{earlier}, plan.Network.DNSRules...)
			case "bootstrap":
				plan.Network.DNSServers["bootstrap"] = DNSServer{Transport: "tls", Address: "resolver.home.example.invalid", Port: 853, Outbound: "direct"}
			}

			// Hold every other byte of the issued DNS document constant. With an
			// independent exit the synthetic DNS zone is not a mesh declaration.
			resolve := defaultGraphResolver()
			control, err := CompileNetworkPlan(t.Context(), plan, resolve)
			var wire map[string]json.RawMessage
			independent := []byte(`"detour":"exit"`)
			if err != nil || json.Unmarshal(control.EngineConfig, &wire) != nil || ValidateStaticMeshDNS(wire) != nil || bytes.Count(wire["dns"], independent) != 1 {
				t.Fatal("independent DNS control failed", err)
			}
			server.Outbound = tc.detour
			plan.Network.DNSServers["home-dns"] = server
			wire["dns"] = bytes.Replace(wire["dns"], independent, []byte(`"detour":"`+tc.detour+`"`), 1)

			// Require both inputs to reach the scope validator. A malformed graph,
			// unsupported transport or invalid DNS selector is not a negative proof.
			graph, err := CompileGraph(plan.Graph, resolve)
			if err != nil {
				t.Fatal("invalid source graph", err)
			}
			if _, err := emitDNSServer("home-dns", server, graph); err != nil {
				t.Fatal("invalid source resolver path", err)
			}
			issued, err := staticMeshDNSGraph(wire["outbounds"])
			decoded := NetworkSettings{DNSServers: map[string]DNSServer{}}
			if err != nil || adaptiveIssuedRoute(wire["route"], issued, &decoded) != nil || adaptiveIssuedDNS(wire["dns"], issued, &decoded) != nil ||
				decoded.DNSServers["home-dns"].Outbound != tc.detour {
				t.Fatal("issued resolver path did not round-trip", err)
			}
			var want error
			if !tc.valid {
				want = ErrInvalid
			}
			if validateMeshDNS(graph, plan.Network) != want || validateMeshDNS(issued, decoded) != want {
				t.Fatal("source or issued mesh DNS scope differs from expected coverage")
			}
			compiled, err := CompileNetworkPlan(t.Context(), plan, resolve)
			if err != want || ValidateStaticMeshDNS(wire) != want {
				t.Fatal("unexpected compilation or issue outcome", err)
			}
			if !tc.valid {
				if len(compiled.EngineConfig) != 0 {
					t.Fatal("rejected DNS path left a partial policy")
				}
				return
			}
			var actual map[string]json.RawMessage
			if json.Unmarshal(compiled.EngineConfig, &actual) != nil || !bytes.Equal(actual["dns"], wire["dns"]) || ValidateStaticMeshDNS(actual) != nil {
				t.Fatal("compiler changed the approved resolver, order or query types")
			}
		})
	}
}

func TestAdaptiveIssuedMeshDNSNumericSelector(t *testing.T) {
	plan, profiles := adaptiveCompilerFixture(t, 1, "NON_RU")
	plan.Graph.NetBird = managedNetBird()
	plan.Graph.Chains["alias"] = Chain{DialOrder: []string{"home"}}
	plan.Graph.Balancers["nested"] = Balancer{Type: "selector", Members: []string{"alias", "home"}, Default: "alias"}
	plan.Graph.Balancers["mixed"] = Balancer{Type: "selector", Members: []string{"nested", "direct"}, Default: "nested"}
	// The explicit mesh route requires a proof that every alternative of
	// the DNS path stays private, independent of the current selection.
	match := HostMatch{Domains: []string{"nas.home.example.invalid"}}
	plan.Network.Rules = []RouteRule{{ID: "name", HostMatch: match, Action: "route", Outbound: "home"}}
	server := DNSServer{Transport: "udp", Address: "192.0.2.53", Port: 53, Outbound: "nested"}
	plan.Network.DNSServers = map[string]DNSServer{"resolver": server}
	plan.Network.DNSRules = []DNSRule{{ID: "peer", HostMatch: match, Server: "resolver"}}
	resolve := adaptiveCompilerResolver(profiles)
	compiled, err := CompileNetworkPlan(t.Context(), plan, resolve)
	private := []byte(`"detour":"nested"`)
	if err != nil || bytes.Count(compiled.EngineConfig, private) != 1 || ValidateAdaptiveIssuedEngine(compiled.EngineConfig) != nil {
		t.Fatal("all-mesh selector did not protect the requested name", err)
	}
	var doc struct {
		Outbounds []json.RawMessage `json:"outbounds"`
	}
	if json.Unmarshal(compiled.EngineConfig, &doc) != nil || len(doc.Outbounds) == 0 {
		t.Fatal("missing adaptive graph")
	}
	graph := CompiledGraph{Outbounds: doc.Outbounds}
	if validateMeshDNS(graph, plan.Network) != nil {
		t.Fatal("all-mesh control failed the scope check")
	}
	server.Outbound = "mixed"
	plan.Network.DNSServers["resolver"] = server
	if validateMeshDNS(graph, plan.Network) != ErrInvalid {
		t.Fatal("scope check accepted the direct alternative")
	}
	rejected, err := CompileNetworkPlan(t.Context(), plan, resolve)
	altered := bytes.Replace(compiled.EngineConfig, private, []byte(`"detour":"mixed"`), 1)
	if err != ErrInvalid || len(rejected.EngineConfig) != 0 || ValidateAdaptiveIssuedEngine(altered) != ErrInvalid {
		t.Fatal("a mixed DNS selector could use an independent exit", err)
	}
}

func TestStaticMeshDNSResolverPaths(t *testing.T) {
	// All rows use the same graph. A proxy after the peer supplies a new
	// exit, while a legacy direct wrapper inherits the prefix's limits.
	const outbounds = `[
		{"type":"netbird","tag":"mesh"},
		{"type":"direct","tag":"direct"},
		{"type":"selector","tag":"alias","outbounds":["mesh"],"default":"mesh"},
		{"type":"selector","tag":"mixed","outbounds":["alias","direct"],"default":"direct"},
		{"type":"direct","tag":"wrapped","detour":"mesh"},
		{"type":"direct","tag":"wrapped-mixed","detour":"mixed"},
		{"type":"selector","tag":"outer","outbounds":["alias","wrapped"],"default":"alias"},
		{"type":"urltest","tag":"pool","outbounds":["outer","mesh"],"url":"https://health.example.invalid/"},
		{"type":"http","tag":"proxy","detour":"mesh","server":"192.0.2.3","server_port":8080},
		{"type":"direct","tag":"via-proxy","detour":"proxy"}
	]`
	graph, err := staticMeshDNSGraph([]byte(outbounds))
	if err != nil {
		t.Fatal(err)
	}
	host := HostMatch{Domains: []string{"files.home.example.invalid"}}
	for _, tc := range []struct {
		name, route, resolver     string
		wantIPv4Only, wantUDP, ok bool
	}{
		{"physical", "direct", "", false, true, true},
		{"wrapped_public", "wrapped", "", true, true, false},
		{"wrapped_private", "wrapped", "alias", true, true, true},
		{"wrapped_mixed_public", "wrapped-mixed", "", true, true, false},
		{"wrapped_mixed_private", "wrapped-mixed", "mesh", true, true, true},
		{"outer_public", "outer", "", true, true, false},
		{"pool_public", "pool", "", true, true, false},
		{"pool_private", "pool", "alias", true, true, true},
		{"separate_exit", "via-proxy", "", false, false, true},
		{"wrapped_dns_only", "direct", "wrapped", false, true, false},
		{"nested_dns_only", "direct", "outer", false, true, false},
		{"pool_dns_only", "direct", "pool", false, true, false},
		{"mixed_dns_only", "direct", "wrapped-mixed", false, true, false},
		{"separate_dns_only", "direct", "via-proxy", false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := graph.Capabilities[tc.route]
			if !path.TCP || path.UDP != tc.wantUDP || path.IPv4Only != tc.wantIPv4Only {
				t.Fatal("incorrect effective transport", path)
			}
			settings := NetworkSettings{
				Rules:    []RouteRule{{ID: "files", Action: "route", HostMatch: host, Outbound: tc.route, Networks: []string{"tcp"}}},
				DNSFinal: "system",
			}
			if tc.resolver != "" {
				server := DNSServer{Transport: "tcp", Address: "192.0.2.53", Port: 53, Outbound: tc.resolver}
				if _, err := emitDNSServer("resolver", server, graph); err != nil {
					t.Fatal("invalid transport in test", err)
				}
				settings.DNSServers = map[string]DNSServer{"resolver": server}
				settings.DNSRules = []DNSRule{{ID: "files", Server: "resolver", HostMatch: host}}
			}
			var want error
			if !tc.ok {
				want = ErrInvalid
			}
			if err := validateMeshDNS(graph, settings); err != want {
				t.Fatal("unexpected mesh DNS scope", err)
			}
		})
	}
}

func TestStaticMeshDNSGroupAndTagBounds(t *testing.T) {
	// URLTest's native options have no selector default. Legacy selectors
	// can omit their default or specify an empty string.
	for _, tc := range []struct {
		name, extra string
		ok          bool
	}{
		{"urltest", `{"type":"urltest","tag":"group","outbounds":["mesh","direct"]}`, true},
		{"urltest_duplicate", `{"type":"urltest","tag":"group","outbounds":["mesh","mesh"]}`, false},
		{"urltest_default", `{"type":"urltest","tag":"group","outbounds":["mesh"],"default":"mesh"}`, false},
		{"selector_empty_default", `{"type":"selector","tag":"group","outbounds":["mesh"],"default":""}`, true},
		{"selector_null_default", `{"type":"selector","tag":"group","outbounds":["mesh"],"default":null}`, false},
		{"selector_detour", `{"type":"selector","tag":"group","outbounds":["mesh"],"detour":"direct"}`, false},
		{"direct_non_text_detour", `{"type":"direct","tag":"extra","detour":42}`, false},
		{"max_tag_bytes", `{"type":"direct","tag":"` + strings.Repeat("x", 256) + `"}`, true},
		{"excess_tag_bytes", `{"type":"direct","tag":"` + strings.Repeat("x", 255) + `\u00e9"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(`[{"type":"netbird","tag":"mesh"},{"type":"direct","tag":"direct"},` + tc.extra + `]`)
			graph, err := staticMeshDNSGraph(raw)
			if tc.ok {
				if err != nil || len(graph.Capabilities) != 3 {
					t.Fatal("valid static group rejected", err)
				}
			} else if err != ErrInvalid || len(graph.Outbounds) != 0 || len(graph.Capabilities) != 0 {
				t.Fatal("ambiguous static group returned a usable graph", err)
			}
		})
	}
}
