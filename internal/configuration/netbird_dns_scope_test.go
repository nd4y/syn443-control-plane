package configuration

import (
	"context"
	"encoding/json"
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
