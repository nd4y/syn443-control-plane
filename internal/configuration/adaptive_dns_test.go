package configuration

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/subscriptions"
)

func TestAdaptiveDNSRejectsManagedBootstrapAcrossRoutesAndIssue(t *testing.T) {
	plan, profiles := adaptiveCompilerFixture(t, 1, "NON_RU")
	ref := graphRef("vless")
	profiles[ref] = subscriptions.Profile{ID: ref.ProfileID, Kind: "vless", Outbound: adaptiveIssuedMarshal(t, graphNode("vless"))}
	plan.Graph.Profiles["exit"] = ref
	plan.Graph.Chains["behind"] = Chain{DialOrder: []string{"adaptive-foreign", "exit"}}
	plan.Graph.Chains["alias"] = Chain{DialOrder: []string{"behind"}}
	plan.Graph.Balancers["safe"] = Balancer{Type: "selector", Members: []string{"direct", "exit"}, Default: "exit"}
	plan.Graph.Balancers["mixed"] = Balancer{Type: "selector", Members: []string{"direct", "alias"}, Default: "direct"}
	plan.Graph.Balancers["outer"] = Balancer{Type: "selector", Members: []string{"safe", "mixed"}, Default: "safe"}
	resolve := adaptiveCompilerResolver(profiles)
	for _, tc := range []struct {
		name, target string
		server       DNSServer
	}{
		{"selected_https", "secure", DNSServer{Transport: "https", Address: "192.0.2.2", Port: 443, ServerName: "resolver.example.invalid", Path: "/dns-query"}},
		{"unused_named_tcp", "system", DNSServer{Transport: "tcp", Address: "dns.example.invalid", Port: 53}},
		// VLESS carries UDP over its TCP prefix. Even when the transport
		// itself is compatible, the adaptive prefix cannot serve bootstrap.
		{"selected_udp", "secure", DNSServer{Transport: "udp", Address: "192.0.2.53", Port: 53}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := tc.server
			server.Outbound = "safe"
			plan.Network.DNSFinal = tc.target
			plan.Network.DNSServers = map[string]DNSServer{"secure": server}
			baseline, err := CompileNetworkPlan(t.Context(), plan, resolve)
			independent := []byte(`"detour":"safe"`)
			if err != nil || bytes.Count(baseline.EngineConfig, independent) != 1 ||
				ValidateAdaptiveIssuedEngine(baseline.EngineConfig) != nil || ValidateIssuedCheckPlans(baseline.EngineConfig) != nil {
				t.Fatal("independent resolver lost its selected path", err)
			}
			for _, tag := range []string{"adaptive-foreign", "behind", "alias", "mixed", "outer"} {
				t.Run(tag, func(t *testing.T) {
					server.Outbound = tag
					plan.Network.DNSServers["secure"] = server
					compiled, err := CompileNetworkPlan(t.Context(), plan, resolve)
					if err != ErrInvalid || len(compiled.EngineConfig) != 0 {
						t.Fatal("compiler accepted or rewrote an adaptive DNS dependency", err)
					}
					// Change only the resolver in a known-good document. An
					// independently prepared policy must fail before signing too.
					forged := bytes.Replace(baseline.EngineConfig, independent, []byte(`"detour":"`+tag+`"`), 1)
					if ValidateAdaptiveIssuedEngine(forged) != ErrInvalid || ValidateIssuedCheckPlans(forged) != ErrInvalid {
						t.Fatal("issuer accepted a DNS dependency on an adaptive route")
					}
				})
			}
		})
	}
}

func TestAdaptiveDNSChecksSeparateXHTTPDownload(t *testing.T) {
	// Check the emitted graph directly. The portable subscription parser
	// has a narrower XHTTP field set and cannot supply a download object.
	for _, tc := range []struct {
		name, upload, download string
		blocked                bool
	}{
		{"independent", "direct", "static", false},
		{"download_only", "direct", "bridge", true},
		{"upload_only", "bridge", "static", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			graph := CompiledGraph{
				Outbounds: []json.RawMessage{
					json.RawMessage(`{"type":"direct","tag":"direct"}`),
					json.RawMessage(`{"type":"syn443-adaptive","tag":"adaptive-foreign","group":"foreign"}`),
					json.RawMessage(`{"type":"http","tag":"static","server":"192.0.2.11","server_port":80}`),
					json.RawMessage(`{"type":"selector","tag":"bridge","outbounds":["static","adaptive-foreign"],"default":"static"}`),
					json.RawMessage(`{"type":"vless","tag":"split","server":"192.0.2.12","server_port":443,"uuid":"00000000-0000-4000-8000-000000000001","detour":"` + tc.upload + `","transport":{"type":"xhttp","mode":"packet-up","download":{"server":"192.0.2.13","server_port":443,"detour":"` + tc.download + `"}}}`),
				},
				Capabilities: map[string]GraphCapability{"split": {TCP: true}},
			}
			if ValidateOutboundDepth(adaptiveIssuedMarshal(t, graph.Outbounds)) != nil {
				t.Fatal("invalid fixture dependency graph")
			}
			server := DNSServer{Transport: "tcp", Address: "192.0.2.53", Port: 53, Outbound: "split"}
			_, compile := emitDNSServer("resolver", server, graph)
			wire := []byte(`{"servers":[{"type":"local","tag":"syn443_dns_system"},{"type":"tcp","tag":"resolver","server":"192.0.2.53","server_port":53,"detour":"split"}],"rules":[],"strategy":"prefer_ipv4","final":"resolver"}`)
			issued := adaptiveIssuedDNS(wire, graph, &NetworkSettings{DNSServers: map[string]DNSServer{}})
			var want error
			if tc.blocked {
				want = ErrInvalid
			}
			if compile != want || issued != want {
				t.Fatal("DNS did not check both XHTTP paths", compile, issued)
			}
		})
	}
}
