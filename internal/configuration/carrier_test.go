package configuration

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/subscriptions"
)

func TestDirectNetBirdTimeoutRoundTripAndStrictEmergency(t *testing.T) {
	p := netbirdPlan()
	for _, seconds := range []int{0, 2, 8, 30, -1, 1, 31} {
		p.Graph.NetBird.DirectICETimeoutSeconds = seconds
		compiled, err := CompileNetworkPlan(context.Background(), p, defaultGraphResolver())
		if seconds != 0 && (seconds < 2 || seconds > 30) {
			if err == nil {
				t.Fatal("invalid direct timeout reached the engine")
			}
			continue
		}
		if err != nil {
			t.Fatal(seconds, err)
		}
		var envelope struct{ Outbounds []json.RawMessage }
		if json.Unmarshal(compiled.EngineConfig, &envelope) != nil {
			t.Fatal("invalid engine")
		}
		found := false
		for _, raw := range envelope.Outbounds {
			decoded, err := subscriptions.DecodeJSON(raw)
			if err != nil {
				t.Fatal(err)
			}
			node := decoded.(map[string]any)
			if node["type"] != "netbird" {
				continue
			}
			found = true
			if adaptiveIssuedNetBird(node) != nil {
				t.Fatal("issued settings could not be verified")
			}
			actual, exists := node["direct_ice_timeout_seconds"]
			if seconds == 0 && exists {
				t.Fatal("default wire changed")
			}
			if seconds != 0 {
				n, ok := adaptiveIssuedInt(actual)
				if !ok || n != int64(seconds) {
					t.Fatal("lost direct wait")
				}
			}
			for _, bad := range []any{json.Number("0"), json.Number("1"), json.Number("31"), "8", json.Number("8.5"), nil} {
				node["direct_ice_timeout_seconds"] = bad
				if adaptiveIssuedNetBird(node) == nil {
					t.Fatal("invalid issued timeout")
				}
			}
		}
		if !found {
			t.Fatal("no managed overlay")
		}
	}
	p.Graph.NetBird.DirectICETimeoutSeconds = 8
	p.Graph.NetBird.Mode = "vless"
	p.Graph.NetBird.Detour = "tunnel"
	if _, err := CompileNetworkPlan(context.Background(), p, defaultGraphResolver()); err == nil {
		t.Fatal("direct fallback option on emergency path")
	}
}

func TestCarrierDiffersFromVLESSUserDatagrams(t *testing.T) {
	g := graphBase()
	node := graphNode("vless")
	tls := map[string]any{"enabled": true, "server_name": "proxy.example.invalid", "alpn": []string{"h3", "h2"}}
	node["tls"] = tls
	node["transport"] = map[string]any{"type": "xhttp", "path": "/", "mode": "auto"}
	nodes := map[string]map[string]any{"http": graphNode("http"), "vless": node, "socks": graphNode("socks")}
	resolver := graphResolver(nodes)
	if _, err := CompileGraph(g, resolver); err == nil {
		t.Fatal("QUIC through TCP-only CONNECT")
	}
	g.Balancers["both"] = Balancer{Type: "selector", Members: []string{"socks", "entry"}, Default: "socks"}
	g.Chains["tunnel"] = Chain{[]string{"both", "exit"}}
	if _, err := CompileGraph(g, resolver); err == nil {
		t.Fatal("unsafe alternate entry")
	}
	g.Chains["tunnel"] = Chain{[]string{"socks", "exit"}}
	if _, err := CompileGraph(g, resolver); err != nil {
		t.Fatal("valid h3 over SOCKS5", err)
	}
	tls["alpn"] = []string{"h2", "h3"}
	g.Chains["tunnel"] = Chain{[]string{"both", "exit"}}
	got, err := CompileGraph(g, resolver)
	if err != nil || !got.Capabilities["tunnel"].UDP {
		t.Fatal("UDP inside h2 was incorrectly blocked", err)
	}
	nodes["socks"]["version"] = "4a"
	node["server"] = "2001:db8::1"
	if _, err := CompileGraph(g, resolver); err == nil {
		t.Fatal("IPv6 server behind IPv4-only alternative")
	}
}

func TestIPv4OnlyBranchesRejectExplicitIPv6DNSAndRoutes(t *testing.T) {
	g := graphBase()
	g.Balancers["mixed"] = Balancer{Type: "selector", Members: []string{"exit", "socks"}}
	g.NetBird = managedNetBird()
	socks := graphNode("socks")
	socks["version"] = "4a"
	graph, err := CompileGraph(g, graphResolver(map[string]map[string]any{"socks": socks, "http": graphNode("http"), "vless": graphNode("vless")}))
	if err != nil {
		t.Fatal(err)
	}
	for _, tag := range []string{"mixed", "home", "socks", "exit"} {
		blocked := tag != "exit"
		dns := DNSServer{Transport: "tcp", Address: "2001:db8::53", Port: 53, Outbound: tag}
		if _, err := emitDNSServer("resolver", dns, graph); (err != nil) != blocked {
			t.Fatal("wrong resolver family", tag, err)
		}
		rule := RouteRule{ID: "ipv6", Action: "route", Outbound: tag, IPPrefixes: []string{"2001:db8::/32"}, Networks: []string{"tcp"}}
		if _, err := emitRouteRule(rule, graph); (err != nil) != blocked {
			t.Fatal("wrong packet family", tag, err)
		}
		dns.Address = "192.0.2.53"
		if _, err := emitDNSServer("resolver", dns, graph); err != nil {
			t.Fatal("IPv4 unnecessarily blocked", err)
		}
	}
}
