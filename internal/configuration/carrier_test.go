package configuration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/subscriptions"
)

func TestNetBirdTimeoutPresenceAtPortableBoundaries(t *testing.T) {
	marshal := func(v any) []byte {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for _, mode := range []string{"direct", "vless"} {
		p := netbirdPlan()
		p.Graph.NetBird.Mode = mode
		if mode == "vless" {
			p.Graph.NetBird.Detour = "tunnel"
		}
		original := marshal(p.Graph.NetBird)
		if bytes.Contains(original, []byte("directIceTimeoutSeconds")) {
			t.Fatal("omitted direct timeout changed the default wire")
		}
		check := func(member string, seconds int, valid bool) {
			t.Helper()
			node := original
			if member != "" {
				node = bytes.Replace(original, []byte(`"mode":`), []byte(member+`,"mode":`), 1)
			}
			graph := bytes.Replace(marshal(p.Graph), original, node, 1)
			plan := bytes.Replace(marshal(p), original, node, 1)
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(plan, &fields); err != nil {
				t.Fatal("invalid fixture", err)
			}
			layer := Layer{ID: "base", Kind: "template", Revision: 1}
			for _, key := range []string{"schemaVersion", "graph", "network", "activation"} {
				layer.Changes = append(layer.Changes, Change{Path: "/" + key, Operation: "set", Value: fields[key]})
			}
			before := NetBirdNode{Tag: "unchanged", DirectICETimeoutSeconds: 15}
			decoded := before
			nodeErr := json.Unmarshal(node, &decoded)
			g, graphErr := DecodeGraph(graph)
			owned, planErr := DecodeNetworkPlan(plan)
			_, merged, mergeErr := MergeNetworkPlan(t.Context(), []Layer{layer})
			for path, err := range map[string]error{"node": nodeErr, "graph": graphErr, "plan": planErr, "merged": mergeErr} {
				if valid && err != nil || !valid && !errors.Is(err, ErrInvalid) {
					t.Fatalf("%s %s %q: unexpected admission %v", mode, path, member, err)
				}
			}
			if !valid {
				if decoded != before {
					t.Fatal("failed decode mutated the destination")
				}
				return
			}
			if decoded.DirectICETimeoutSeconds != seconds || !bytes.Equal(marshal(decoded), node) ||
				!bytes.Equal(marshal(g), graph) || !bytes.Equal(marshal(owned), plan) || !bytes.Equal(marshal(merged), plan) {
				t.Fatal("valid timeout changed canonical bytes", mode, member)
			}
		}
		check("", 0, true)
		for _, raw := range []string{"0", "-0", "null", `"8"`, "false", "[]", "{}", "-1", "1", "31", "8.0", "8.5", "8e0"} {
			check(`"directIceTimeoutSeconds":`+raw, 0, false)
		}
		for _, member := range []string{
			`"directICETimeoutSeconds":8`, `"direct_ice_timeout_seconds":8`, `"unrelatedField":8`,
			`"directIceTimeoutSeconds":0,"directIceTimeoutSeconds":8`,
			`"directIceTimeoutSeconds":8,"directIceTimeout\u0053econds":8`,
		} {
			check(member, 0, false)
		}
		check(`"directIceTimeoutSeconds":2`, 2, mode == "direct")
		check(`"directIceTimeoutSeconds":8`, 8, mode == "direct")
		check(`"directIceTimeoutSeconds":30`, 30, mode == "direct")
	}
}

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
	if _, err := CompileGraph(g, resolver); !errors.Is(err, ErrUnsupportedChain) || !errors.Is(err, ErrInvalid) {
		t.Fatal("QUIC through TCP-only CONNECT")
	}
	g.Balancers["both"] = Balancer{Type: "selector", Members: []string{"socks", "entry"}, Default: "socks"}
	g.Chains["tunnel"] = Chain{[]string{"both", "exit"}}
	if _, err := CompileGraph(g, resolver); !errors.Is(err, ErrUnsupportedChain) {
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
	if _, err := CompileGraph(g, resolver); !errors.Is(err, ErrUnsupportedChain) {
		t.Fatal("IPv6 server behind IPv4-only alternative")
	}
}

func TestIncompatibleChainIsDistinctFromMalformedOrUnavailableInput(t *testing.T) {
	g := graphBase()
	g.Chains["tunnel"] = Chain{[]string{"exit", "entry"}}
	udp := graphNode("vless")
	udp["network"] = "udp"
	resolve := graphResolver(map[string]map[string]any{"http": graphNode("http"), "vless": udp, "socks": graphNode("socks")})
	if compiled, err := CompileGraph(g, resolve); !errors.Is(err, ErrUnsupportedChain) || len(compiled.Outbounds) != 0 {
		t.Fatal("TCP CONNECT through UDP-only VLESS must not emit a partial chain", err)
	}
	if _, err := CompileGraph(g, nil); !errors.Is(err, ErrInvalid) || errors.Is(err, ErrUnsupportedChain) {
		t.Fatal("unavailable profiles should not disclose chain compatibility")
	}
	g.Chains["tunnel"] = Chain{[]string{"exit", "missing"}}
	if _, err := CompileGraph(g, resolve); !errors.Is(err, ErrInvalid) || errors.Is(err, ErrUnsupportedChain) {
		t.Fatal("unknown member is invalid input")
	}
	g = graphBase()
	g.NetBird = managedNetBird()
	g.NetBird.Mode, g.NetBird.Detour = "vless", "entry"
	if _, err := CompileGraph(g, defaultGraphResolver()); !errors.Is(err, ErrUnsupportedChain) {
		t.Fatal("non-VLESS NetBird emergency underlay", err)
	}
	g.NetBird = managedNetBird()
	g.Chains["tunnel"] = Chain{[]string{"entry", g.NetBird.Tag}}
	if _, err := CompileGraph(g, defaultGraphResolver()); !errors.Is(err, ErrUnsupportedChain) {
		t.Fatal("an implicit hop must not replace the overlay underlay", err)
	}
	g = graphBase()
	g.Balancers["probe"] = Balancer{Type: "urltest", Members: []string{"exit"}, URL: "https://health.example.invalid/204", IntervalSeconds: 30}
	if _, err := CompileGraph(g, resolve); !errors.Is(err, ErrUnsupportedChain) {
		t.Fatal("an HTTPS check needs a TCP-capable branch", err)
	}
}

func TestProbeAddressFamilyUsesEveryPossibleExit(t *testing.T) {
	for _, version := range []string{"4", "4a", "5", ""} {
		g := graphBase()
		socks := graphNode("socks")
		if version != "" {
			socks["version"] = version
		}
		g.NetBird = managedNetBird()
		g.Balancers["mixed"] = Balancer{Type: "selector", Members: []string{"exit", "socks"}, Default: "exit"}
		g.Balancers["bench"] = Balancer{Type: "urltest", Members: []string{"entry", "mixed"}, URL: "https://probe.example.invalid/", IntervalSeconds: 120}
		g.Chains["via-socks"] = Chain{DialOrder: []string{"socks", "exit"}}
		graph, err := CompileGraph(g, graphResolver(map[string]map[string]any{"socks": socks, "http": graphNode("http"), "vless": graphNode("vless")}))
		if err != nil {
			t.Fatal(err)
		}
		v4 := version == "4" || version == "4a"
		for tag, blocked := range map[string]bool{"home": true, "socks": v4, "mixed": v4, "bench": v4, "via-socks": false, "direct": false} {
			for _, target := range []OutboundCheck{
				{Method: "tcp", Target: "[2001:db8::5]:443"},
				{Method: "ssh_banner", Target: "[::ffff:192.0.2.5]:22"},
				{Method: "tls", Target: "https://[2001:db8::5]:8443/"},
				{Method: "https_204", Target: "https://[2001:db8::5]/probe"},
			} {
				s := networkBase()
				s.RouteChecks = []OutboundCheckPlan{{Outbound: tag, Required: true, Checks: []OutboundCheck{target}}}
				_, err := CompileNetwork(graph, s)
				issued, encodeErr := json.Marshal(map[string]any{"outbounds": graph.Outbounds, "route_checks": s.RouteChecks})
				if encodeErr != nil || (err != nil) != blocked || (ValidateIssuedCheckPlans(issued) != nil) != blocked {
					t.Fatal("unexpected IPv6 probe decision", version, tag, target.Method, err, encodeErr)
				}
			}
			s := networkBase()
			s.RouteChecks = []OutboundCheckPlan{{Outbound: tag, Checks: []OutboundCheck{
				{Method: "tcp", Target: "192.0.2.5:443"},
				{Method: "https_exit_ip", Target: "https://probe.example.invalid/log/2001:db8::1?q=::2", ExpectedIP: "2001:db8::9"},
			}}}
			if raw, err := CompileNetwork(graph, s); err != nil || ValidateIssuedCheckPlans(raw) != nil {
				t.Fatal("IPv4 and domain probes remain valid", version, tag, err)
			}
		}
	}
}

func TestOptionalProfileRejectsIPv6EvenWithAlternativeChecks(t *testing.T) {
	socks := graphNode("socks")
	socks["version"] = "4"
	graph, err := CompileGraph(graphBase(), graphResolver(map[string]map[string]any{"socks": socks, "http": graphNode("http"), "vless": graphNode("vless")}))
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"any", "quorum", "gate"} {
		profile := v2Profile(OutboundCheck{Method: "tcp", Target: "192.0.2.1:443"}, OutboundCheck{Method: "https_204", Target: "https://probe.example.invalid/"})
		switch mode {
		case "any":
			profile.Stages = []OutboundCheckExpr{{Any: profile.Stages}}
		case "quorum":
			profile.Stages = []OutboundCheckExpr{{Quorum: &OutboundCheckQuorum{K: 1, Of: profile.Stages}}}
		case "gate":
			profile.Leaves[1].Check.Method = "tls"
			profile.Stages = profile.Stages[:1]
			profile.Gates = []string{"check-1"}
		}
		s := networkBase()
		s.RouteChecks = []OutboundCheckPlan{{Outbound: "socks", Required: false, Profile: profile}}
		raw, err := CompileNetwork(graph, s)
		if err != nil || ValidateIssuedCheckPlans(raw) != nil {
			t.Fatal("valid optional profile", mode, err)
		}
		profile.Leaves[1].Check.Target = "https://[2001:db8::1]/"
		forged := bytes.Replace(raw, []byte("https://probe.example.invalid/"), []byte(profile.Leaves[1].Check.Target), 1)
		if _, err = CompileNetwork(graph, s); err == nil || ValidateIssuedCheckPlans(forged) == nil {
			t.Fatal("impossible optional check was accepted", mode)
		}
	}
}

func TestAdaptiveProbeFamilyCheckedBeforeAndAfterIssue(t *testing.T) {
	plan, profiles := adaptiveCompilerFixture(t, 1, "NON_RU")
	plan.Graph.NetBird = managedNetBird()
	plan.Network.RouteChecks = append(plan.Network.RouteChecks, OutboundCheckPlan{Outbound: "home", Checks: []OutboundCheck{{Method: "ssh_banner", Target: "192.0.2.7:22"}}})
	resolve := adaptiveCompilerResolver(profiles)
	compiled, err := CompileNetworkPlan(t.Context(), plan, resolve)
	if err != nil || ValidateAdaptiveIssuedEngine(compiled.EngineConfig) != nil || ValidateIssuedCheckPlans(compiled.EngineConfig) != nil {
		t.Fatal("valid adaptive and overlay checks", err)
	}
	plan.Network.RouteChecks[1].Checks[0].Target = "[2001:db8::7]:22"
	forged := bytes.Replace(compiled.EngineConfig, []byte("192.0.2.7:22"), []byte("[2001:db8::7]:22"), 1)
	if _, err = CompileNetworkPlan(t.Context(), plan, resolve); err == nil || ValidateAdaptiveIssuedEngine(forged) == nil || ValidateIssuedCheckPlans(forged) == nil {
		t.Fatal("adaptive publication bypassed the overlay address family")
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
