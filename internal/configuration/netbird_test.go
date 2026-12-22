package configuration

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/subscriptions"
)

func managedNetBird() *NetBirdNode {
	return &NetBirdNode{Tag: "home", OverlayID: "personal", ResourceID: "overlay-cloud", NetworkID: "network-a", IdentityEpoch: 1, ManagementURL: "https://overlay.example.invalid", Hostname: "test-device", Mode: "direct"}
}

func TestNetBirdRestrictedDetourPortablePresence(t *testing.T) {
	for _, mode := range []string{"direct", "vless"} {
		g := netbirdPlan().Graph
		g.NetBird.Mode = mode
		if mode == "vless" {
			g.NetBird.Detour = "exit"
		}
		before := adaptiveIssuedMarshal(t, g)
		if bytes.Contains(before, []byte("restrictedDetour")) {
			t.Fatal("legacy wire changed")
		}
		legacy, err := CompileGraph(g, defaultGraphResolver())
		if err != nil || slices.Contains(legacy.RequiredEngineFeatures, "netbird.restricted.v1") ||
			graphOutbounds(t, legacy)["home"]["restricted_detour"] != nil {
			t.Fatal("legacy mode acquired a restricted underlay", mode, err)
		}
		for _, member := range []string{
			`"restrictedDetour":""`, `"restrictedDetour":null`, `"restrictedDetour":42`,
			`"restrictedDetour":"home"`, `"restrictedDetour":"direct"`, `"restrictedDetour":" "`,
			`"restrictedDetour":"exit","detour":null`, `"restrictedDetour":"exit","detour":""`,
			`"restrictedDetour":"exit","restrictedDetour":"exit"`, `"restrictedDetour":"exit"`,
		} {
			wire := bytes.Replace(before, []byte(`"mode":"`+mode+`"`), []byte(`"mode":"`+mode+`",`+member), 1)
			got, err := DecodeGraph(wire)
			valid := mode == "direct" && member == `"restrictedDetour":"exit"`
			if (err == nil) != valid || valid && (got.NetBird.RestrictedDetour != "exit" || !bytes.Equal(adaptiveIssuedMarshal(t, got), wire)) {
				t.Fatal("unexpected restricted underlay admission", mode, member, err)
			}
		}
	}
}

func TestNetBirdRestrictedDetourGraphChecksEveryAlternative(t *testing.T) {
	g := netbirdPlan().Graph
	g.NetBird.RestrictedDetour = "choose"
	g.Profiles["one"], g.Profiles["two"], g.Profiles["three"] = graphRef("vless"), graphRef("vless"), graphRef("vless")
	g.Chains["via"] = Chain{DialOrder: []string{"one", "two", "exit"}}
	g.Balancers["choose"] = Balancer{Type: "selector", Members: []string{"exit", "via"}}
	compiled, err := CompileGraph(g, defaultGraphResolver())
	if err != nil || compiled.Capabilities["home"].Hops != 4 {
		t.Fatal("longest alternative was not counted", err)
	}
	if _, err := CompileNetwork(compiled, networkBase()); err == nil {
		t.Fatal("restricted underlay compiled without detection")
	}
	g.Chains["via"] = Chain{DialOrder: []string{"one", "two", "three", "exit"}}
	if _, err := CompileGraph(g, defaultGraphResolver()); err == nil {
		t.Fatal("fifth hop admitted")
	}
	g.Chains["via"] = Chain{DialOrder: []string{"adaptive-foreign", "exit"}}
	groups := map[string]adaptiveGroupDeclaration{"foreign": {Tag: "adaptive-foreign", MaxHops: 1}}
	if _, err := compileGraphWithAdaptive(g, defaultGraphResolver(), groups); err != ErrUnsupportedChain {
		t.Fatal("terminal VLESS concealed an adaptive underlay", err)
	}
	delete(g.Chains, "via")
	for _, member := range []string{"home", "direct", "entry", "missing", "choose"} {
		g.Balancers["choose"] = Balancer{Type: "selector", Members: []string{"exit", member}}
		if _, err := CompileGraph(g, defaultGraphResolver()); err == nil {
			t.Fatal("invalid alternative admitted", member)
		}
	}
	g = Graph{Profiles: map[string]ProfileReference{"exit": graphRef("vless")}, NetBird: managedNetBird(), Final: "home"}
	g.NetBird.RestrictedDetour = "exit"
	udp := graphNode("vless")
	udp["network"] = "udp"
	if _, err := CompileGraph(g, graphResolver(map[string]map[string]any{"vless": udp})); err != ErrUnsupportedChain {
		t.Fatal("UDP-only underlay did not fail TCP check", err)
	}
	g.NetBird.Detour = "exit"
	for _, mode := range []string{"direct", "vless"} {
		g.NetBird.Mode = mode
		if _, err := CompileGraph(g, defaultGraphResolver()); err == nil {
			t.Fatal("Go caller mixed fixed and restricted underlays", mode)
		}
	}
}

func restrictedNetBirdFixture(t *testing.T) (NetworkPlan, map[ProfileReference]subscriptions.Profile) {
	t.Helper()
	plan, profiles := adaptiveCompilerFixture(t, 1, "NON_RU")
	plan.Graph.NetBird = managedNetBird()
	plan.Graph.NetBird.DirectICETimeoutSeconds = 8
	plan.Graph.NetBird.RestrictedDetour = "choose"
	plan.Graph.Profiles["exit"] = graphRef("vless")
	plan.Graph.Balancers["choose"] = Balancer{Type: "selector", Members: []string{"exit"}}
	plan.Network.DNSServers = map[string]DNSServer{"home-dns": {Transport: "netbird", Outbound: "home"}}
	profile, err := defaultGraphResolver()(graphRef("vless"))
	if err != nil {
		t.Fatal(err)
	}
	profiles[graphRef("vless")] = profile
	plan.Network.CellularDetection = &policy.CellularDetectionGrant{
		Control: policy.CellularProbeEndpoint{Address: "8.8.8.8", Hostname: "control.example.invalid", Port: 443, Path: "/probe"},
		Comparisons: []policy.CellularProbeEndpoint{
			{Address: "1.1.1.1", Hostname: "one.example.invalid", Port: 443, Path: "/probe"},
			{Address: "9.9.9.9", Hostname: "two.example.invalid", Port: 443, Path: "/probe"},
		},
	}
	return plan, profiles
}

func TestNetBirdRestrictedDetourBindsOnePeerAndRequiresDetection(t *testing.T) {
	plan, profiles := restrictedNetBirdFixture(t)
	unapproved := plan
	unapproved.Network.CellularDetection = nil
	if _, err := CompileNetworkPlan(t.Context(), unapproved, adaptiveCompilerResolver(profiles)); err == nil {
		t.Fatal("automatic underlay granted without cellular checks")
	}
	compiled, err := CompileNetworkPlan(t.Context(), plan, adaptiveCompilerResolver(profiles))
	if err != nil || ValidateAdaptiveIssuedEngine(compiled.EngineConfig) != nil {
		t.Fatal("authorized alternative rejected", err)
	}
	for _, feature := range []string{"netbird.direct", "netbird.vless", "netbird.restricted.v1"} {
		if !slices.Contains(compiled.RequiredEngineFeatures, feature) {
			t.Fatal("missing required engine feature", feature)
		}
	}
	decode := func() (map[string]any, map[string]map[string]any) {
		t.Helper()
		root := adaptiveIssuedDecode(t, compiled.EngineConfig)
		nodes := map[string]map[string]any{}
		peers := 0
		for _, v := range root["outbounds"].([]any) {
			node := v.(map[string]any)
			nodes[node["tag"].(string)] = node
			if node["type"] == "netbird" {
				peers++
			}
		}
		if peers != 1 || nodes["home"] == nil {
			t.Fatal("expected one overlay peer")
		}
		return root, nodes
	}
	root, nodes := decode()
	want := managedNetBird().outbound()
	want["direct_ice_timeout_seconds"], want["restricted_detour"] = 8, "choose"
	grant := adaptiveIssuedDecode(t, adaptiveIssuedMarshal(t, plan.Network.CellularDetection))
	if !adaptiveIssuedEqual(nodes["home"], want) || !reflect.DeepEqual(root["cellular_detection"], grant) {
		t.Fatal("restricted variant changed the peer, default transport or detection grant")
	}
	for _, name := range []string{"no-grant", "empty", "null", "fixed", "vless", "second-peer", "missing", "cycle", "mixed", "hidden-adaptive", "udp-only", "five-hops"} {
		t.Run(name, func(t *testing.T) {
			root, nodes := decode()
			peer, exit := nodes["home"], nodes["exit"]
			switch name {
			case "no-grant":
				delete(root, "cellular_detection")
			case "empty":
				peer["restricted_detour"] = ""
			case "null":
				peer["restricted_detour"] = nil
			case "fixed":
				peer["detour"] = "exit"
			case "vless":
				peer["connection_mode"], peer["detour"] = "vless", "exit"
				delete(peer, "direct_ice_timeout_seconds")
			case "second-peer":
				second := managedNetBird().outbound()
				second["tag"] = "clone"
				root["outbounds"] = append(root["outbounds"].([]any), second)
			case "missing":
				peer["restricted_detour"] = "missing"
			case "cycle":
				exit["detour"] = "home"
			case "mixed":
				nodes["choose"]["outbounds"] = []string{"exit", "direct"}
			case "hidden-adaptive":
				exit["detour"] = "adaptive-foreign"
			case "udp-only":
				exit["network"] = "udp"
			case "five-hops":
				for _, tag := range []string{"one", "two", "three"} {
					next := graphNode("vless")
					next["tag"], exit["detour"] = tag, tag
					root["outbounds"] = append(root["outbounds"].([]any), next)
					exit = next
				}
			}
			rejectAdaptiveIssued(t, adaptiveIssuedMarshal(t, root))
		})
	}
}

func TestNetBirdDirectReturnIPv4PortablePresenceAndRedaction(t *testing.T) {
	plan, _ := restrictedNetBirdFixture(t)
	peer := plan.Graph.NetBird
	original := adaptiveIssuedMarshal(t, plan)
	if bytes.Contains(original, []byte("directReturnIPv4")) {
		t.Fatal("a restricted detour alone must not authorize a direct probe")
	}
	peer.DirectReturnIPv4 = "8.8.4.4"
	raw := adaptiveIssuedMarshal(t, plan)
	decoded, err := DecodeNetworkPlan(raw)
	if err != nil || decoded.Graph.NetBird == nil || *decoded.Graph.NetBird != *peer ||
		!bytes.Equal(raw, adaptiveIssuedMarshal(t, decoded)) {
		t.Fatal("portable return probe did not survive a closed round trip")
	}
	for _, item := range []any{peer, plan.Graph, plan} {
		text := fmt.Sprintf("%v %+v %#v", item, item, item)
		if strings.Contains(text, peer.DirectReturnIPv4) || strings.Contains(text, peer.ManagementURL) {
			t.Fatal("diagnostics disclosed the management probe target")
		}
	}

	const field = `"directReturnIPv4":"8.8.4.4"`
	for i, invalid := range []string{
		`"directReturnIPv4":null`, `"directReturnIPv4":""`, `"directReturnIPv4":42`, `"directReturnIPv4":true`,
		`"directReturnIPv4":["8.8.4.4"]`, `"directReturnIPv4":{}`, `"directReturnIpv4":"8.8.4.4"`,
		`"direct_return_ipv4":"8.8.4.4"`, field + "," + field, field + `,"detour":null`,
		`"directReturnIPv4":"127.0.0.1"`, `"directReturnIPv4":"192.0.2.1"`, `"directReturnIPv4":"::ffff:8.8.4.4"`,
	} {
		replaced := bytes.Replace(raw, []byte(field), []byte(invalid), 1)
		if _, err := DecodeNetworkPlan(replaced); err != ErrInvalid {
			t.Fatal("invalid portable return target accepted", i)
		}
	}
	for i, change := range []func(*NetBirdNode){
		func(n *NetBirdNode) { n.RestrictedDetour = "" },
		func(n *NetBirdNode) { n.Mode, n.Detour, n.RestrictedDetour = "vless", "exit", "" },
		func(n *NetBirdNode) { n.Detour = "exit" },
		func(n *NetBirdNode) { n.IdentityEpoch = 0 },
		func(n *NetBirdNode) { n.ManagementURL = "https://8.8.4.4" },
		func(n *NetBirdNode) { n.ManagementURL += ":8443" },
		func(n *NetBirdNode) { n.ManagementURL += ":443" },
		func(n *NetBirdNode) { n.DirectReturnIPv4 = netip.AddrFrom4([4]byte{10, 0, 0, 1}).String() },
	} {
		graph := netbirdPlan().Graph
		graph.NetBird.RestrictedDetour, graph.NetBird.DirectReturnIPv4 = "exit", peer.DirectReturnIPv4
		change(graph.NetBird)
		if _, err := CompileGraph(graph, defaultGraphResolver()); err != ErrInvalid {
			t.Fatal("invalid return probe survived Go graph construction", i)
		}
		if _, err := DecodeGraph(adaptiveIssuedMarshal(t, graph)); err != ErrInvalid {
			t.Fatal("invalid return probe survived portable graph decoding", i)
		}
	}
	peer.DirectReturnIPv4 = ""
	if !bytes.Equal(original, adaptiveIssuedMarshal(t, plan)) {
		t.Fatal("removing explicit authorization changed the original draft")
	}
}

func TestNetBirdDirectReturnIPv4IssuedRoundTrip(t *testing.T) {
	plan, profiles := restrictedNetBirdFixture(t)
	resolve := adaptiveCompilerResolver(profiles)
	legacy, err := CompileNetworkPlan(t.Context(), plan, resolve)
	if err != nil || bytes.Contains(legacy.EngineConfig, []byte("direct_return_ipv4")) {
		t.Fatal("legacy restricted peer must have no return probe")
	}
	plan.Graph.NetBird.DirectReturnIPv4 = "8.8.4.4"
	compiled, err := CompileNetworkPlan(t.Context(), plan, resolve)
	if err != nil || ValidateAdaptiveIssuedEngine(compiled.EngineConfig) != nil ||
		!slices.Equal(legacy.RequiredEngineFeatures, compiled.RequiredEngineFeatures) ||
		legacy.AlgorithmRevision != compiled.AlgorithmRevision || legacy.ContentHash == compiled.ContentHash {
		t.Fatal("invalid probe projection, capability change or unbound content hash")
	}
	root := adaptiveIssuedDecode(t, compiled.EngineConfig)
	var peer map[string]any
	for _, value := range root["outbounds"].([]any) {
		node := value.(map[string]any)
		if node["type"] == "netbird" {
			peer = node
		}
	}
	if peer["direct_return_ipv4"] != plan.Graph.NetBird.DirectReturnIPv4 {
		t.Fatal("approved return address did not reach the managed peer")
	}
	delete(peer, "direct_return_ipv4")
	if !adaptiveIssuedEqual(root, adaptiveIssuedDecode(t, legacy.EngineConfig)) {
		t.Fatal("return probe changed identity, routing or another engine field")
	}
	for _, value := range []any{nil, "", true, 42, []string{"8.8.4.4"}, netip.AddrFrom4([4]byte{10, 0, 0, 1}).String(), "192.0.2.1", "::1"} {
		peer["direct_return_ipv4"] = value
		rejectAdaptiveIssued(t, adaptiveIssuedMarshal(t, root))
	}
	delete(peer, "direct_return_ipv4")
	peer["directReturnIPv4"] = "8.8.4.4"
	rejectAdaptiveIssued(t, adaptiveIssuedMarshal(t, root))
	delete(peer, "directReturnIPv4")
	peer["direct_return_ipv4"] = "8.8.4.4"
	peer["management_url"] = "https://8.8.4.4"
	rejectAdaptiveIssued(t, adaptiveIssuedMarshal(t, root))
	peer["management_url"] = plan.Graph.NetBird.ManagementURL
	delete(peer, "restricted_detour")
	rejectAdaptiveIssued(t, adaptiveIssuedMarshal(t, root))
	delete(peer, "direct_ice_timeout_seconds")
	peer["connection_mode"], peer["detour"] = "vless", "exit"
	rejectAdaptiveIssued(t, adaptiveIssuedMarshal(t, root))
}

func netbirdPlan() NetworkPlan {
	p := planBase()
	p.Graph.NetBird = managedNetBird()
	p.Graph.Final = "home"
	p.Network.DNSServers = map[string]DNSServer{"home-dns": {Transport: "netbird", Outbound: "home"}}
	p.Network.DNSRules = []DNSRule{{ID: "home-names", HostMatch: HostMatch{DomainSuffixes: []string{"home.example.invalid"}}, Server: "home-dns"}}
	p.Network.Rules = []RouteRule{{ID: "home-addresses", IPPrefixes: []string{"100.64.0.0/10"}, Action: "route", Outbound: "home"}}
	return p
}

func TestManagedNetBirdPortablePlanDirectAndEmergencyVLESSPreserveIdentityAndScopedDNS(t *testing.T) {
	p := netbirdPlan()
	var identity []byte
	for _, emergency := range []bool{false, true} {
		if emergency {
			p.Graph.NetBird.Mode = "vless"
			p.Graph.NetBird.Detour = "tunnel"
		}
		compiled, e := CompileNetworkPlan(context.Background(), p, defaultGraphResolver())
		if e != nil {
			t.Fatal(emergency, e)
		}
		var root struct {
			Outbounds []map[string]json.RawMessage `json:"outbounds"`
			DNS       struct {
				Servers []map[string]json.RawMessage `json:"servers"`
				Rules   []map[string]json.RawMessage `json:"rules"`
			} `json:"dns"`
		}
		if json.Unmarshal(compiled.EngineConfig, &root) != nil {
			t.Fatal("compiled network")
		}
		found := 0
		for _, node := range root.Outbounds {
			if string(node["type"]) != `"netbird"` {
				continue
			}
			found++
			if found != 1 || string(node["tag"]) != `"home"` || string(node["management_url"]) != `"https://overlay.example.invalid"` {
				t.Fatal("overlay substitution/clone")
			}
			if !emergency {
				identity = append([]byte(nil), node["managed"]...)
			} else if !bytes.Equal(identity, node["managed"]) || string(node["detour"]) != `"tunnel"` {
				t.Fatal("transport selection changed identity")
			}
			if !emergency && node["detour"] != nil {
				t.Fatal("direct overlay acquired detour")
			}
			for _, forbidden := range []string{"setup_key", "state_directory", "managed_namespace", "credential_pending", "recover_existing", "force_relay"} {
				if node[forbidden] != nil {
					t.Fatal("privileged/forced field", forbidden)
				}
			}
			var metadata map[string]any
			if json.Unmarshal(node["managed"], &metadata) != nil || metadata["setupReference"] != "" || metadata["setupVersion"] != float64(0) {
				t.Fatal("caller supplied broker reference")
			}
		}
		if found != 1 || len(root.DNS.Servers) != 2 || string(root.DNS.Servers[1]["type"]) != `"netbird"` || string(root.DNS.Servers[1]["outbound"]) != `"home"` || string(root.DNS.Rules[0]["server"]) != `"home-dns"` {
			t.Fatal("internal DNS path missing")
		}
		feature := "netbird.direct"
		if emergency {
			feature = "netbird.vless"
		}
		if !slices.Contains(compiled.RequiredEngineFeatures, feature) {
			t.Fatal("overlay module feature missing")
		}
		raw, _ := json.Marshal(p)
		decoded, e := DecodeNetworkPlan(raw)
		if e != nil || !reflect.DeepEqual(decoded, p) {
			t.Fatal("closed portable roundtrip", e)
		}
		if strings.Contains(fmt.Sprintf("%v %#v", *p.Graph.NetBird, *p.Graph.NetBird), "example.invalid") {
			t.Fatal("overlay diagnostic leak")
		}
	}
}

func TestManagedNetBirdRejectsAuthorityInjectionInvalidIdentityDetoursAndDNSFallback(t *testing.T) {
	for i, change := range []func(*NetworkPlan){
		func(p *NetworkPlan) { p.Graph.NetBird.Tag = "direct" },
		func(p *NetworkPlan) { p.Graph.NetBird.Tag = "entry" },
		func(p *NetworkPlan) { p.Graph.NetBird.ResourceID = "" },
		func(p *NetworkPlan) { p.Graph.NetBird.OverlayID = strings.Repeat("a", 65) },
		func(p *NetworkPlan) { p.Graph.NetBird.NetworkID = "foreign/path" },
		func(p *NetworkPlan) { p.Graph.NetBird.IdentityEpoch = 0 },
		func(p *NetworkPlan) { p.Graph.NetBird.IdentityEpoch = 9007199254740992 },
		func(p *NetworkPlan) { p.Graph.NetBird.ManagementURL = "http://overlay.example.invalid" },
		func(p *NetworkPlan) { p.Graph.NetBird.ManagementURL = "https://overlay.example.invalid/token" },
		func(p *NetworkPlan) {
			p.Graph.NetBird.ManagementURL = (&url.URL{Scheme: "https", Host: "overlay.example.invalid", User: url.UserPassword("fixture-user", "fixture-password")}).String()
		},
		func(p *NetworkPlan) { p.Graph.NetBird.ManagementURL = "https://OVERLAY.example.invalid:443/" },
		func(p *NetworkPlan) { p.Graph.NetBird.Hostname = "invalid.name" },
		func(p *NetworkPlan) { p.Graph.NetBird.Hostname = "-invalid" },
		func(p *NetworkPlan) { p.Graph.NetBird.Mode = "auto" },
		func(p *NetworkPlan) { p.Graph.NetBird.Detour = "exit" },
		func(p *NetworkPlan) { p.Graph.NetBird.Mode = "vless" },
		func(p *NetworkPlan) { p.Graph.NetBird.Mode = "vless"; p.Graph.NetBird.Detour = "home" },
		func(p *NetworkPlan) { p.Graph.NetBird.Mode = "vless"; p.Graph.NetBird.Detour = "missing" },
		func(p *NetworkPlan) { p.Graph.NetBird.Mode = "vless"; p.Graph.NetBird.Detour = "entry" },
		func(p *NetworkPlan) {
			p.Graph.NetBird.Mode = "vless"
			p.Graph.NetBird.Detour = "mixed"
			p.Graph.Balancers = map[string]Balancer{"mixed": {Type: "selector", Members: []string{"exit", "direct"}}}
		},
		func(p *NetworkPlan) {
			p.Graph.NetBird.Mode = "vless"
			p.Graph.NetBird.Detour = "mixed"
			p.Graph.Balancers = map[string]Balancer{"mixed": {Type: "selector", Members: []string{"exit", "home"}}}
		},
		func(p *NetworkPlan) { p.Graph.Chains["clone"] = Chain{DialOrder: []string{"exit", "home"}} },
		func(p *NetworkPlan) {
			p.Network.DNSServers["home-dns"] = DNSServer{Transport: "netbird", Outbound: "direct"}
		},
		func(p *NetworkPlan) {
			p.Network.DNSServers["home-dns"] = DNSServer{Transport: "netbird", Outbound: "missing"}
		},
		func(p *NetworkPlan) {
			p.Network.DNSServers["home-dns"] = DNSServer{Transport: "netbird", Outbound: "home", Address: "resolver.example.invalid"}
		},
		func(p *NetworkPlan) {
			p.Network.DNSServers["home-dns"] = DNSServer{Transport: "netbird", Outbound: "home", Port: 53}
		},
		func(p *NetworkPlan) {
			p.Network.DNSServers["home-dns"] = DNSServer{Transport: "netbird", Outbound: "home", ServerName: "resolver.example.invalid"}
		},
		func(p *NetworkPlan) {
			p.Network.DNSServers["home-dns"] = DNSServer{Transport: "netbird", Outbound: "home", Path: "/dns-query"}
		},
	} {
		p := netbirdPlan()
		change(&p)
		if _, e := CompileNetworkPlan(context.Background(), p, defaultGraphResolver()); e == nil {
			t.Fatal("invalid overlay compiled", i)
		}
	}
	valid, _ := json.Marshal(netbirdPlan())
	for _, field := range []string{`"setupKey":"synthetic"`, `"setupReference":"caller"`, `"stateDirectory":"/caller"`, `"forceRelay":true`, `"provider":"tailscale"`, `"mode":"direct"`} {
		raw := bytes.Replace(valid, []byte(`"overlayId":"personal"`), []byte(`"overlayId":"personal",`+field), 1)
		if _, e := DecodeNetworkPlan(raw); e == nil {
			t.Fatal("unknown/duplicate overlay field admitted")
		}
	}
}

func TestManagedNetBirdVLESSSelectorsAndHomeFirstHopRespectNativeOwnershipAndHopBounds(t *testing.T) {
	p := netbirdPlan()
	p.Graph.NetBird.Hostname = ""
	p.Graph.NetBird.Mode = "vless"
	p.Graph.NetBird.Detour = "choose"
	p.Graph.Balancers = map[string]Balancer{"choose": {Type: "selector", Members: []string{"exit", "tunnel"}, Default: "exit"}}
	if _, e := CompileNetworkPlan(context.Background(), p, defaultGraphResolver()); e != nil {
		t.Fatal("all VLESS selector", e)
	}
	p.Graph.NetBird.Mode = "direct"
	p.Graph.NetBird.Detour = ""
	p.Graph.Chains["home-proxy"] = Chain{DialOrder: []string{"home", "exit"}}
	p.Graph.Final = "home-proxy"
	if _, e := CompileNetworkPlan(context.Background(), p, defaultGraphResolver()); e != nil {
		t.Fatal("home first TCP hop", e)
	}
	for _, bad := range [][]json.RawMessage{
		{json.RawMessage(`{`)},
		{json.RawMessage(`{"type":"vless"}`)},
		{json.RawMessage(`{"type":"selector","tag":"x","outbounds":[]}`)},
		{json.RawMessage(`{"type":"selector","tag":"x","outbounds":["x"]}`)},
		{json.RawMessage(`{"type":"selector","tag":"x","outbounds":["absent"]}`)},
		{json.RawMessage(`{"type":"selector","tag":"x","outbounds":{}}`)},
	} {
		if netbirdVLESSDetour(bad, "x") == nil {
			t.Fatal("invalid native detour admitted")
		}
	}
	shared := []json.RawMessage{json.RawMessage(`{"type":"selector","tag":"root","outbounds":["shared","shared"]}`), json.RawMessage(`{"type":"selector","tag":"shared","outbounds":["leaf"]}`), json.RawMessage(`{"type":"vless","tag":"leaf"}`)}
	if netbirdVLESSDetour(shared, "root") != nil {
		t.Fatal("shared all-VLESS subtree")
	}
}
