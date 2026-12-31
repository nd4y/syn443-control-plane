package configuration

import "testing"

func TestGroupReviewMeshDNSPaths(t *testing.T) {
	graph := Graph{
		NetBird:  &NetBirdNode{Tag: "mesh"},
		Profiles: map[string]ProfileReference{"outside": {}},
		Chains: map[string]Chain{
			"alias": {DialOrder: []string{"mesh"}},
			"path":  {DialOrder: []string{"alias", "outside"}},
			"plain": {DialOrder: []string{"outside"}},
			"loop":  {DialOrder: []string{"back"}},
		},
		Balancers: map[string]Balancer{
			"pool":   {Type: "urltest", Members: []string{"outside", "alias"}},
			"choice": {Type: "selector", Members: []string{"plain", "pool"}, Default: "plain"},
			"back":   {Type: "selector", Members: []string{"loop", "plain"}},
			"mixed":  {Type: "selector", Members: []string{"choice", "loop"}},
		},
		Final: "mesh",
	}
	check := func(t *testing.T, g Graph, want bool, dns DNSServer) {
		t.Helper()
		plan := NetworkPlan{Graph: g, Network: NetworkSettings{DNSServers: map[string]DNSServer{
			"unused": {Transport: "local"},
			"actual": dns,
		}}}
		if reviewOverlayDNS(plan) != want {
			t.Fatalf("expected possible DNS dependency %v", want)
		}
	}
	for _, protocol := range []string{"tcp", "udp", "tls", "https", "quic", "h3"} {
		t.Run(protocol, func(t *testing.T) {
			server := DNSServer{Transport: protocol, Address: "192.0.2.53", Port: 53, Outbound: "choice"}
			if protocol == "https" || protocol == "h3" {
				server.Port, server.Path = 443, "/dns-query"
			} else if protocol == "tls" || protocol == "quic" {
				server.Port = 853
			}
			check(t, graph, true, server)
			server.Outbound = "plain"
			check(t, graph, false, server)
		})
	}
	for _, tc := range []struct {
		name, via string
		want      bool
	}{
		{"sdk_tag", "mesh", true},
		{"single_hop", "alias", true},
		{"intermediate", "path", true},
		{"cycle", "loop", false},
		{"cycle_with_exit", "mixed", true},
		{"physical", "", false},
		{"explicit_direct", "direct", false},
		{"unknown", "unknown", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := DNSServer{Transport: "tcp", Address: "192.0.2.53", Port: 53, Outbound: tc.via}
			check(t, graph, tc.want, server)
			noMesh := graph
			noMesh.NetBird = nil
			check(t, noMesh, false, server)
		})
	}
	t.Run("builtin", func(t *testing.T) {
		check(t, graph, true, DNSServer{Transport: "netbird", Outbound: "mesh"})
	})
	t.Run("absent", func(t *testing.T) {
		if reviewOverlayDNS(NetworkPlan{Graph: graph}) {
			t.Fatal("the default routing exit does not set the DNS path")
		}
	})
}
