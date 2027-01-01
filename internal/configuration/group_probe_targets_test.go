package configuration

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/policy"
)

func TestPrivateProbeTargets(t *testing.T) {
	private := netip.AddrFrom4([4]byte{10, 0, 0, 1}).String()
	shared := netip.AddrFrom4([4]byte{100, 64, 0, 1}).String()
	const ordinary = "https://probe.example.invalid/ok"
	pathOnly := ordinary + "/" + private + "?next=[fd00::1]"
	privateURL := "https://" + private + ":8443/ok"

	activation := func(target string, extra ...policy.Check) NetworkPlan {
		required := policy.Check{ID: "start", Type: "https_204", Target: target, Required: true}
		return NetworkPlan{Activation: policy.Gate{TimeoutSeconds: 30, Checks: append([]policy.Check{required}, extra...)}}
	}
	route := func(checks ...OutboundCheck) NetworkPlan {
		return NetworkPlan{Network: NetworkSettings{RouteChecks: []OutboundCheckPlan{{Outbound: "direct", Checks: checks}}}}
	}
	urlTest := func(target string) NetworkPlan {
		return NetworkPlan{Graph: Graph{Final: "auto", Balancers: map[string]Balancer{
			"auto": {Type: "urltest", URL: target, Members: []string{"direct"}, IntervalSeconds: 30},
		}}}
	}
	profile := func(target string) NetworkPlan {
		return NetworkPlan{Network: NetworkSettings{RouteChecks: []OutboundCheckPlan{{
			Outbound: "direct",
			Profile: &OutboundCheckProfile{
				SchemaVersion: 2, ID: "quality", Revision: 1, DeadlineMs: 2000,
				Leaves: []OutboundCheckLeaf{
					{ID: "connect", Check: OutboundCheck{Method: "tls", Target: ordinary}},
					{ID: "verify", Check: OutboundCheck{Method: "https_204", Target: target}},
				},
				Gates: []string{"connect"}, Stages: []OutboundCheckExpr{{Leaf: "verify"}},
			},
		}}}}
	}

	for _, tc := range []struct {
		name string
		plan NetworkPlan
		want bool
	}{
		{"empty", NetworkPlan{}, false},
		{"activation_https", activation(privateURL), true},
		{"activation_banner", activation(ordinary, policy.Check{ID: "banner", Type: "tcp_banner", Target: "fd00::1", Port: 22, Expected: "SSH-"}), true},
		{"activation_path_only", activation(pathOnly), false},
		{"activation_expected_only", activation(ordinary, policy.Check{ID: "banner", Type: "tcp_banner", Target: "192.0.2.1", Port: 22, Expected: private}), false},
		{"route_tcp", route(OutboundCheck{Method: "tcp", Target: shared + ":443"}), true},
		{"route_ssh", route(OutboundCheck{Method: "ssh_banner", Target: "[fe80::1]:22"}), true},
		{"route_tls", route(OutboundCheck{Method: "tls", Target: "https://[::1]:443/"}), true},
		{"route_https_204", route(OutboundCheck{Method: "https_204", Target: privateURL}), true},
		{"route_exit_ip", route(OutboundCheck{Method: "https_exit_ip", Target: privateURL, ExpectedIP: "192.0.2.1"}), true},
		{"route_exit_country", route(OutboundCheck{Method: "https_exit_country", Target: "https://[fd00::1]/", ExpectedExitClass: "RU"}), true},
		{"route_status", route(OutboundCheck{Method: "https_status", Target: privateURL, HTTPMethod: "HEAD", ExpectedStatus: 200}), true},
		{"route_body", route(OutboundCheck{Method: "https_body", Target: privateURL, ExpectedBodySHA256: strings.Repeat("a", 64)}), true},
		{"route_expected_ip_only", route(OutboundCheck{Method: "https_exit_ip", Target: ordinary, ExpectedIP: private}), false},
		{"route_path_only", route(OutboundCheck{Method: "https_204", Target: pathOnly}), false},
		{"route_later_check", route(OutboundCheck{Method: "tcp", Target: "192.0.2.1:443"}, OutboundCheck{Method: "tcp", Target: private + ":443"}), true},
		{"route_padded_ipv4", route(OutboundCheck{Method: "tcp", Target: "010.000.000.001:443"}), true},
		{"route_numeric_domain", route(OutboundCheck{Method: "tcp", Target: private + ".example.invalid:443"}, OutboundCheck{Method: "tcp", Target: "tcp.probe.example.invalid:443"}), false},
		{"route_profile_stage", profile(privateURL), true},
		{"route_profile_path_only", profile(pathOnly), false},
		{"urltest_mapped", urlTest("https://[::ffff:127.0.0.1]:443/"), true},
		{"urltest_path_only", urlTest(pathOnly), false},
		{"urltest_nonprivate", urlTest("https://[2001:db8::1]/"), false},
		{"other_categories", NetworkPlan{Network: NetworkSettings{
			HomeProof:  &policy.HomeProof{Address: private, Hostname: "home.example.invalid", Port: 443, SPKISHA256: strings.Repeat("A", 43)},
			DNSServers: map[string]DNSServer{"resolver": {Transport: "udp", Address: private, Port: 53, Outbound: "direct"}},
		}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.plan.Activation.Checks != nil && tc.plan.Activation.Validate() != nil {
				t.Fatal("invalid activation fixture")
			}
			for _, checks := range tc.plan.Network.RouteChecks {
				if checks.Validate() != nil {
					t.Fatal("invalid route check fixture")
				}
			}
			for _, group := range tc.plan.Graph.Balancers {
				if !validGroupProbeURL(group.URL) {
					t.Fatal("invalid URLTest fixture")
				}
			}
			if got := privateProbeTargets(tc.plan); got != tc.want {
				t.Fatalf("private probe indicator = %t, want %t", got, tc.want)
			}
		})
	}
}
