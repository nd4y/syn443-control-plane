package configuration

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"
)

func TestCompiledURLTestMemberLimit(t *testing.T) {
	g := graphBase()
	g.Final = "auto"
	members := make([]string, 17)
	for i := range members {
		members[i] = fmt.Sprintf("proxy%d", i)
	}
	resolve := addGraphVLESS(&g, members...)
	for _, count := range []int{16, 17} {
		g.Balancers["auto"] = Balancer{Type: "urltest", Members: members[:count], URL: "https://probe.example.invalid/", IntervalSeconds: 30}
		out, err := CompileGraph(g, resolve)
		if count == 16 && err != nil || count == 17 && (!errors.Is(err, ErrInvalid) || len(out.Outbounds) != 0) {
			t.Fatal("unexpected compiled URLTest member limit", count, err)
		}
	}
}

func TestURLTestRejectsInvalidDialAuthorities(t *testing.T) {
	for _, tc := range []struct {
		target string
		want   bool
	}{
		{"https://probe.example.invalid:1/", true},
		{"https://[2001:db8::1]:65535/", true},
		{"https://probe.example.invalid:65536/", false},
		{"https://[2001:db8::1]:0/", false},
		{"https://probe.example.invalid:/", false},
		{"https://probe.example.invalid/#", false},
		{"//probe.example.invalid/", false},
		{"https://name@probe.example.invalid/", false},
		{"ftp://probe.example.invalid/", false},
	} {
		g := graphBase()
		g.Balancers["auto"] = Balancer{Type: "urltest", Members: []string{"entry"}, URL: tc.target, IntervalSeconds: 30}
		_, err := CompileGraph(g, defaultGraphResolver())
		raw := []byte(`{"outbounds":[{"tag":"entry","type":"direct"},{"tag":"auto","type":"urltest","url":"` + tc.target + `","outbounds":["entry"]}]}`)
		if (err == nil) != tc.want || (ValidateIssuedCheckPlans(raw) == nil) != tc.want {
			t.Fatal("unexpected URL authority decision", tc.target)
		}
	}
}

func TestURLTestValidatesEffectiveDialTarget(t *testing.T) {
	const v6 = "https://[2001:db8::1]:8443/ok"
	const domain = "https://probe.example.invalid/path/[::1]?addr=2001:db8::1"
	for _, tc := range []struct {
		name, prefix, member, target string
		ok                           bool
	}{
		{"direct", "", "direct", v6, true},
		{"hostname", "", "mixed", domain, true},
		{"ipv4", "", "socks", "https://192.0.2.5/", true},
		{"ipv6", "", "socks", v6, false},
		{"mapped", "", "socks", "https://[::ffff:192.0.2.1]/", false},
		{"nested", "", "mixed", v6, false},
		{"prefix becomes exit", "socks", "direct", v6, false},
		{"nested prefix becomes exit", "socks", "alias", v6, false},
		{"prefix permits name", "socks", "direct", domain, true},
		{"prefix only dials http proxy", "socks", "entry", v6, true},
		{"no tcp after expansion", "exit", "direct", domain, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			socks, vless := graphNode("socks"), graphNode("vless")
			socks["version"] = "4a"
			vless["network"] = "udp"
			g := graphBase()
			g.Chains = map[string]Chain{}
			g.Balancers["mixed"] = Balancer{Type: "selector", Members: []string{"entry", "socks"}, Default: "entry"}
			g.Balancers["alias"] = Balancer{Type: "selector", Members: []string{"entry", "direct"}}
			g.Balancers["auto"] = Balancer{Type: "urltest", Members: []string{tc.member}, URL: tc.target, IntervalSeconds: 30}
			g.Final = "auto"
			if tc.prefix != "" {
				g.Chains["via"] = Chain{DialOrder: []string{tc.prefix, "auto"}}
				g.Final = "via"
			}
			out, err := CompileGraph(g, graphResolver(map[string]map[string]any{"socks": socks, "vless": vless, "http": graphNode("http")}))
			if !tc.ok {
				if !errors.Is(err, ErrUnsupportedChain) || len(out.Outbounds) != 0 {
					t.Fatal("impossible URL test survived compilation", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(map[string]any{"outbounds": out.Outbounds})
			if err != nil || ValidateIssuedCheckPlans(raw) != nil {
				t.Fatal("valid URL test rejected")
			}
		})
	}
}

func TestIssuedProbesRequireTCPAndCompatibleURLBranches(t *testing.T) {
	for _, tc := range []struct {
		name, nodes, target string
		ok                  bool
	}{
		{"legacy udp", `{"type":"vless","tag":"exit","network":"udp"}`, "", false},
		{"socks udp only", `{"type":"socks","tag":"exit","network":"udp"}`, "", false},
		{"socks tcp only", `{"type":"socks","tag":"exit","network":"tcp"}`, "", true},
		{"legacy wrapped", `{"type":"direct","tag":"exit","detour":"udp"}`, "", false},
		{"legacy mixed", `{"type":"selector","tag":"exit","outbounds":["tcp","udp"]}`, "", false},
		{"unrelated udp", `{"type":"selector","tag":"exit","outbounds":["tcp","socks"]}`, "", true},
		{"unknown payload", `{"type":"vless","tag":"exit","network":"unknown"}`, "", false},
		{"unusable url branch", `"tcp","udp"`, "https://probe.example.invalid/", false},
		{"unusable url family", `"tcp","socks"`, "https://[2001:db8::7]/", false},
		{"probe host only", `"tcp","socks"`, "https://probe.example.invalid/?value=::1", true},
		{"dual stack", `"tcp"`, "https://[2001:db8::7]/", true},
		{"wrapped cycle", `"exit"`, "https://probe.example.invalid/", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := tc.nodes
			if tc.target != "" {
				raw = `{"type":"urltest","tag":"exit","url":"` + tc.target + `","outbounds":[` + tc.nodes + `]}`
			}
			base := `{"outbounds":[{"type":"vless","network":"udp","tag":"udp"},{"type":"vless","network":"tcp","tag":"tcp"},{"type":"socks","version":"4","tag":"socks"},` + raw + `]`
			if tc.target != "" && (ValidateIssuedCheckPlans([]byte(base+"}")) == nil) != tc.ok {
				t.Fatal("wrong decision for autonomous URL test")
			}
			issued := []byte(base + `,"route_checks":[{"outbound":"exit","required":true,"checks":[{"method":"tcp","target":"a.example.invalid:443"}]}]}`)
			if !json.Valid(issued) || (ValidateIssuedCheckPlans(issued) == nil) != tc.ok {
				t.Fatal("wrong issued decision")
			}
		})
	}
}
