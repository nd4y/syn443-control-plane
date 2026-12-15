package configuration

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func TestIdenticalDNSSelectorsConflictWithoutChangingOrderedOverlaps(t *testing.T) {
	s := networkBase()
	s.DNSServers = map[string]DNSServer{
		"secure": {Transport: "tls", Address: "192.0.2.53", Port: 853, ServerName: "dns.example.invalid"},
	}
	s.DNSRules = []DNSRule{
		{ID: "main", HostMatch: HostMatch{Domains: []string{"b.example.invalid", "a.example.invalid"}}, QueryTypes: []string{"AAAA", "A"}, Server: "system"},
		{ID: "other", HostMatch: HostMatch{Domains: []string{"a.example.invalid", "b.example.invalid"}}, QueryTypes: []string{"A", "AAAA"}, Server: "secure"},
	}
	q := TrafficQuery{Domain: "a.example.invalid", DNSType: "AAAA"}
	if err := validateDNSRuleSelectors(s.DNSRules); !errors.Is(err, ErrDNSRuleConflict) {
		t.Fatal("different resolvers for identical selectors were accepted", err)
	}
	if result, err := ExplainTraffic(s, "direct", q); !errors.Is(err, ErrDNSRuleConflict) || result != (TrafficExplanation{}) {
		t.Fatal("the preview explained a contradictory DNS decision", err)
	}
	if s.DNSRules[0].Domains[0] != "b.example.invalid" || s.DNSRules[0].QueryTypes[0] != "AAAA" {
		t.Fatal("validation mutated its input")
	}
	// The existing runtime compiler can still refresh an older accepted plan.
	if _, err := CompileNetwork(networkGraph(t), s); err != nil {
		t.Fatal("previously accepted configuration no longer compiles", err)
	}
	s.DNSRules[1].QueryTypes = []string{"AAAA", "TXT"}
	if err := validateDNSRuleSelectors(s.DNSRules); err != nil {
		t.Fatal("partially overlapping strategies were rejected", err)
	}
	result, err := ExplainTraffic(s, "direct", q)
	if err != nil || result.DNS != (RuleDecision{Status: "matched", Rule: "main", Target: "system"}) {
		t.Fatal("ordered overlap lost its first match", err)
	}
	q.DNSType = "TXT"
	result, err = ExplainTraffic(s, "direct", q)
	if err != nil || result.DNS != (RuleDecision{Status: "matched", Rule: "other", Target: "secure"}) {
		t.Fatal("narrower rule failed to serve its nonoverlapping query type", err)
	}
	s.DNSRules[1].QueryTypes = []string{"A", "AAAA"}
	s.DNSRules[1].Server = "system"
	if err := validateDNSRuleSelectors(s.DNSRules); err != nil {
		t.Fatal("matching targets are not contradictory", err)
	}
}

func TestManualTrafficExplanationMatchesOrderedDNSAndDestinationGroups(t *testing.T) {
	home := HostMatch{DomainSuffixes: []string{"home.example.invalid"}}
	s := NetworkSettings{SchemaVersion: 1, DNSFinal: "system",
		Rules: []RouteRule{
			{ID: "work", Action: "route", Outbound: "work-chain", HostMatch: home, IPPrefixes: []string{"2001:db8::/32", "192.0.2.0/24"}, Ports: []PortRange{{443, 443}, {8000, 8100}}, Networks: []string{"tcp"}, Packages: []string{"org.example.work"}},
			{ID: "other", Action: "reject", MatchAll: true},
		},
		DNSRules: []DNSRule{{ID: "internal", HostMatch: home, QueryTypes: []string{"A", "AAAA"}, Server: "internal-dns"}},
	}
	q := TrafficQuery{Domain: "NODE.HOME.EXAMPLE.INVALID.", Network: "tcp", Port: 443, Application: "org.example.work", DNSType: "A"}
	assert := func(q TrafficQuery, route, dns RuleDecision) {
		t.Helper()
		got, err := ExplainTraffic(s, "direct", q)
		if err != nil || got.Route != route || got.DNS != dns {
			t.Fatalf("got %#v, %v; want %#v / %#v", got, err, route, dns)
		}
	}
	work := RuleDecision{"matched", "work", "work-chain"}
	deny := RuleDecision{Status: "matched", Rule: "other"}
	internal := RuleDecision{"matched", "internal", "internal-dns"}
	fallback := RuleDecision{Status: "default", Target: "system"}
	assert(q, work, internal)
	q.Domain = "public.example.invalid"
	q.Address = "2001:db8::1"
	q.Port = 8000
	assert(q, work, fallback)
	q.Domain = ""
	q.Address = "192.0.2.1"
	q.Port = 8100
	assert(q, work, RuleDecision{Status: "not_applicable"})
	q.Domain = "public.example.invalid"
	q.Address = ""
	q.Port = 0
	assert(q, RuleDecision{Status: "incomplete", Rule: "work"}, fallback)
	q.Network = "udp"
	assert(q, deny, fallback)
	q.Domain = "home.example.invalid"
	q.DNSType = ""
	assert(q, deny, RuleDecision{Status: "incomplete", Rule: "internal"})
	q.DNSType = "TXT"
	assert(q, deny, fallback)
	q.Domain = ""
	q.DNSType = ""
	assert(q, deny, RuleDecision{Status: "incomplete"})
}

func TestManualTrafficExplanationPrivateResolution(t *testing.T) {
	const host = "manual.example.invalid"
	const ula = "fd00:1::53"
	ipv4 := netip.AddrFrom4([4]byte{10, 0, 0, 1})
	mapped := netip.AddrFrom16(ipv4.As16()).String()
	s := NetworkSettings{SchemaVersion: 1, DNSFinal: "system"}
	for _, tc := range []struct {
		name, domain, address, dnsType string
		want                           bool
	}{
		{"ipv4-no-type", host, ipv4.String(), "", true},
		{"ipv4-a", host, ipv4.String(), "A", true},
		{"ipv4-172", host, netip.AddrFrom4([4]byte{172, 31, 255, 254}).String(), "A", true},
		{"ipv4-192", host, netip.AddrFrom4([4]byte{192, 168, 0, 1}).String(), "A", true},
		{"ula-no-type", host, ula, "", true},
		{"ula-aaaa", host, ula, "AAAA", true},
		{"mapped-a", host, mapped, "A", true},
		{"mapped-aaaa", host, mapped, "AAAA", false},
		{"ipv4-aaaa", host, ipv4.String(), "AAAA", false},
		{"ula-a", host, ula, "A", false},
		{"non-address-query", host, ipv4.String(), "TXT", false},
		{"literal-only", "", ipv4.String(), "A", false},
		{"domain-only", host, "", "A", false},
		{"outside-rfc1918", host, netip.AddrFrom4([4]byte{172, 32, 0, 1}).String(), "A", false},
		{"shared-network", host, netip.AddrFrom4([4]byte{100, 64, 0, 1}).String(), "A", false},
		{"loopback", host, "127.0.0.1", "A", false},
		{"link-local", host, "fe80::1", "AAAA", false},
		{"global-ipv6", host, "2001:db8::1", "AAAA", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := TrafficQuery{Domain: tc.domain, Address: tc.address, DNSType: tc.dnsType}
			for _, target := range []string{"direct", "work-chain"} {
				got, err := ExplainTraffic(s, target, q)
				if err != nil || got.PrivateResolution != tc.want || got.Route != (RuleDecision{Status: "default", Target: target}) {
					t.Fatalf("target %s: got %#v, %v, want privateResolution=%t", target, got, err, tc.want)
				}
			}
		})
	}
}

func TestManualTrafficExplanationValidatesAllRulesAndKeepsTargetsPrivate(t *testing.T) {
	s := NetworkSettings{SchemaVersion: 1, DNSFinal: "system", Rules: []RouteRule{
		{ID: "subdomains", Action: "route", Outbound: "proxy", HostMatch: HostMatch{DomainSuffixes: []string{".example.invalid"}}},
		{ID: "exact", Action: "reject", HostMatch: HostMatch{DomainRegex: []string{`^example\.invalid$`}, DomainKeywords: []string{"denied"}}},
	}}
	for host, want := range map[string]string{"sub.example.invalid": "subdomains", "example.invalid": "exact", "denied.example": "exact", "badexample.invalid": ""} {
		got, err := ExplainTraffic(s, "direct", TrafficQuery{Domain: host})
		if err != nil || got.Route.Rule != want || want == "" && got.Route.Target != "direct" {
			t.Fatal(host, got, err)
		}
	}
	for _, q := range []TrafficQuery{{}, {Address: "2001:db8::1%eth0"}, {Domain: "https://example.invalid"}, {Domain: "."}, {Domain: "127.0.0.1"}, {Application: "bad/path"}, {Domain: "x", Port: 65536}, {Domain: "x", Network: "quic"}, {Domain: "x", DNSType: "X"}} {
		if _, err := ExplainTraffic(s, "direct", q); err == nil {
			t.Fatal("invalid input accepted")
		}
	}
	q := TrafficQuery{Domain: "private.example.invalid"}
	if strings.Contains(fmt.Sprintf("%v %#v", q, q), "private.example.invalid") {
		t.Fatal("query diagnostic disclosed hostname")
	}
	// Validate even the unreachable tail, after the first rule matched.
	for _, invalid := range []RouteRule{{ID: "wrong", MatchAll: true, Action: "publish"}, {ID: "subdomains", MatchAll: true, Action: "reject"}, {ID: "wrong", HostMatch: HostMatch{DomainRegex: []string{"("}}, Action: "reject"}} {
		test := s
		test.Rules = append(append([]RouteRule(nil), s.Rules...), invalid)
		if _, err := ExplainTraffic(test, "direct", q); err == nil {
			t.Fatal("invalid later rule accepted")
		}
	}
	s.DNSRules = []DNSRule{{ID: "invalid", Server: "system"}}
	if _, err := ExplainTraffic(s, "direct", TrafficQuery{Address: "192.0.2.1"}); err == nil {
		t.Fatal("bad DNS tail ignored for a literal address")
	}
}

func TestUnavailableDomainOnSharedIPPreservesOrderedUncertainty(t *testing.T) {
	plan := NetworkSettings{SchemaVersion: 1, DNSFinal: "system", Rules: []RouteRule{
		{ID: "named", Action: "route", Outbound: "private", HostMatch: HostMatch{Domains: []string{"only.example.invalid"}},
			IPPrefixes: []string{"192.0.2.0/24", "2001:db8:1::/48"}, Networks: []string{"tcp"}},
		{ID: "other", Action: "route", Outbound: "direct", MatchAll: true},
	}}
	for _, address := range []string{"198.51.100.10", "2001:db8:2::1"} {
		q := TrafficQuery{Address: address, Network: "tcp", DomainUnavailable: true}
		check := func(route, dns RuleDecision) {
			t.Helper()
			got, err := ExplainTraffic(plan, "direct", q)
			if err != nil || got.Route != route || got.DNS != dns {
				t.Fatal(got, err)
			}
		}
		check(RuleDecision{Status: "incomplete", Rule: "named"}, RuleDecision{Status: "incomplete"})
		q.Network = "udp"
		check(RuleDecision{Status: "matched", Rule: "other", Target: "direct"}, RuleDecision{Status: "incomplete"})
		q.DomainUnavailable = false
		q.Network = "tcp"
		check(RuleDecision{Status: "matched", Rule: "other", Target: "direct"}, RuleDecision{Status: "not_applicable"})
	}
	for _, address := range []string{"192.0.2.5", "2001:db8:1::4"} {
		got, err := ExplainTraffic(plan, "direct", TrafficQuery{Address: address, Network: "tcp", DomainUnavailable: true})
		if err != nil || got.Route != (RuleDecision{Status: "matched", Rule: "named", Target: "private"}) || got.DNS.Status != "incomplete" {
			t.Fatal(got, err)
		}
	}
	for _, q := range []TrafficQuery{{Application: "org.example.app", DomainUnavailable: true}, {Domain: "known.example.invalid", Address: "192.0.2.1", DomainUnavailable: true}} {
		if _, err := ExplainTraffic(plan, "direct", q); err == nil {
			t.Fatal("inconsistent domain context accepted")
		}
	}
}
