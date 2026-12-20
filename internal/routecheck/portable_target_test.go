package routecheck

import (
	"encoding/json"
	"testing"
)

func TestProbeTargetsUsePortableURISyntax(t *testing.T) {
	cases := []struct {
		check Check
		valid bool
	}{
		{Check{Method: "tcp", Target: "home:22"}, true},
		{Check{Method: "tcp", Target: "7:443"}, true},
		{Check{Method: "ssh_banner", Target: "2nd-lab.example.invalid:00022"}, true},
		{Check{Method: "tcp", Target: "192.0.2.1:65535"}, true},
		{Check{Method: "tcp", Target: "192.0.002.1:443"}, true},
		{Check{Method: "ssh_banner", Target: "[::ffff:192.0.2.1]:22"}, true},
		{Check{Method: "tls", Target: "https://[2001:DB8::1]:443/address"}, true},
		{Check{Method: "https_exit_ip", Target: "https://a.example.invalid:443/ip:6?q=2001:db8::1", ExpectedIP: "2001:db8::2"}, true},
		{Check{Method: "https_204", Target: "https://probe.example.invalid/a%7Cb?key[]=a%2Fb&next=?"}, true},
		{Check{Method: "https_status", Target: "https://probe.example.invalid/?a=%2F", HTTPMethod: "GET", ExpectedStatus: 200}, true},
		{Check{Method: "https_exit_country", Target: "https://[2001:db8::1]/", ExpectedExitClass: "RU"}, true},
		{Check{Method: "https_exit_country", Target: "https://country.example.invalid:8443", ExpectedExitClass: "NON_RU"}, true},

		{Check{Method: "tcp", Target: "[example.invalid]:443"}, false},
		{Check{Method: "ssh_banner", Target: "[192.0.2.1]:22"}, false},
		{Check{Method: "tcp", Target: "example.123:443"}, false},
		{Check{Method: "tcp", Target: "a.2nd:443"}, false},
		{Check{Method: "tcp", Target: "192.0.2.256:443"}, false},
		{Check{Method: "tcp", Target: "example.invalid:000443"}, false},
		{Check{Method: "ssh_banner", Target: "[fe80::1%eth0]:22"}, false},
		{Check{Method: "tls", Target: "HTTPS://probe.example.invalid/"}, false},
		{Check{Method: "tls", Target: "https://[example.invalid]/"}, false},
		{Check{Method: "tls", Target: "https://[192.0.2.1]/"}, false},
		{Check{Method: "tls", Target: "https://[fe80::1%25eth0]/"}, false},
		{Check{Method: "tls", Target: "https://example.123/"}, false},
		{Check{Method: "https_status", Target: "https://probe.example.invalid/a|b", HTTPMethod: "HEAD", ExpectedStatus: 204}, false},
		{Check{Method: "https_204", Target: "https://probe.example.invalid/a[b]"}, false},
		{Check{Method: "https_204", Target: "https://probe.example.invalid/a\\b"}, false},
		{Check{Method: "https_204", Target: "https://probe.example.invalid/?a=%zz"}, false},
		{Check{Method: "https_204", Target: "https://probe.example.invalid/?a=%"}, false},
		{Check{Method: "https_204", Target: "https://probe.example.invalid/?a={b}"}, false},
		{Check{Method: "https_exit_ip", Target: "https://probe.example.invalid/#", ExpectedIP: "192.0.2.1"}, false},
		{Check{Method: "https_exit_country", Target: "https://country.example.invalid/%2f", ExpectedExitClass: "RU"}, false},
		{Check{Method: "https_exit_country", Target: "https://country.example.invalid/?", ExpectedExitClass: "RU"}, false},
	}
	for i, tc := range cases {
		if ValidTarget(tc.check) != tc.valid {
			t.Fatalf("case %d: wrong target decision", i)
		}
		legacy := Plan{Outbound: "entry", Checks: []Check{tc.check}}
		profile := Profile{SchemaVersion: 2, ID: "probe", Revision: 1, DeadlineMs: 1000,
			Leaves: []Leaf{{ID: "a", Check: tc.check}}, Gates: []string{"a"}, Stages: []Expr{}}
		raw, err := json.Marshal(tc.check)
		if err != nil {
			t.Fatal(err)
		}
		var parsed Check
		err = json.Unmarshal(raw, &parsed)
		if tc.valid {
			if legacy.Validate() != nil || profile.Validate() != nil || err != nil || parsed != tc.check {
				t.Fatalf("case %d: portable target rejected or rewritten", i)
			}
		} else if legacy.Validate() != ErrInvalid || profile.Validate() != ErrInvalid || err != ErrInvalid {
			t.Fatalf("case %d: expected route_check_invalid on every path", i)
		}
	}
}
