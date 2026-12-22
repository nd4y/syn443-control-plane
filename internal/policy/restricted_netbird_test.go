package policy_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

func restrictedNetBirdFixture(t *testing.T) (policy.Payload, time.Time, []string) {
	t.Helper()
	p, now := adaptivePolicyFixture(t)
	added := []string{policy.NetBirdRestricted, policy.CellularDetectionCapability, "overlay.credentials.v1", "netbird.direct", "netbird.vless"}
	p.RequiredCapabilities = append(p.RequiredCapabilities, added...)
	grant := func(ip, host string) map[string]any {
		return map[string]any{"address": ip, "hostname": host + ".example.invalid", "port": 443, "path": "/probe"}
	}
	replaceAdaptivePolicyEngine(t, &p, func(root map[string]any) {
		root["cellular_detection"] = map[string]any{"control": grant("8.8.8.8", "control"), "comparisons": []any{grant("1.1.1.1", "one"), grant("9.9.9.9", "two")}}
		root["outbounds"] = append(root["outbounds"].([]any),
			map[string]any{"type": "vless", "tag": "gateway", "server": "proxy.example.invalid", "server_port": 443, "uuid": "00000000-0000-4000-8000-000000000001"},
			map[string]any{"type": "selector", "tag": "Pool_A", "outbounds": []string{"gateway"}},
			map[string]any{"tag": "mesh", "type": "netbird", "connection_mode": "direct", "restricted_detour": "Pool_A",
				"management_url": "https://api.example.invalid", "hostname": "mesh-host", "direct_ice_timeout_seconds": 8,
				"managed": map[string]any{"overlayId": "mesh", "resourceId": "resource-a", "networkId": "network-a", "identityEpoch": 1, "setupReference": identity.Hash([]byte("synthetic-reference")), "setupVersion": 1}},
		)
	})
	return p, now, added
}

func TestRestrictedDetourMarkerPlacementBeforeSigning(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, withPeer := range []bool{false, true} {
		p, now := adaptivePolicyFixture(t)
		if withPeer {
			p, now, _ = restrictedNetBirdFixture(t)
		}
		for _, field := range []string{
			"X-Note", "restricted_detour", "RESTRICTED_DETOUR", "restr\u0131cted_detour", "re\u017ftricted_detour",
			"direct_return_ipv4", "DIRECT_RETURN_IPV4", "directReturnIPv4", "d\u0131rectReturnIPv4",
			"direct-return-ipv4", "DIRECT-RETURN-\u0130PV4",
		} {
			for _, location := range []string{"headers", "array"} {
				q := p
				replaceAdaptivePolicyEngine(t, &q, func(root map[string]any) {
					m := map[string]string{field: "restricted_detour direct_return_ipv4"}
					if location == "array" {
						root["extra"] = []any{[]any{m}}
						return
					}
					root["outbounds"] = append(root["outbounds"].([]any), map[string]any{
						"type": "vless", "tag": "extra", "server": "proxy.example.invalid", "server_port": 443,
						"uuid":      "00000000-0000-4000-8000-000000000002",
						"transport": map[string]any{"type": "ws", "headers": m},
					})
				})
				raw, err := json.Marshal(q)
				if err != nil {
					t.Fatal(err)
				}
				wire, err := policy.Sign(raw, "fixture-root", key, q.TargetDevice, q.Revision, now)
				want := field == "X-Note"
				if (err == nil) != want || (wire != "") != want {
					t.Fatalf("marker placement: peer=%t location=%s key=%q accepted=%t", withPeer, location, field, err == nil)
				}
			}
		}
	}
}

// Synthetic first-address and boundary samples for non-public IPv4 ranges.
func syntheticReturnIP(a, b, c, d byte) string {
	return netip.AddrFrom4([4]byte{a, b, c, d}).String()
}

func TestRestrictedNetBirdDirectReturnTargetRequiresCanonicalOriginAndPublicIPv4(t *testing.T) {
	// Shared Android parity case. These strings never cause a lookup or dial.
	const origin, address = "https://overlay.example.invalid", "8.8.4.4"
	maxLabel := strings.Repeat("a", 63)
	maxOrigin := "https://" + strings.Repeat(maxLabel+".", 3) + strings.Repeat("b", 61)
	for _, valid := range []string{origin, "https://a-b.example", maxOrigin} {
		if !policy.ValidNetBirdReturnTarget(valid, address) {
			t.Errorf("valid return origin rejected: %q", valid)
		}
	}
	for _, invalid := range []string{
		"", "http://overlay.example.invalid", "https://Overlay.example.invalid", "https://user@overlay.example.invalid",
		origin + "/", origin + "/path", origin + ":443", origin + ":8443", origin + "?", origin + "#",
		"https://8.8.4.4", "https://[2606:4700:4700::1111]", "https://host", "https://host.localhost",
		origin + ".", "https://host..invalid", "https://host.123", "https://host.1abc", "https://host_name.invalid",
		"https://-host.invalid", "https://host-.invalid", "https://h\u00f6st.invalid", "https://" + maxLabel + "a.invalid", maxOrigin + "b",
	} {
		if policy.ValidNetBirdReturnTarget(invalid, address) {
			t.Errorf("invalid return origin accepted: %q", invalid)
		}
	}
	for _, invalid := range []string{
		"", " ", "8.8.4.4 ", "08.8.4.4", "8.8.4.4:443", "8.8.4.4%eth0", "8.8.4", "8.8.4.256", "host.invalid",
		"2606:4700:4700::1111", "::ffff:8.8.4.4", syntheticReturnIP(0, 1, 2, 3), syntheticReturnIP(10, 1, 2, 3), syntheticReturnIP(100, 64, 0, 1), "127.0.0.1", syntheticReturnIP(169, 254, 169, 254),
		syntheticReturnIP(172, 16, 0, 1), syntheticReturnIP(192, 0, 0, 1), "192.0.2.1", syntheticReturnIP(192, 168, 1, 1), syntheticReturnIP(198, 18, 0, 1), "198.51.100.1", "203.0.113.1",
		"224.0.0.1", syntheticReturnIP(240, 0, 0, 1), syntheticReturnIP(255, 255, 255, 255),
	} {
		if policy.ValidNetBirdReturnTarget(origin, invalid) {
			t.Errorf("invalid return address accepted: %q", invalid)
		}
	}
}

func TestRestrictedNetBirdDirectReturnSigningBindsExactManagedPeer(t *testing.T) {
	p, now, _ := restrictedNetBirdFixture(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const field, address = "direct_return_ipv4", "8.8.4.4"
	for _, test := range []struct {
		name  string
		value any
		want  bool
	}{
		{"granted", address, true}, {"legacy-origin-without-grant", nil, true},
		{"legacy-origin-with-grant", address, false}, {"plain-direct", address, false},
		{"vless", address, false}, {"missing-capability", address, false}, {"foreign", address, false},
		{"root", address, false}, {"alias", address, false}, {"null", nil, false}, {"empty", "", false},
		{"number", 4, false}, {"array", []string{address}, false}, {"private", syntheticReturnIP(10, 0, 0, 1), false},
		{"mapped", "::ffff:8.8.4.4", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			q := p
			if test.name == "plain-direct" || test.name == "vless" || test.name == "missing-capability" {
				q.RequiredCapabilities = slices.DeleteFunc(slices.Clone(p.RequiredCapabilities), func(v string) bool { return v == policy.NetBirdRestricted })
			}
			replaceAdaptivePolicyEngine(t, &q, func(root map[string]any) {
				nodes := root["outbounds"].([]any)
				mesh := nodes[len(nodes)-1].(map[string]any)
				mesh[field] = test.value
				switch test.name {
				case "legacy-origin-without-grant", "legacy-origin-with-grant":
					mesh["management_url"] = "https://8.8.4.4:8443"
					if test.want {
						delete(mesh, field)
					}
				case "plain-direct", "vless":
					delete(mesh, "restricted_detour")
					if test.name == "vless" {
						mesh["connection_mode"], mesh["detour"] = "vless", "gateway"
					}
				case "foreign":
					delete(mesh, field)
					nodes[len(nodes)-3].(map[string]any)[field] = address
				case "root":
					delete(mesh, field)
					root[field] = address
				case "alias":
					mesh["directReturnIPv4"] = address
				}
			})
			raw, err := json.Marshal(q)
			if err != nil {
				t.Fatal(err)
			}
			wire, err := policy.Sign(raw, "fixture-root", key, q.TargetDevice, q.Revision, now)
			if !test.want {
				if err == nil || wire != "" {
					t.Fatal("invalid return grant signed")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got, err := policy.VerifyBound(wire, map[string]*ecdsa.PublicKey{"fixture-root": &key.PublicKey}, q.TargetDevice, q.KeyThumbprint, now)
			if err != nil || got.EngineConfigB64 != q.EngineConfigB64 || got.ContentHash != q.ContentHash {
				t.Fatal("signed peer or return grant changed")
			}
		})
	}
}

func TestRestrictedNetBirdPolicyRequiresOneNegotiatedPeerAndVLESSExit(t *testing.T) {
	p, now, added := restrictedNetBirdFixture(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(q policy.Payload) (string, error) {
		raw, err := json.Marshal(q)
		if err != nil {
			t.Fatal(err)
		}
		return policy.Sign(raw, "fixture-root", key, q.TargetDevice, q.Revision, now)
	}
	wire, err := sign(p)
	if err != nil {
		t.Fatal("valid signed plan rejected", err)
	}
	got, err := policy.VerifyBound(wire, map[string]*ecdsa.PublicKey{"fixture-root": &key.PublicKey}, p.TargetDevice, p.KeyThumbprint, now)
	if err != nil || got.ContentHash != p.ContentHash || got.EngineConfigB64 != p.EngineConfigB64 {
		t.Fatal("restricted assignment changed")
	}
	deny := func(t *testing.T, q policy.Payload) {
		t.Helper()
		if body, err := sign(q); err == nil || body != "" {
			t.Fatal("issued an invalid plan")
		}
	}
	for _, key := range added {
		t.Run("without-"+key, func(t *testing.T) {
			q := p
			q.RequiredCapabilities = slices.DeleteFunc(slices.Clone(p.RequiredCapabilities), func(v string) bool { return v == key })
			deny(t, q)
		})
	}
	for _, test := range []string{"missing", "null", "empty", "case", "fold", "root", "foreign", "material", "other-mode", "direct", "prefix", "mixed", "udp", "fixed", "unexpected", "loop", "invalid-host", "clock", "missing-grant"} {
		t.Run(test, func(t *testing.T) {
			q := p
			replaceAdaptivePolicyEngine(t, &q, func(root map[string]any) {
				nodes := root["outbounds"].([]any)
				mesh := nodes[len(nodes)-1].(map[string]any)
				group := nodes[len(nodes)-2].(map[string]any)
				exit := nodes[len(nodes)-3].(map[string]any)
				switch test {
				case "missing":
					delete(mesh, "restricted_detour")
				case "null":
					mesh["restricted_detour"] = nil
				case "empty":
					mesh["restricted_detour"] = ""
				case "case":
					mesh["RESTRICTED_DETOUR"] = "gateway"
				case "fold":
					mesh[strings.Replace("restricted_detour", "i", "\u0131", 1)] = "gateway"
				case "root":
					root["restricted_detour"] = "gateway"
				case "foreign":
					exit["restricted_detour"] = "mesh"
				case "material":
					mesh["managed"].(map[string]any)["setupReference"] = ""
				case "other-mode":
					mesh["connection_mode"] = "vless"
				case "direct":
					mesh["restricted_detour"] = "direct"
				case "prefix":
					mesh["restricted_detour"] = "syn443_private"
				case "mixed":
					group["outbounds"] = []string{"gateway", "mesh"}
				case "udp":
					exit["network"] = "udp"
				case "fixed":
					mesh["detour"] = ""
				case "unexpected":
					mesh["auto"] = true
				case "loop":
					group["outbounds"] = []string{"gateway", "Pool_A"}
				case "invalid-host":
					mesh["hostname"] = "-invalid"
				case "clock":
					mesh["direct_ice_timeout_seconds"] = 31
				case "missing-grant":
					delete(root, "cellular_detection")
				}
			})
			deny(t, q)
		})
	}
}

func TestRestrictedNetBirdSigningRechecksAllCarrierDependencies(t *testing.T) {
	base, now, _ := restrictedNetBirdFixture(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		valid bool
	}{
		{"mixed-prefix", true}, {"four-hops", true}, {"five-hops", false},
		{"empty", false}, {"null", false}, {"missing", false}, {"case", false},
		{"self", false}, {"cycle", false}, {"peer", false}, {"adaptive", false},
		{"duplicate-member", false}, {"foreign-default", false}, {"selector-detour", false},
		{"shared-non-vless-exit", false}, {"urltest", false}, {"xhttp-download", false},
		{"h3-through-socks", true}, {"h3-through-mixed", false}, {"h2-through-mixed", true},
		{"depth-16", true}, {"depth-17", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := base
			replaceAdaptivePolicyEngine(t, &q, func(root map[string]any) {
				nodes := root["outbounds"].([]any)
				group := nodes[len(nodes)-2].(map[string]any)
				exit := nodes[len(nodes)-3].(map[string]any)
				entry := map[string]any{"type": "http", "tag": "entry", "server": "entry.example.invalid", "server_port": 443}
				socks := map[string]any{"type": "socks", "tag": "socks", "server": "socks.example.invalid", "server_port": 1080}
				prefix := map[string]any{"type": "selector", "tag": "prefix", "outbounds": []string{"entry", "socks"}, "default": "entry", "interrupt_exist_connections": false}
				nodes = append(nodes, entry, socks, prefix)
				exit["detour"] = "prefix"
				switch tc.name {
				case "four-hops", "five-hops":
					entry["detour"] = "socks"
					if tc.name == "five-hops" {
						socks["detour"] = "extra"
						nodes = append(nodes, map[string]any{"type": "http", "tag": "extra", "server": "extra.example.invalid", "server_port": 443})
					}
				case "empty":
					exit["detour"] = ""
				case "null":
					exit["detour"] = nil
				case "missing":
					entry["detour"] = "absent"
				case "case":
					entry["Detour"] = "managed"
				case "self":
					exit["detour"] = "gateway"
				case "cycle":
					entry["detour"] = "Pool_A"
				case "peer":
					entry["detour"] = "mesh"
				case "adaptive":
					entry["detour"] = "managed"
				case "duplicate-member":
					prefix["outbounds"] = []string{"entry", "entry"}
				case "foreign-default":
					prefix["default"] = "direct"
				case "selector-detour":
					prefix["detour"] = "entry"
				case "shared-non-vless-exit":
					group["outbounds"] = []string{"gateway", "prefix"}
				case "urltest":
					prefix["type"] = "urltest"
					delete(prefix, "default")
					prefix["url"] = "https://check.example.invalid/"
				case "xhttp-download":
					exit["transport"] = map[string]any{"type": "xhttp", "download": map[string]any{"detour": "socks", "server": "down.example.invalid", "server_port": 443}}
				case "h3-through-socks", "h3-through-mixed", "h2-through-mixed":
					alpn := []string{"h3", "h2"}
					if tc.name == "h2-through-mixed" {
						slices.Reverse(alpn)
					}
					if tc.name == "h3-through-socks" {
						exit["detour"] = "socks"
					}
					exit["transport"] = map[string]any{"type": "xhttp"}
					exit["tls"] = map[string]any{"enabled": true, "alpn": alpn}
				case "depth-16", "depth-17":
					// Pool_A -> gateway -> prefix -> entry already uses
					// four edges from the peer. Also visit the shared exit
					// on a short path first to exercise cached heights.
					count := 12
					if tc.name == "depth-17" {
						count++
					}
					prev := "gateway"
					for i := 0; i < count; i++ {
						name := fmt.Sprintf("nested-%d", i)
						nodes = append(nodes, map[string]any{"type": "selector", "tag": name, "outbounds": []string{prev}})
						prev = name
					}
					group["outbounds"] = []string{"gateway", prev}
				}
				root["outbounds"] = nodes
			})
			engine, err := base64.RawURLEncoding.Strict().DecodeString(q.EngineConfigB64)
			if err != nil || (configuration.ValidateAdaptiveIssuedEngine(engine) == nil) != tc.valid {
				t.Fatal("fixture differs from the managed issuer boundary")
			}
			raw, err := json.Marshal(q)
			if err != nil {
				t.Fatal(err)
			}
			wire, err := policy.Sign(raw, "fixture-root", key, q.TargetDevice, q.Revision, now)
			if (err == nil) != tc.valid || (wire != "") != tc.valid {
				t.Fatal("signing decision diverged from the managed issuer", err)
			}
		})
	}
}
