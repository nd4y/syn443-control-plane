package policy_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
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
		for _, field := range []string{"X-Note", "restricted_detour", "RESTRICTED_DETOUR", "restr\u0131cted_detour", "re\u017ftricted_detour"} {
			for _, location := range []string{"headers", "array"} {
				q := p
				replaceAdaptivePolicyEngine(t, &q, func(root map[string]any) {
					m := map[string]string{field: "restricted_detour"}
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
