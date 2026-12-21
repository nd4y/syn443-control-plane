package policy_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

func TestRestrictedNetBirdPolicyRequiresOneNegotiatedPeerAndVLESSExit(t *testing.T) {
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
