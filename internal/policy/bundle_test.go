package policy

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"github.com/nd4y/syn443-control-plane/contracts"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"math/big"
	"strings"
	"testing"
	"time"
)

func sample(t *testing.T) ([]byte, Payload, time.Time) {
	t.Helper()
	now := time.UnixMilli(1800000000000)
	engine := []byte(`{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}`)
	sum := sha256.Sum256(engine)
	p := Payload{SchemaVersion: 1, Operation: "configure", Revision: 1, TargetDevice: "device-example", Audience: "syn443-device", IssuedAtMs: now.UnixMilli() - 1000, NotBeforeMs: now.UnixMilli() - 1000, RefreshAfterMs: now.UnixMilli() + 300000, OfflineUntilMs: now.UnixMilli() + 600000, RequiredCapabilities: []string{"engine-config.v1", "tun.lease.v1"}, AlgorithmRevision: "m1-local-v1", EngineConfigB64: base64.RawURLEncoding.EncodeToString(engine), ContentHash: hex.EncodeToString(sum[:]), Activation: Gate{TimeoutSeconds: 30, Checks: []Check{{ID: "internet", Type: "https_204", Target: "https://health.example.org/generate_204", Required: true}}}}
	raw, e := json.Marshal(p)
	if e != nil {
		t.Fatal(e)
	}
	return raw, p, now
}
func TestSignScopeAndRawES256(t *testing.T) {
	raw, _, now := sample(t)
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	envelope, e := Sign(raw, "test-root", key, "device-example", 1, now)
	if e != nil {
		t.Fatal(e)
	}
	parts := strings.Split(envelope, ".")
	signature, e := base64.RawURLEncoding.DecodeString(parts[2])
	if e != nil || len(signature) != 64 {
		t.Fatal("signature size")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(&key.PublicKey, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
		t.Fatal("invalid ES256")
	}
	if _, e = Verify(envelope, map[string]*ecdsa.PublicKey{"test-root": &key.PublicKey}, "device-example", now); e != nil {
		t.Fatal(e)
	}
	if _, e = Verify(envelope, map[string]*ecdsa.PublicKey{}, "device-example", now); e == nil {
		t.Fatal("missing trusted publication root")
	}
	if _, e = Verify(envelope, map[string]*ecdsa.PublicKey{"test-root": &key.PublicKey}, "another-device", now); e == nil {
		t.Fatal("cross-device publication")
	}
	if _, e = Sign(raw, "test-root", key, "another-device", 1, now); e == nil {
		t.Fatal("scope bypass")
	}
	if _, e = Sign(raw, "test-root", key, "device-example", 2, now); e == nil {
		t.Fatal("revision bypass")
	}
	if _, e = Inspect(envelope, "device-example"); e != nil {
		t.Fatal(e)
	}
	if _, e = Inspect(envelope, "another-device"); e == nil {
		t.Fatal("recipient mismatch")
	}
	for _, bad := range []string{"", "a.b", "a.!.c", "a.e30.c", strings.Repeat("a", MaxBundle+1)} {
		if _, e = Inspect(bad, "device-example"); e == nil {
			t.Fatal("malformed envelope accepted")
		}
	}
}

func TestReserveProbeCooldownRequiresSignedKeyBoundFailover(t *testing.T) {
	_, baseline, now := sample(t)
	p := baseline
	engine := []byte(`{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"},"route_failover":{}}`)
	sum := sha256.Sum256(engine)
	p.SchemaVersion = 2
	p.KeyThumbprint = base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	p.EngineConfigB64, p.ContentHash = base64.RawURLEncoding.EncodeToString(engine), hex.EncodeToString(sum[:])
	p.RequiredCapabilities = append(p.RequiredCapabilities, "policy.keybound.v2", "route.health.v1", "route.failover.v1", ReserveProbeCooldown)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(candidate Payload) (string, error) {
		raw, err := json.Marshal(candidate)
		if err != nil {
			t.Fatal(err)
		}
		return Sign(raw, "test-root", key, candidate.TargetDevice, candidate.Revision, now)
	}
	wire, err := sign(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = Verify(wire, map[string]*ecdsa.PublicKey{"test-root": &key.PublicKey}, p.TargetDevice, now); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Payload){
		func(x *Payload) { x.Operation = "release" },
		func(x *Payload) {
			x.RequiredCapabilities = append(x.RequiredCapabilities[:3:3], "route.failover.v1", ReserveProbeCooldown)
		},
		func(x *Payload) { x.EngineConfigB64, x.ContentHash = baseline.EngineConfigB64, baseline.ContentHash },
		func(x *Payload) {
			x.SchemaVersion, x.KeyThumbprint = 1, ""
			x.RequiredCapabilities = append(x.RequiredCapabilities[:2:2], "route.health.v1", "route.failover.v1", ReserveProbeCooldown)
		},
	} {
		candidate := p
		change(&candidate)
		if _, err := sign(candidate); err == nil {
			t.Fatal("an invalid reserve probe rollout envelope was signed")
		}
	}
}

func TestExitCheckRequiresMatchingCapabilityOnKeyBoundConfiguration(t *testing.T) {
	_, baseline, now := sample(t)
	engine := []byte(`{"outbounds":[{"type":"direct","tag":"direct"}],"route_checks":[{"outbound":"direct","checks":[{"method":"https_exit_ip","target":"https://health.example.invalid/address","expected_ip":"192.0.2.9"}]}]}`)
	sum := sha256.Sum256(engine)
	qualified := baseline
	qualified.SchemaVersion = 2
	qualified.KeyThumbprint = base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	qualified.EngineConfigB64, qualified.ContentHash = base64.RawURLEncoding.EncodeToString(engine), hex.EncodeToString(sum[:])
	qualified.RequiredCapabilities = append(append([]string{}, baseline.RequiredCapabilities...), "policy.keybound.v2", "route.health.v1", RouteExitIP)
	if err := qualified.Validate(now); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Payload){
		func(p *Payload) { p.Operation = "release" },
		func(p *Payload) {
			p.RequiredCapabilities = append([]string{}, qualified.RequiredCapabilities[:len(qualified.RequiredCapabilities)-1]...)
		},
		func(p *Payload) { p.EngineConfigB64, p.ContentHash = baseline.EngineConfigB64, baseline.ContentHash },
	} {
		candidate := qualified
		change(&candidate)
		if candidate.Validate(now) == nil {
			t.Fatal("exit proof escaped the capability or scope fence")
		}
	}
}

func TestVersionTwoPublicationBindsClientOwnedKey(t *testing.T) {
	_, p, now := sample(t)
	root, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	keys := map[string]*ecdsa.PublicKey{"fixture-root": &root.PublicKey}
	own := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	other := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	legacy, _ := json.Marshal(p)
	old, e := Sign(legacy, "fixture-root", root, p.TargetDevice, p.Revision, now)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = VerifyBound(old, keys, p.TargetDevice, own, now); e == nil {
		t.Fatal("legacy publication used as identity enrollment")
	}
	p.SchemaVersion = 2
	p.KeyThumbprint = own
	p.RequiredCapabilities = append(p.RequiredCapabilities, "policy.keybound.v2")
	raw, _ := json.Marshal(p)
	envelope, e := Sign(raw, "fixture-root", root, p.TargetDevice, p.Revision, now)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = VerifyBound(envelope, keys, p.TargetDevice, own, now); e != nil {
		t.Fatal(e)
	}
	if _, e = VerifyBound(envelope, keys, p.TargetDevice, other, now); e == nil {
		t.Fatal("delivery-chosen device ID substituted another client's policy")
	}
	for _, change := range []func(*Payload){func(v *Payload) { v.KeyThumbprint = "" }, func(v *Payload) { v.KeyThumbprint = strings.Repeat("x", 43) }, func(v *Payload) { v.RequiredCapabilities = v.RequiredCapabilities[:2] }, func(v *Payload) { v.SchemaVersion = 1 }, func(v *Payload) { v.SchemaVersion = 3 }} {
		v := p
		change(&v)
		raw, _ := json.Marshal(v)
		if _, e = Sign(raw, "fixture-root", root, v.TargetDevice, v.Revision, now); e == nil {
			t.Fatal("invalid key/version/capability combination")
		}
	}
}

func TestLockedDeviceSignatureFixture(t *testing.T) {
	raw, e := contracts.Files.ReadFile("v1/policy-device-signature.json")
	if e != nil {
		t.Fatal(e)
	}
	var f struct {
		Device    string `json:"device"`
		Now       int64  `json:"nowMs"`
		Root      string `json:"spkiHex"`
		Key       string `json:"deviceSpkiHex"`
		Header    string `json:"headerHex"`
		Payload   string `json:"payloadHex"`
		Signature string `json:"signatureHex"`
	}
	if e = json.Unmarshal(raw, &f); e != nil {
		t.Fatal(e)
	}
	decode := func(value string) []byte {
		t.Helper()
		v, e := hex.DecodeString(value)
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	root, e := x509.ParsePKIXPublicKey(decode(f.Root))
	if e != nil {
		t.Fatal(e)
	}
	device, e := x509.ParsePKIXPublicKey(decode(f.Key))
	if e != nil {
		t.Fatal(e)
	}
	jkt, e := identity.PublicJWK(device.(*ecdsa.PublicKey)).Thumbprint()
	if e != nil {
		t.Fatal(e)
	}
	parts := []string{}
	for _, v := range []string{f.Header, f.Payload, f.Signature} {
		parts = append(parts, base64.RawURLEncoding.EncodeToString(decode(v)))
	}
	p, e := VerifyBound(strings.Join(parts, "."), map[string]*ecdsa.PublicKey{"test-root": root.(*ecdsa.PublicKey)}, f.Device, jkt, time.UnixMilli(f.Now))
	if e != nil || p.KeyThumbprint != jkt {
		t.Fatal("cross-platform device-key fixture", e)
	}
}
func TestActivationHTTPSPortPreservesExactTarget(t *testing.T) {
	_, p, now := sample(t)
	const path = "/probe%2Fraw?check=a%2Bb&check=two+values"
	for _, host := range []string{"probe.example.invalid", "[2001:db8::7]"} {
		for _, suffix := range []string{"", ":1", ":443", ":8443", ":65535", ":", ":0", ":00000", ":65536", ":9999999999", ":-1", ":80:443"} {
			target := "https://" + host + suffix + path
			p.Activation.Checks[0].Target = target
			raw, err := json.Marshal(p)
			if err != nil {
				t.Fatal(err)
			}
			got, err := Decode(raw, now)
			switch suffix {
			case "", ":1", ":443", ":8443", ":65535":
				if err != nil || got.Activation.Checks[0].Target != target {
					t.Errorf("valid target rejected or changed: %s", target)
				}
			default:
				if err == nil {
					t.Errorf("invalid target accepted: %s", target)
				}
			}
		}
	}
}

func TestDecodeNegativeAndBoundary(t *testing.T) {
	raw, original, now := sample(t)
	if _, e := Decode(raw, now); e != nil {
		t.Fatal(e)
	}
	tests := []func(*Payload){func(p *Payload) { p.SchemaVersion = 2 }, func(p *Payload) { p.Revision = 0 }, func(p *Payload) { p.SecurityEpoch = -1 }, func(p *Payload) { p.RevocationFloor = 2 }, func(p *Payload) { p.Audience = "another-service" }, func(p *Payload) { p.IssuedAtMs = now.UnixMilli() + 300001 }, func(p *Payload) { p.NotBeforeMs = now.UnixMilli() + 1 }, func(p *Payload) { p.OfflineUntilMs = now.UnixMilli() }, func(p *Payload) { p.OfflineUntilMs = p.IssuedAtMs + 604800001 }, func(p *Payload) { p.ContentHash = strings.Repeat("0", 64) }, func(p *Payload) { p.RequiredCapabilities = []string{"remote.code"} }, func(p *Payload) { p.Activation.TimeoutSeconds = 121 }, func(p *Payload) { p.Activation.Checks = []Check{} }, func(p *Payload) { p.AlgorithmRevision = "remote" }}
	for i, change := range tests {
		p := original
		change(&p)
		bytes, _ := json.Marshal(p)
		if _, e := Decode(bytes, now); e == nil {
			t.Errorf("invalid case %d accepted", i)
		}
	}
	for _, check := range []Check{{ID: "x", Type: "shell", Target: "example.org", Required: true}, {ID: "x", Type: "https_204", Target: "http://health.example.org", Required: true}, {ID: "x", Type: "tcp_banner", Target: "example.org", Port: 22, Expected: "SSH-", Required: true}} {
		p := original
		p.Activation.Checks = []Check{check}
		bytes, _ := json.Marshal(p)
		if _, e := Decode(bytes, now); e == nil {
			t.Fatal("invalid gate accepted")
		}
	}
	p := original
	p.Activation.Checks = append(append([]Check{}, original.Activation.Checks...), Check{ID: "home", Type: "tcp_banner", Target: "home.example.org", Port: 22, Expected: "SSH-", Required: true})
	bytes, _ := json.Marshal(p)
	if _, e := Decode(bytes, now); e != nil {
		t.Fatal(e)
	}
}
func FuzzPolicyDecode(f *testing.F) {
	raw, err := contracts.Files.ReadFile("v1/policy-vectors.json")
	if err != nil {
		f.Fatal("fixture unavailable")
	}
	var fixture map[string]json.RawMessage
	if json.Unmarshal(raw, &fixture) != nil {
		f.Fatal("fixture invalid")
	}
	var encoded string
	if json.Unmarshal(fixture["payloadHex"], &encoded) != nil {
		f.Fatal("fixture payload")
	}
	valid, err := hex.DecodeString(encoded)
	if err != nil {
		f.Fatal("fixture hex")
	}
	f.Add(valid)
	f.Add([]byte(`{"revision":1,"revision":2}`))
	f.Add([]byte(`{"revision":1e10}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		p, err := Decode(raw, time.UnixMilli(1800000000000))
		if err != nil {
			return
		}
		clean, err := Canonical(raw)
		if err != nil {
			t.Fatal("accepted data failed canonicalization")
		}
		again, err := Canonical(clean)
		if err != nil || !bytes.Equal(clean, again) {
			t.Fatal("canonicalization not stable")
		}
		if p.Validate(time.UnixMilli(1800000000000)) != nil {
			t.Fatal("accepted data failed revalidation")
		}
	})
}

func TestCanonicalStrictJSON(t *testing.T) {
	for _, bad := range []string{`{"a":1,"\u0061":2}`, `{"a":1e2}`, `{"a":1.0}`, `{"a":9007199254740992}`, `{} {}`, `{"a":[1,]}`, `{"a":"\ud800"}`, strings.Repeat("[", 26) + strings.Repeat("]", 26)} {
		if _, e := Canonical([]byte(bad)); e == nil {
			t.Fatal("nonconforming JSON accepted")
		}
	}
	canonical, e := Canonical([]byte(` {"z":"<>&", "a":0} `))
	if e != nil || string(canonical) != `{"a":0,"z":"<>&"}` {
		t.Fatal("canonical mismatch")
	}
	raw, _, now := sample(t)
	raw = append(raw[:len(raw)-1], []byte(`,"unknown":true}`)...)
	if _, e = Decode(raw, now); e == nil {
		t.Fatal("unknown field accepted")
	}
}

func TestSignerRejectsPanelNamesInRoutesAndAdaptiveCatalogues(t *testing.T) {
	_, baseline, now := sample(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, adaptive := range []bool{false, true} {
		p := baseline
		p.SchemaVersion = 2
		p.KeyThumbprint = identity.Hash([]byte("fixture-recipient"))
		p.RequiredCapabilities = append(p.RequiredCapabilities, "policy.keybound.v2")
		if adaptive {
			p.AlgorithmRevision = AdaptiveTCPAlgorithm
			p.RequiredCapabilities = append(p.RequiredCapabilities, "route.health.v1", RouteDecision, RouteAdaptiveTCP)
		}
		for _, kind := range []string{"http", "panel.x-ui", "PANEL.3X-UI", " x-ui ", "3x-u\u0131"} {
			// Keep the panel name in a label. Only the type controls admission.
			hop := `{"type":"` + kind + `","tag":"panel.x-ui","server":"proxy.example.invalid","server_port":443}`
			engine := []byte(`{"outbounds":[` + hop + `],"route":{"final":"panel.x-ui"}}`)
			if adaptive {
				catalogue := base64.RawURLEncoding.EncodeToString([]byte(`{"proxy":` + hop + `}`))
				engine = []byte(`{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"},"adaptive_routes":{"catalogueB64":"` + catalogue + `"}}`)
			}
			sum := sha256.Sum256(engine)
			p.EngineConfigB64 = base64.RawURLEncoding.EncodeToString(engine)
			p.ContentHash = hex.EncodeToString(sum[:])
			raw, err := json.Marshal(p)
			if err != nil {
				t.Fatal(err)
			}
			wire, err := Sign(raw, "fixture-root", key, p.TargetDevice, p.Revision, now)
			if kind == "http" {
				if err != nil || wire == "" {
					t.Fatalf("imported HTTP transport rejected (adaptive=%t): %v", adaptive, err)
				}
			} else if err == nil || wire != "" || p.Validate(now) == nil {
				t.Fatalf("panel %q admitted as transport (adaptive=%t)", kind, adaptive)
			}
		}
	}
}

func TestSignerRequiresOneNegotiatedManagedOverlay(t *testing.T) {
	_, p, now := sample(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p.SchemaVersion = 2
	p.KeyThumbprint = identity.Hash([]byte("fixture-recipient"))
	p.RequiredCapabilities = append(p.RequiredCapabilities, "policy.keybound.v2")
	node := `{"type":"netbird","tag":"mesh","management_url":"https://api.example.invalid","managed":{"overlayId":"mesh","resourceId":"resource-a","networkId":"network-a","identityEpoch":1,"setupReference":"` + identity.Hash([]byte("fixture-reference")) + `","setupVersion":1}}`
	setEngine := func(items string) {
		engine := []byte(`{"outbounds":[` + items + `],"route":{"final":"mesh"}}`)
		sum := sha256.Sum256(engine)
		p.EngineConfigB64 = base64.RawURLEncoding.EncodeToString(engine)
		p.ContentHash = hex.EncodeToString(sum[:])
	}
	sign := func() (string, error) {
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		return Sign(raw, "fixture-root", key, p.TargetDevice, p.Revision, now)
	}
	setEngine(node)
	if err := p.Validate(now); err != nil {
		t.Fatal("legacy owner template must still reach the broker", err)
	}
	if wire, err := sign(); err == nil || wire != "" {
		t.Fatal("unnegotiated overlay signed")
	}
	p.RequiredCapabilities = append(p.RequiredCapabilities, "overlay.credentials.v1")
	wire, err := sign()
	if err != nil {
		t.Fatal("single overlay rejected", err)
	}
	got, err := VerifyBound(wire, map[string]*ecdsa.PublicKey{"fixture-root": &key.PublicKey}, p.TargetDevice, p.KeyThumbprint, now)
	if err != nil || got.EngineConfigB64 != p.EngineConfigB64 || got.ContentHash != p.ContentHash {
		t.Fatal("managed wire bytes changed", err)
	}
	for _, unbound := range []string{
		strings.Replace(node, `"setupVersion":1`, `"setupVersion":0`, 1),
		strings.Replace(node, `"identityEpoch":1`, `"identityEpoch":"1"`, 1),
		strings.Replace(node, identity.Hash([]byte("fixture-reference")), "", 1),
		strings.Replace(node, "https://", "http://", 1),
	} {
		setEngine(unbound)
		if wire, err := sign(); err == nil || wire != "" {
			t.Fatal("invalid or unmaterialized overlay signed")
		}
	}
	for _, bad := range []string{
		node + "," + node,
		node + "," + strings.NewReplacer("network-a", "network-b", "mesh", "other").Replace(node),
		node + `,{"type":"tailscale","tag":"another"}`,
		strings.Replace(node, "netbird", "overlay.netbird", 1),
		strings.Replace(node, "management_url", "MANAGEMENT_URL", 1),
		`{"type":"direct","managed":{}}`,
	} {
		setEngine(bad)
		if p.Validate(now) == nil {
			t.Fatal("invalid overlay template admitted")
		}
		if wire, err := sign(); err == nil || wire != "" {
			t.Fatal("invalid overlay signed")
		}
	}
}
