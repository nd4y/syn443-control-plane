package supportdiagnostic

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/contracts"
	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/routecheck"
	"github.com/nd4y/syn443-control-plane/internal/subscriptions"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

type routeAssignmentFixture struct {
	payload policy.Payload
	request Request
	active  ActivePolicy
	now     time.Time
	signer  *ecdsa.PrivateKey
	roots   map[string]*ecdsa.PublicKey
}

func newRouteAssignmentFixture(t *testing.T) routeAssignmentFixture {
	t.Helper()
	now := time.Unix(1800000000, 0)
	profile := &routecheck.Profile{
		SchemaVersion: 2, ID: "synthetic-health", Revision: 4, DeadlineMs: 9000,
		Leaves: []routecheck.Leaf{
			{ID: "tls", Check: routecheck.Check{Method: "tls", Target: "https://health.example.invalid/"}},
			{ID: "tcp", Check: routecheck.Check{Method: "tcp", Target: "health.example.invalid:443"}},
		},
		Gates: []string{"tls"}, Stages: []routecheck.Expr{{Leaf: "tcp"}},
	}
	plan := configuration.NetworkPlan{
		SchemaVersion: 1,
		Graph: configuration.Graph{
			Profiles: map[string]configuration.ProfileReference{}, Chains: map[string]configuration.Chain{},
			Balancers: map[string]configuration.Balancer{}, Final: "direct",
		},
		Network: configuration.NetworkSettings{
			SchemaVersion: 1, RequiredNetworks: []string{"tcp"}, DNSFinal: "system", DNSStrategy: "prefer_ipv4",
			RouteChecks: []configuration.OutboundCheckPlan{{Outbound: "direct", Required: true, Profile: profile}},
		},
		Activation: policy.Gate{TimeoutSeconds: 30, Checks: []policy.Check{
			{ID: "internet", Type: "https_204", Target: "https://health.example.invalid/", Required: true},
		}},
	}
	engine, err := configuration.CompileNetworkPlan(context.Background(), plan, func(configuration.ProfileReference) (subscriptions.Profile, error) {
		t.Fatal("direct fixture unexpectedly resolved an external source")
		return subscriptions.Profile{}, configuration.ErrInvalid
	})
	if err != nil {
		t.Fatal("could not build synthetic signed network plan", err)
	}
	p := policy.Payload{
		SchemaVersion: 2, Operation: "configure", Revision: 13, SecurityEpoch: 2, RevocationFloor: 1,
		TargetDevice: "synthetic-diagnostic-device", KeyThumbprint: identity.Hash([]byte("synthetic device key")),
		Audience: "syn443-device", IssuedAtMs: now.UnixMilli(), NotBeforeMs: now.UnixMilli(),
		RefreshAfterMs: now.Add(30 * time.Second).UnixMilli(), OfflineUntilMs: now.Add(time.Hour).UnixMilli(),
		RequiredCapabilities: []string{"engine-config.v1", "tun.lease.v1", "policy.keybound.v2", "route.health.v1", policy.RouteCheckPlanV2},
		AlgorithmRevision:    policy.BaselineAlgorithm, ContentHash: engine.ContentHash,
		EngineConfigB64: base64.RawURLEncoding.EncodeToString(engine.EngineConfig), Activation: engine.Activation,
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("could not generate synthetic signing key", err)
	}
	return routeAssignmentFixture{
		payload: p, request: Request{
			SchemaVersion: 1, TargetDevice: p.TargetDevice, Action: Action, TTLSeconds: 120,
			RouteRef: RouteReference{
				PolicyRevision: p.Revision, ContentHash: p.ContentHash, OutboundTag: "direct",
				ProfileID: profile.ID, ProfileRevision: profile.Revision,
			},
		},
		active: ActivePolicy{DeviceID: p.TargetDevice, KeyThumbprint: p.KeyThumbprint, Revision: p.Revision, ContentHash: p.ContentHash},
		now:    now, signer: key, roots: map[string]*ecdsa.PublicKey{"synthetic-root": &key.PublicKey},
	}
}

func (f routeAssignmentFixture) sign(t *testing.T) string {
	t.Helper()
	raw, err := json.Marshal(f.payload)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := policy.Sign(raw, "synthetic-root", f.signer, f.payload.TargetDevice, f.payload.Revision, f.now)
	if err != nil {
		t.Fatal("synthetic fixture failed policy signing", err)
	}
	return signed
}

func (f *routeAssignmentFixture) editEngine(t *testing.T, replace func(map[string]json.RawMessage)) {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(f.payload.EngineConfigB64)
	if err != nil {
		t.Fatal("invalid synthetic engine encoding")
	}
	var engine map[string]json.RawMessage
	if json.Unmarshal(raw, &engine) != nil {
		t.Fatal("invalid synthetic engine")
	}
	replace(engine)
	raw, err = json.Marshal(engine)
	if err != nil {
		t.Fatal("invalid altered synthetic engine")
	}
	sum := sha256.Sum256(raw)
	f.payload.ContentHash = hex.EncodeToString(sum[:])
	f.payload.EngineConfigB64 = base64.RawURLEncoding.EncodeToString(raw)
	f.active.ContentHash, f.request.RouteRef.ContentHash = f.payload.ContentHash, f.payload.ContentHash
}

func TestAssignedRouteDiagnosticRequestIsClosedAndBounded(t *testing.T) {
	f := newRouteAssignmentFixture(t)
	schemaRaw, err := contracts.Files.ReadFile("v1/support-assigned-route-diagnostic.schema.json")
	var definition any
	if err != nil || json.Unmarshal(schemaRaw, &definition) != nil {
		t.Fatal("missing closed request schema")
	}
	const id = "https://syn443.example.invalid/contracts/v1/support-assigned-route-diagnostic.schema.json"
	compiler := jsonschema.NewCompiler()
	if compiler.AddResource(id, definition) != nil {
		t.Fatal("invalid schema resource")
	}
	schema, err := compiler.Compile(id)
	if err != nil {
		t.Fatal("invalid closed request schema")
	}
	raw, err := json.Marshal(f.request)
	var shape any
	if err != nil || json.Unmarshal(raw, &shape) != nil || schema.Validate(shape) != nil {
		t.Fatal("synthetic request disagrees with schema")
	}
	if decoded, err := DecodeRequest(raw); err != nil || decoded != f.request {
		t.Fatal("synthetic request failed typed decode")
	}
	wire := string(raw)
	closed := map[string]string{
		"free endpoint":       strings.Replace(wire, `"routeRef":{`, `"routeRef":{"target":"https://example.invalid",`, 1),
		"leaf only":           strings.Replace(wire, `"routeRef":{`, `"routeRef":{"leafId":"tls",`, 1),
		"method override":     strings.Replace(wire, `"routeRef":{`, `"routeRef":{"method":"tcp",`, 1),
		"timeout override":    strings.Replace(wire, `"routeRef":{`, `"routeRef":{"deadlineMs":1000,`, 1),
		"shell payload":       strings.Replace(wire, `"routeRef":{`, `"shell":"synthetic","routeRef":{`, 1),
		"wrong purpose":       strings.Replace(wire, Action, "runtime.status.v1", 1),
		"null reference":      wire[:strings.Index(wire, `"routeRef":{`)] + `"routeRef":null}`,
		"absent profile ID":   strings.Replace(wire, `"profileId":"synthetic-health",`, "", 1),
		"upper-case field":    strings.Replace(wire, `"profileId"`, `"PROFILEID"`, 1),
		"invalid target":      strings.Replace(wire, `"outboundTag":"direct"`, `"outboundTag":"https://example.invalid/"`, 1),
		"too short TTL":       strings.Replace(wire, `"ttlSeconds":120`, `"ttlSeconds":59`, 1),
		"too long TTL":        strings.Replace(wire, `"ttlSeconds":120`, `"ttlSeconds":901`, 1),
		"large policy number": strings.Replace(wire, `"policyRevision":13`, `"policyRevision":9007199254740992`, 1),
	}
	for name, invalid := range closed {
		t.Run(name, func(t *testing.T) {
			if invalid == wire || json.Unmarshal([]byte(invalid), &shape) != nil || schema.Validate(shape) == nil {
				t.Fatal("closed schema accepted a foreign or changed field")
			}
			if _, err := DecodeRequest([]byte(invalid)); err == nil {
				t.Fatal("Go decoder accepted invalid field")
			}
		})
	}
	for name, invalid := range map[string]string{
		"duplicate":    strings.Replace(wire, `"profileRevision":4`, `"profileRevision":4,"profileRevision":4`, 1),
		"decimal":      strings.Replace(wire, `"profileRevision":4`, `"profileRevision":4.0`, 1),
		"trailing":     wire + "{}",
		"beyond bytes": strings.Repeat(" ", MaxDocumentBytes) + wire,
	} {
		t.Run(name, func(t *testing.T) {
			if invalid == wire {
				t.Fatal("synthetic mutation did not alter the request")
			}
			if _, err := DecodeRequest([]byte(invalid)); err == nil {
				t.Fatal("Go decoder did not enforce strict and bounded JSON")
			}
		})
	}
}

func TestAssignedRouteDiagnosticRequiresAuthenticActiveRecipientAndExactReference(t *testing.T) {
	f := newRouteAssignmentFixture(t)
	signed := f.sign(t)
	if expiry, err := VerifyActiveRouteReference(signed, f.roots, f.active, f.request, f.now); err != nil || expiry != f.payload.OfflineUntilMs {
		t.Fatal("actual signed compiled profile was not accepted")
	}
	for _, tt := range []struct {
		name   string
		change func(*routeAssignmentFixture)
	}{
		{"device", func(f *routeAssignmentFixture) { f.active.DeviceID = "synthetic-other-device" }},
		{"device and request", func(f *routeAssignmentFixture) {
			f.active.DeviceID, f.request.TargetDevice = "synthetic-other-device", "synthetic-other-device"
		}},
		{"key", func(f *routeAssignmentFixture) { f.active.KeyThumbprint = identity.Hash([]byte("other synthetic key")) }},
		{"revision", func(f *routeAssignmentFixture) { f.request.RouteRef.PolicyRevision++ }},
		{"revision and active", func(f *routeAssignmentFixture) { f.request.RouteRef.PolicyRevision++; f.active.Revision++ }},
		{"different config", func(f *routeAssignmentFixture) { f.active.ContentHash = strings.Repeat("0", 64) }},
		{"different config and active", func(f *routeAssignmentFixture) {
			f.active.ContentHash = strings.Repeat("0", 64)
			f.request.RouteRef.ContentHash = f.active.ContentHash
		}},
		{"display index", func(f *routeAssignmentFixture) { f.request.RouteRef.OutboundTag = "route-1" }},
		{"profile ID", func(f *routeAssignmentFixture) { f.request.RouteRef.ProfileID = "another-profile" }},
		{"profile revision", func(f *routeAssignmentFixture) { f.request.RouteRef.ProfileRevision++ }},
		{"no roots", func(f *routeAssignmentFixture) { f.roots = nil }},
		{"expired policy", func(f *routeAssignmentFixture) { f.now = time.UnixMilli(f.payload.OfflineUntilMs) }},
		{"not active yet", func(f *routeAssignmentFixture) { f.now = f.now.Add(-time.Millisecond) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			changed := f
			tt.change(&changed)
			if expiry, err := VerifyActiveRouteReference(signed, changed.roots, changed.active, changed.request, changed.now); err == nil || expiry != 0 {
				t.Fatal("substituted or obsolete route authority was accepted")
			}
		})
	}
	badSignature := signed[:strings.LastIndexByte(signed, '.')+1] + strings.Repeat("A", 86)
	if expiry, err := VerifyActiveRouteReference(badSignature, f.roots, f.active, f.request, f.now); err == nil || expiry != 0 {
		t.Fatal("invalid signature was accepted")
	}
}

func TestAssignedRouteDiagnosticRejectsSignedVariablePathsAndUnnamedChecks(t *testing.T) {
	for _, test := range []struct{ name, outbounds string }{
		{"selector", `[{"type":"selector","tag":"direct","outbounds":["secondary"]},{"type":"direct","tag":"secondary"}]`},
		{"netbird", `[{"type":"syn443-netbird","tag":"direct"}]`},
		{"adaptive detour", `[{"type":"socks","tag":"direct","detour":"dynamic"},{"type":"syn443-adaptive","tag":"dynamic"}]`},
		{"missing detour", `[{"type":"socks","tag":"direct","detour":"missing"}]`},
		{"duplicate route", `[{"type":"direct","tag":"direct"},{"type":"direct","tag":"direct"}]`},
		{"implicit direct fallback", `[{"type":"socks","tag":"different"},{"type":"direct","tag":"fallback"}]`},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newRouteAssignmentFixture(t)
			f.editEngine(t, func(engine map[string]json.RawMessage) { engine["outbounds"] = json.RawMessage(test.outbounds) })
			signed := f.sign(t)
			if expiry, err := VerifyActiveRouteReference(signed, f.roots, f.active, f.request, f.now); err == nil || expiry != 0 {
				t.Fatal("signed but unsupported route was accepted")
			}
		})
	}
	f := newRouteAssignmentFixture(t)
	f.editEngine(t, func(engine map[string]json.RawMessage) {
		engine["route_checks"] = json.RawMessage(`[{"outbound":"direct","required":true,"checks":[{"method":"tcp","target":"health.example.invalid:443"}]}]`)
	})
	f.payload.RequiredCapabilities = []string{"engine-config.v1", "tun.lease.v1", "policy.keybound.v2", "route.health.v1"}
	if expiry, err := VerifyActiveRouteReference(f.sign(t), f.roots, f.active, f.request, f.now); err == nil || expiry != 0 {
		t.Fatal("an unnamed legacy check was accepted")
	}
}
