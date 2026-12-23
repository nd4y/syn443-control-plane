package enrollment

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

func TestPreparedHTTPSStatusBindsExactPredicateToDeviceCapability(t *testing.T) {
	prepared, p, now := configuredPreparation(t)
	graph, err := configuration.CompileGraph(configuration.Graph{Profiles: map[string]configuration.ProfileReference{}, Chains: map[string]configuration.Chain{}, Balancers: map[string]configuration.Balancer{}, Final: "direct"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	check := configuration.OutboundCheck{Method: "https_status", Target: "https://service.example.invalid/health", HTTPMethod: "HEAD", ExpectedStatus: 202}
	prepared.EngineConfig, err = configuration.CompileNetwork(graph, configuration.NetworkSettings{SchemaVersion: 1, RequiredNetworks: []string{"tcp"}, DNSFinal: "system", DNSStrategy: "prefer_ipv4",
		RouteChecks: []configuration.OutboundCheckPlan{{Outbound: "direct", Required: true, Checks: []configuration.OutboundCheck{
			check, {Method: "https_204", Target: "https://service.example.invalid/empty"},
		}}}})
	if err != nil {
		t.Fatal(err)
	}
	prepared.RequiredCapabilities = []string{"route.health.v1", policy.RouteHTTPSStatus}
	base := append(slices.Clone(p.RequiredCapabilities), "route.health.v1")
	before, _ := json.Marshal(p)
	if err := applyPreparedConfiguration(&p, prepared, base, now); !errors.Is(err, ErrDenied) {
		t.Fatal("unavailable primitive was issued", err)
	}
	after, _ := json.Marshal(p)
	if !bytes.Equal(before, after) {
		t.Fatal("denial changed the previous assignment")
	}
	if err := applyPreparedConfiguration(&p, prepared, append(base, policy.RouteHTTPSStatus), now); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(p.RequiredCapabilities, policy.RouteHTTPSStatus) || p.Validate(now) != nil {
		t.Fatal("invalid qualified assignment")
	}
	p.RequiredCapabilities = slices.DeleteFunc(slices.Clone(p.RequiredCapabilities), func(c string) bool { return c == policy.RouteHTTPSStatus })
	if p.Validate(now) == nil {
		t.Fatal("wire predicate survived removing the signed capability")
	}
}

func TestRequiredStatusOnlyCannotBypassPreparedOrSignedPolicy(t *testing.T) {
	prepared, payload, now := configuredPreparation(t)
	prepared.EngineConfig = json.RawMessage(`{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"},"route_checks":[{"outbound":"direct","required":false,"checks":[{"method":"https_status","target":"https://service.example.invalid/health","http_method":"HEAD","expected_status":302}]}]}`)
	prepared.RequiredCapabilities = []string{"route.health.v1", policy.RouteHTTPSStatus}
	available := append(slices.Clone(payload.RequiredCapabilities), prepared.RequiredCapabilities...)
	if err := applyPreparedConfiguration(&payload, prepared, available, now); err != nil {
		t.Fatal("optional status observation denied", err)
	}
	root, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(p policy.Payload) (string, error) {
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		return policy.Sign(raw, "fixture-root", root, p.TargetDevice, p.Revision, now)
	}
	if signed, err := sign(payload); err != nil || signed == "" {
		t.Fatal("optional status policy could not be signed", err)
	}
	before, _ := json.Marshal(payload)
	prepared.EngineConfig = bytes.Replace(prepared.EngineConfig, []byte(`"required":false`), []byte(`"required":true`), 1)
	if err := applyPreparedConfiguration(&payload, prepared, available, now); !errors.Is(err, identity.ErrInvalid) {
		t.Fatal("required status-only row passed the prepared engine boundary", err)
	}
	if after, _ := json.Marshal(payload); !bytes.Equal(before, after) {
		t.Fatal("denial changed the previous assignment")
	}
	// Recompute the content hash so signing must reject the predicate itself.
	sum := sha256.Sum256(prepared.EngineConfig)
	payload.ContentHash = hex.EncodeToString(sum[:])
	payload.EngineConfigB64 = base64.RawURLEncoding.EncodeToString(prepared.EngineConfig)
	if signed, err := sign(payload); err == nil || signed != "" {
		t.Fatal("required status-only row signed outside the preparation path")
	}
}
