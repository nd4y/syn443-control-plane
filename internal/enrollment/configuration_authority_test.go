package enrollment

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/subscriptions"
)

type fixtureConfigurationAuthority func(context.Context, ConfigurationTarget, time.Time) (*PreparedConfiguration, error)

func (f fixtureConfigurationAuthority) Prepare(ctx context.Context, target ConfigurationTarget, now time.Time) (*PreparedConfiguration, error) {
	return f(ctx, target, now)
}

type fixtureConfigurationFence struct {
	calls int
	lock  func(context.Context, *sql.Tx, time.Time) error
}

func (f *fixtureConfigurationFence) Lock(ctx context.Context, tx *sql.Tx, now time.Time) error {
	f.calls++
	if f.lock != nil {
		return f.lock(ctx, tx, now)
	}
	return nil
}

func compiledFixtureNetwork(t *testing.T) json.RawMessage {
	t.Helper()
	graph, err := configuration.CompileGraph(configuration.Graph{Profiles: map[string]configuration.ProfileReference{"egress": {SourceID: "source", ProfileID: "source_profile"}}, Final: "egress"}, func(ref configuration.ProfileReference) (subscriptions.Profile, error) {
		if ref.SourceID != "source" || ref.ProfileID != "source_profile" {
			return subscriptions.Profile{}, configuration.ErrInvalid
		}
		return subscriptions.Profile{ID: ref.ProfileID, Kind: "http", Outbound: json.RawMessage(`{"type":"http","tag":"source_profile","server":"proxy.example.invalid","server_port":443}`)}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := configuration.CompileNetwork(graph, configuration.NetworkSettings{SchemaVersion: 1, RequiredNetworks: []string{"tcp"}, DNSFinal: "system", DNSStrategy: "prefer_ipv4"})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func configuredPayload() (policy.Payload, time.Time) {
	now := time.Unix(1800000000, 0)
	p := policy.Payload{SchemaVersion: 2, Operation: "configure", Revision: 3, SecurityEpoch: 2, TargetDevice: "synthetic-device", KeyThumbprint: identity.Hash([]byte("synthetic key")), Audience: "syn443-device", IssuedAtMs: now.UnixMilli(), NotBeforeMs: now.UnixMilli(), RefreshAfterMs: now.UnixMilli() + 30000, OfflineUntilMs: now.UnixMilli() + 3600000, RequiredCapabilities: []string{"engine-config.v1", "tun.lease.v1", "policy.keybound.v2"}, AlgorithmRevision: "m1-local-v1"}
	return p, now
}
func configuredPreparation(t *testing.T) (*PreparedConfiguration, policy.Payload, time.Time) {
	t.Helper()
	p, now := configuredPayload()
	return &PreparedConfiguration{EngineConfig: compiledFixtureNetwork(t), Activation: policy.Gate{TimeoutSeconds: 30, Checks: []policy.Check{{ID: "public", Type: "https_204", Target: "https://health.example.invalid/generate_204", Required: true}}}, UntilMs: now.UnixMilli() + 60000, Fence: &fixtureConfigurationFence{}}, p, now
}

func TestPreparedConfigurationCannotChangeRecipientOrExtendGrantLease(t *testing.T) {
	prepared, p, now := configuredPreparation(t)
	original := p
	prepared.RequiredCapabilities = []string{"engine-config.v1"}
	if err := applyPreparedConfiguration(&p, prepared, p.RequiredCapabilities, now); err != nil {
		t.Fatal(err)
	}
	if p.TargetDevice != original.TargetDevice || p.KeyThumbprint != original.KeyThumbprint || p.Revision != original.Revision || p.Audience != original.Audience || p.SecurityEpoch != original.SecurityEpoch || p.AlgorithmRevision != original.AlgorithmRevision || p.OfflineUntilMs != prepared.UntilMs {
		t.Fatal("configuration escaped recipient or lease")
	}
	raw, err := base64.RawURLEncoding.DecodeString(p.EngineConfigB64)
	if err != nil || string(raw) != string(prepared.EngineConfig) || p.Validate(now) != nil || len(p.RequiredCapabilities) != 3 {
		t.Fatal("compiled document not bound")
	}
	prepared.Activation.Checks[0].Target = "https://changed.example.invalid"
	if p.Activation.Checks[0].Target == prepared.Activation.Checks[0].Target {
		t.Fatal("publisher retained mutable gate input")
	}
	prepared, p, now = configuredPreparation(t)
	prepared.UntilMs = p.OfflineUntilMs + 300000
	if applyPreparedConfiguration(&p, prepared, p.RequiredCapabilities, now) != nil || p.OfflineUntilMs != now.UnixMilli()+3600000 {
		t.Fatal("source preparation extended grant lease")
	}
}

func TestSharedGrantCannotEnableADeviceRolloutWithoutItsApprovedConfiguration(t *testing.T) {
	prepared, payload, now := configuredPreparation(t)
	prepared.EngineConfig = json.RawMessage(`{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"},"route_failover":{}}`)
	prepared.RequiredCapabilities = []string{"route.health.v1", "route.failover.v1", policy.ReserveProbeCooldown}
	available := append(append([]string(nil), payload.RequiredCapabilities...), prepared.RequiredCapabilities...)
	if err := applyPreparedConfiguration(&payload, prepared, available, now); err != nil {
		t.Fatal("approved device configuration could not add negotiated rollout capability", err)
	}
	payload.KeyThumbprint = ""
	grant := Grant{Issuer: "https://identity.example.invalid/realms/test", Subject: "synthetic-user",
		DeviceLimit: 2, Until: now.Add(time.Hour).Unix(), Template: payload}
	if err := grant.Validate(now); !errors.Is(err, identity.ErrInvalid) {
		t.Fatal("a shared template bypassed per-device rollout selection", err)
	}
	grant.Template.RequiredCapabilities = available[:len(available)-1]
	if err := grant.Validate(now); err != nil {
		t.Fatal("legacy grant with route checks was rejected", err)
	}
	prepared, payload, now = configuredPreparation(t)
	prepared.EngineConfig = json.RawMessage(`{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"},"route_checks":[{"outbound":"direct","checks":[{"method":"https_exit_ip","target":"https://health.example.invalid/address","expected_ip":"192.0.2.9"}]}]}`)
	prepared.RequiredCapabilities = []string{"route.health.v1", policy.RouteExitIP}
	available = append(append([]string(nil), payload.RequiredCapabilities...), prepared.RequiredCapabilities...)
	if err := applyPreparedConfiguration(&payload, prepared, available, now); err != nil {
		t.Fatal("approved device configuration could not add the exit check", err)
	}
	payload.KeyThumbprint = ""
	grant.Template = payload
	if err := grant.Validate(now); !errors.Is(err, identity.ErrInvalid) {
		t.Fatal("shared template bypassed per-device exit-check approval", err)
	}
}

func TestPreparedDecisionRevisionRequiresNegotiatedApprovedConfiguration(t *testing.T) {
	prepared, payload, now := configuredPreparation(t)
	prepared.EngineConfig = json.RawMessage(`{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"},"route_failover":{}}`)
	prepared.AlgorithmRevision = policy.ConfirmedFailoverAlgorithm
	prepared.RequiredCapabilities = []string{"route.health.v1", "route.failover.v1", policy.RouteDecision}
	available := append(append([]string(nil), payload.RequiredCapabilities...), prepared.RequiredCapabilities...)
	old := payload
	if err := applyPreparedConfiguration(&old, prepared, available[:len(available)-1], now); !errors.Is(err, ErrDenied) {
		t.Fatal("old device could receive an unsupported algorithm", err)
	}
	candidate := payload
	if err := applyPreparedConfiguration(&candidate, prepared, available, now); err != nil ||
		candidate.AlgorithmRevision != policy.ConfirmedFailoverAlgorithm || candidate.Validate(now) != nil {
		t.Fatal("per-device approval did not bind the algorithm to the payload", err)
	}
	candidate.KeyThumbprint = ""
	grant := Grant{Issuer: "https://identity.example.invalid/realms/test", Subject: "synthetic-user",
		DeviceLimit: 2, Until: now.Add(time.Hour).Unix(), Template: candidate}
	if err := grant.Validate(now); !errors.Is(err, identity.ErrInvalid) {
		t.Fatal("shared account grant bypassed per-device selection", err)
	}
	for _, variant := range []string{"", "external-program"} {
		bad := payload
		prepared.AlgorithmRevision = variant
		if err := applyPreparedConfiguration(&bad, prepared, available, now); err == nil {
			t.Fatal("an invalid revision and capability pair escaped preparation")
		}
	}
}

func TestPreparedNetworkRejectsHiddenDepthAndUnspecifiedPayloadBeforeSigning(t *testing.T) {
	nodes := []map[string]any{{"tag": "entry", "type": "direct"}}
	previous := "entry"
	for i := 0; i < 15; i++ {
		tag := "group_" + strconv.Itoa(i)
		nodes = append(nodes, map[string]any{"tag": tag, "type": "selector", "outbounds": []string{previous}, "default": previous})
		previous = tag
	}
	exit := map[string]any{"tag": "exit", "type": "vless", "server": "example.invalid", "server_port": 443,
		"uuid": "00000000-0000-0000-0000-000000000000", "detour": previous, "network": "tcp"}
	nodes = append(nodes, exit)
	check := func(valid bool) {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"outbounds": nodes, "route": map[string]any{"final": "exit"}})
		if err != nil || (validatePreparedNetwork(raw) == nil) != valid {
			t.Fatal("prepared network did not enforce Android transport bounds", err)
		}
	}
	check(true)
	exit["network"] = ""
	check(false)
	delete(exit, "network")
	check(true)
	nodes = append(nodes, map[string]any{"tag": "middle", "type": "socks", "server": "example.invalid", "server_port": 1080, "detour": previous})
	exit["detour"] = "middle"
	check(false)
}

func TestPreparedConfigurationRejectsUnfencedUnsupportedAndNativeAuthorityInputs(t *testing.T) {
	for index, change := range []func(*PreparedConfiguration){
		func(p *PreparedConfiguration) { p.Fence = nil }, func(p *PreparedConfiguration) { p.UntilMs = 0 }, func(p *PreparedConfiguration) { p.EngineConfig = nil }, func(p *PreparedConfiguration) { p.EngineConfig = json.RawMessage(strings.Repeat("x", 262145)) },
		func(p *PreparedConfiguration) { p.EngineConfig = json.RawMessage(`null`) }, func(p *PreparedConfiguration) { p.EngineConfig = json.RawMessage(`{}`) }, func(p *PreparedConfiguration) {
			p.EngineConfig = json.RawMessage(`{"outbounds":[],"route":{"final":"x"}}`)
		},
		func(p *PreparedConfiguration) {
			p.EngineConfig = json.RawMessage(`{"outbounds":[{"type":"direct","tag":"x"}],"route":{"final":"x"},"inbounds":[]}`)
		},
		func(p *PreparedConfiguration) {
			p.EngineConfig = json.RawMessage(`{"outbounds":[{"type":"exec","tag":"x"}],"route":{"final":"x"}}`)
		},
		func(p *PreparedConfiguration) {
			p.EngineConfig = json.RawMessage(`{"outbounds":[{"type":"direct","tag":"x"},{"type":"direct","tag":"x"}],"route":{"final":"x"}}`)
		},
		func(p *PreparedConfiguration) {
			p.EngineConfig = json.RawMessage(`{"outbounds":[{"type":"netbird","tag":"x","setup_key":"forbidden"}],"route":{"final":"x"}}`)
		},
		func(p *PreparedConfiguration) {
			p.EngineConfig = json.RawMessage(`{"outbounds":[{"type":"netbird","tag":"x","state_directory":"/foreign"}],"route":{"final":"x"}}`)
		},
		func(p *PreparedConfiguration) {
			p.EngineConfig = json.RawMessage(`{"outbounds":[{"type":"netbird","tag":"x","managed_namespace":"forbidden"}],"route":{"final":"x"}}`)
		},
		func(p *PreparedConfiguration) {
			p.EngineConfig = json.RawMessage(`{"outbounds":[{"type":"netbird","tag":"x","credential_pending":true}],"route":{"final":"x"}}`)
		},
		func(p *PreparedConfiguration) {
			p.EngineConfig = json.RawMessage(`{"outbounds":[{"type":"netbird","tag":"x","recover_existing":true}],"route":{"final":"x"}}`)
		},
		func(p *PreparedConfiguration) { p.RequiredCapabilities = []string{"unsupported"} }, func(p *PreparedConfiguration) {
			p.RequiredCapabilities = []string{"engine-config.v1", "engine-config.v1"}
		}, func(p *PreparedConfiguration) { p.RequiredCapabilities = make([]string, 17) },
		func(p *PreparedConfiguration) { p.Activation.Checks = nil }, func(p *PreparedConfiguration) { p.Activation.TimeoutSeconds = 121 },
	} {
		t.Run(time.Duration(index).String(), func(t *testing.T) {
			prepared, p, now := configuredPreparation(t)
			change(prepared)
			if applyPreparedConfiguration(&p, prepared, p.RequiredCapabilities, now) == nil {
				t.Fatal("invalid prepared configuration signed")
			}
		})
	}
	p, now := configuredPayload()
	if !errors.Is(applyPreparedConfiguration(&p, nil, p.RequiredCapabilities, now), ErrDenied) {
		t.Fatal("missing authority fell back")
	}
	for _, raw := range []string{`{"outbounds":[{"type":"direct","tag":null}],"route":{"final":"x"}}`, `{"outbounds":[{"type":"direct","tag":"x"}],"route":{"final":"missing"}}`, `{"outbounds":null}`, `{"outbounds":[{"type":"direct","tag":"x","tag":"y"}],"route":{"final":"y"}}`} {
		if validatePreparedNetwork([]byte(raw)) == nil {
			t.Fatal("ambiguous graph accepted")
		}
	}
}

func TestPreparedNetworkAdmitsOnlyOneExactManagedNetwork(t *testing.T) {
	const node = `{"type":"netbird","tag":"mesh","management_url":"https://api.example.invalid","managed":{"overlayId":"mesh","resourceId":"resource-a","networkId":"network-a","identityEpoch":1,"setupReference":"","setupVersion":0}}`
	engine := func(nodes string) []byte {
		return []byte(`{"outbounds":[` + nodes + `],"route":{"final":"mesh"}}`)
	}
	if err := validatePreparedNetwork(engine(node)); err != nil {
		t.Fatal("broker-ready node rejected", err)
	}
	for _, invalid := range []string{
		node + "," + strings.Replace(node, `"tag":"mesh"`, `"tag":"other"`, 1),
		node + "," + strings.NewReplacer("network-a", "network-b", "mesh", "second").Replace(node),
		strings.Replace(node, "netbird", "overlay.netbird", 1),
		strings.Replace(node, "managed", "Managed", 1),
		strings.Replace(node, "netbird", "direct", 1),
	} {
		if err := validatePreparedNetwork(engine(invalid)); err == nil {
			t.Fatal("prepared overlay ambiguity admitted")
		}
	}
}
