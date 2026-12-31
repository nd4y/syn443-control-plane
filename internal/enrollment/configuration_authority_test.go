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

const preparedMeshNode = `{"type":"netbird","tag":"mesh","management_url":"https://api.example.invalid","managed":{"overlayId":"mesh","resourceId":"resource-a","networkId":"network-a","identityEpoch":1,"setupReference":"","setupVersion":0}}`

func TestPreparedNetworkAdmitsOnlyOneExactManagedNetwork(t *testing.T) {
	const node = preparedMeshNode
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

func TestPreparedStaticMeshRequiresPrivateDNSOnEverySelectedExit(t *testing.T) {
	graph, err := configuration.CompileGraph(configuration.Graph{
		Final:    "egress",
		Profiles: map[string]configuration.ProfileReference{"egress": {SourceID: "source", ProfileID: "source_profile"}},
		NetBird:  &configuration.NetBirdNode{Tag: "mesh", OverlayID: "mesh", ResourceID: "resource-a", NetworkID: "network-a", IdentityEpoch: 1, ManagementURL: "https://api.example.invalid", Mode: "direct"},
		Chains:   map[string]configuration.Chain{"alias": {DialOrder: []string{"mesh"}}},
		Balancers: map[string]configuration.Balancer{
			"pool":   {Type: "selector", Members: []string{"direct", "alias"}, Default: "direct"},
			"choose": {Type: "urltest", Members: []string{"pool", "egress"}, URL: "https://health.example.invalid/check", IntervalSeconds: 60},
		},
	}, func(ref configuration.ProfileReference) (subscriptions.Profile, error) {
		return subscriptions.Profile{ID: ref.ProfileID, Kind: "http", Outbound: json.RawMessage(`{"type":"http","tag":"source_profile","server":"proxy.example.invalid","server_port":443}`)}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	settings := configuration.NetworkSettings{
		SchemaVersion: 1, RequiredNetworks: []string{"tcp"}, DNSFinal: "system", DNSStrategy: "prefer_ipv4",
		DNSServers: map[string]configuration.DNSServer{"home-dns": {Transport: "netbird", Outbound: "mesh"}},
		DNSRules:   []configuration.DNSRule{{ID: "zone", HostMatch: configuration.HostMatch{DomainSuffixes: []string{"home.example.invalid"}}, Server: "home-dns"}},
		Rules:      []configuration.RouteRule{{ID: "private-host", HostMatch: configuration.HostMatch{Domains: []string{"nas.home.example.invalid"}}, Networks: []string{"tcp"}, Action: "route", Outbound: "choose"}},
	}
	// The last of 129 emitted rules is the compiler's UDP drop for HTTP.
	for i := 1; i < 128; i++ {
		settings.Rules = append(settings.Rules, configuration.RouteRule{ID: "ip-" + strconv.Itoa(i), IPPrefixes: []string{"192.0.2." + strconv.Itoa(i) + "/32"}, Action: "route", Outbound: "direct"})
	}
	raw, err := configuration.CompileNetwork(graph, settings)
	if err != nil {
		t.Fatal(err)
	}
	prepared, payload, now := configuredPreparation(t)
	prepared.EngineConfig = raw
	prepared.RequiredCapabilities = []string{"netbird.direct"}
	caps := append(payload.RequiredCapabilities, "netbird.direct")
	if err := applyPreparedConfiguration(&payload, prepared, caps, now); err != nil || payload.EngineConfigB64 != base64.RawURLEncoding.EncodeToString(raw) {
		t.Fatal("compiler-produced static overlay rejected or rewritten", err)
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(raw, &root); err != nil {
		t.Fatal(err)
	}
	delete(root, "dns")
	without, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]string{
		"missing":           string(without),
		"public":            strings.Replace(string(raw), `"server":"home-dns"`, `"server":"syn443_dns_system"`, 1),
		"partial":           strings.Replace(string(raw), `"server":"home-dns"`, `"server":"home-dns","query_type":["A"]`, 1),
		"ambiguous members": strings.Replace(string(raw), `"outbounds":["mesh"]`, `"outbounds":["mesh"],"Outbounds":["direct"]`, 1),
		"ambiguous tag":     strings.Replace(string(raw), `"tag":"alias"`, `"tag":"alias","Tag":"unused"`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			prepared, payload, now := configuredPreparation(t)
			prepared.EngineConfig = []byte(bad)
			prepared.RequiredCapabilities = []string{"netbird.direct"}
			if !errors.Is(applyPreparedConfiguration(&payload, prepared, caps, now), identity.ErrInvalid) || payload.EngineConfigB64 != "" || payload.ContentHash != "" || len(payload.RequiredCapabilities) != 3 {
				t.Fatal("changed DNS admitted or candidate modified")
			}
		})
	}
}

func TestPreparedStaticMeshKeepsLegacyIPOnlyAndRejectsPartialDNS(t *testing.T) {
	const ip = `{"ip_cidr":"100.64.0.0/10","outbound":"mesh"}`
	const named = `{"domain":"nas.home.example.invalid","outbound":"mesh"}`
	const private = `{"action":"route","domain_suffix":["home.example.invalid"],"server":"private-ip"}`
	const public = `{"action":"route","domain":["nas.home.example.invalid"],"query_type":["HTTPS"],"server":"syn443_dns_system"}`
	dns := func(rules, final string) string {
		return `,"dns":{"strategy":"prefer_ipv4","servers":[{"type":"local","tag":"syn443_dns_system"},{"type":"udp","tag":"private-ip","server":"192.0.2.53","server_port":53,"detour":"mesh"}],"rules":[` + rules + `],"final":"` + final + `"}`
	}
	for _, tc := range []struct {
		name, route, dns string
		ok               bool
	}{
		{"IP only", ip, "", true},
		{"unrelated host", strings.Replace(named, `"mesh"`, `"direct"`, 1), "", true},
		{"unprotected name", named, "", false},
		{"numeric default", named, dns("", "private-ip"), true},
		{"numeric server without mesh", named, strings.Replace(dns("", "private-ip"), `,"detour":"mesh"`, "", 1), false},
		{"private DNS only zone", ip, dns(private, "syn443_dns_system"), true},
		{"shadowed DNS only zone", ip, dns(public+","+private, "syn443_dns_system"), false},
		{"private first", named, dns(private+","+public, "syn443_dns_system"), true},
		{"shadowed private default", named, dns(public, "private-ip"), false},
		{"unverified condition", `{"type":"logical","mode":"or","rules":[{"domain":"nas.home.example.invalid"}],"outbound":"mesh"}`, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(`{"outbounds":[` + preparedMeshNode + `,{"type":"direct","tag":"direct"}],"route":{"rules":[` + tc.route + `],"final":"direct"}` + tc.dns + `}`)
			if err := validatePreparedNetwork(raw); (err == nil) != tc.ok {
				t.Fatal("unexpected prepared mesh DNS decision", err)
			}
		})
	}
}

func TestPreparedStaticMeshDNSFollowsNumericResolverSelectors(t *testing.T) {
	// Keep every outbound in both positive and negative documents. The mixed
	// selector starts on NetBird, but a later selection may leave the mesh.
	const nodes = preparedMeshNode + `,
		{"type":"direct","tag":"direct"},
		{"type":"selector","tag":"alias","outbounds":["mesh"],"default":"mesh"},
		{"type":"selector","tag":"private-pool","outbounds":["alias","mesh"],"default":"alias"},
		{"type":"selector","tag":"mixed","outbounds":["private-pool","direct"],"default":"private-pool"},
		{"type":"selector","tag":"nested","outbounds":["mixed"],"default":"mixed"}`
	const ip = `{"action":"route","ip_cidr":["192.0.2.0/24"],"outbound":"mesh"}`
	const named = `{"action":"route","domain":["nas.home.example.invalid"],"outbound":"mesh"}`
	const zone = `{"action":"route","domain_suffix":["home.example.invalid"],"server":"resolver"}`
	const onlyA = `{"action":"route","domain_suffix":["home.example.invalid"],"query_type":["A"],"server":"resolver"}`
	const exception = `{"action":"route","domain":["nas.home.example.invalid"],"query_type":["HTTPS"],"server":"syn443_dns_system"}`
	const system = "syn443_dns_system"
	udp := func(via string) string {
		const server = `{"type":"udp","tag":"resolver","server":"192.0.2.53","server_port":53`
		if via == "" {
			return server + `}`
		}
		return server + `,"detour":"` + via + `"}`
	}
	native := func(via string) string {
		return `{"type":"netbird","tag":"resolver","outbound":"` + via + `"}`
	}

	for _, tc := range []struct {
		name, route, server, rules, final string
		ok                                bool
	}{
		// With only an IP route the DNS rule itself is the sole source of
		// protected names. A physical resolver does not create that scope.
		{"physical_A_only", ip, udp(""), onlyA, system, true},
		{"alias_all_types", ip, udp("alias"), zone, system, true},
		{"alias_A_only", ip, udp("alias"), onlyA, system, false},
		{"pool_A_only", ip, udp("private-pool"), onlyA, system, false},
		{"pool_A_with_private_final", ip, udp("private-pool"), onlyA, "resolver", true},
		{"pool_private_first", ip, udp("private-pool"), zone + "," + exception, system, true},
		{"pool_public_HTTPS_first", ip, udp("private-pool"), exception + "," + zone, system, false},
		{"mixed_all_types", ip, udp("mixed"), zone, system, false},
		{"nested_mixed_all_types", ip, udp("nested"), zone, system, false},
		// A route naming a mesh destination independently needs full proof.
		{"named_private_pool", named, udp("private-pool"), zone, system, true},
		{"named_private_final", named, udp("private-pool"), "", "resolver", true},
		{"named_mixed_final", named, udp("mixed"), "", "resolver", false},
		{"native_exact_peer", named, native("mesh"), zone, system, true},
		{"native_alias", named, native("alias"), zone, system, false},
		{"native_private_pool", named, native("private-pool"), zone, system, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(`{"outbounds":[` + nodes + `],"route":{"rules":[` + tc.route + `],"final":"direct"},
				"dns":{"strategy":"prefer_ipv4","servers":[{"type":"local","tag":"syn443_dns_system"},` +
				tc.server + `],"rules":[` + tc.rules + `],"final":"` + tc.final + `"}}`)
			checkPreparedStaticMeshDNS(t, raw, tc.ok)
		})
	}
}

func TestPreparedStaticMeshDNSOwnerIntegrity(t *testing.T) {
	// Resolver ownership must survive deserialization in the native bridge.
	// Keep an independent second resolver and a mixed selector in every case.
	const fixed = preparedMeshNode + `,
		{"type":"direct","tag":"direct"},
		{"type":"selector","tag":"pool","outbounds":["alias","mesh"],"default":"alias"},
		{"type":"selector","tag":"mixed","outbounds":["pool","direct"],"default":"direct"},`
	const regular = `{"type":"selector","tag":"alias","outbounds":["mesh"],"default":"mesh"}`
	const named = `{"action":"route","domain":["files.home.example.invalid"],"outbound":"mesh"}`
	const physical = `{"action":"route","ip_cidr":["192.0.2.0/24"],"outbound":"mesh"}`
	const wrapped = `{"type":"direct","tag":"wrapped","detour":"mixed"}`
	const wrapRoute = `{"action":"route","domain":["files.home.example.invalid"],"outbound":"wrapped"}`
	for _, tc := range []struct {
		name, alias, extra, route, target string
		ok                                bool
	}{
		{"pool", regular, "", named, "resolver", true},
		{"alias_no_default", `{"type":"selector","tag":"alias","outbounds":["mesh"]}`, "", named, "resolver", true},
		{"alias_duplicate", `{"type":"selector","tag":"alias","outbounds":["mesh","mesh"]}`, "", named, "resolver", false},
		{"alias_foreign_default", `{"type":"selector","tag":"alias","outbounds":["mesh"],"default":"direct"}`, "", named, "resolver", false},
		{"alias_case_first", `{"type":"selector","tag":"alias","outbounds":["mesh"],"Default":"direct","default":"mesh"}`, "", named, "resolver", false},
		{"alias_case_last", `{"type":"selector","tag":"alias","outbounds":["mesh"],"default":"mesh","Default":"direct"}`, "", named, "resolver", false},
		{"unrelated_tag", regular, `{"type":"direct","tag":"other route"}`, named, "resolver", true},
		{"unrelated_blank", regular, `{"type":"direct","tag":" "}`, named, "resolver", false},
		{"unrelated_go_space", regular, `{"type":"direct","tag":"\u0085"}`, named, "resolver", false},
		{"unrelated_jvm_space", regular, `{"type":"direct","tag":"\u001c"}`, named, "resolver", false},
		{"unrelated_mixed_space", regular, `{"type":"direct","tag":"\t\u001f\u0085 "}`, named, "resolver", false},
		{"physical_dns_only", regular, "", physical, "public", true},
		{"wrapped_private", regular, wrapped, wrapRoute, "resolver", true},
		{"wrapped_public", regular, wrapped, wrapRoute, "public", false},
		{"wrapped_case", regular, `{"type":"direct","tag":"wrapped","Detour":"mesh"}`, wrapRoute, "resolver", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nodes := fixed + tc.alias
			if tc.extra != "" {
				nodes += "," + tc.extra
			}
			raw := []byte(`{"outbounds":[` + nodes + `],"route":{"rules":[` + tc.route + `],"final":"direct"},
				"dns":{"strategy":"prefer_ipv4","servers":[{"type":"local","tag":"syn443_dns_system"},
				{"type":"udp","tag":"resolver","server":"192.0.2.53","server_port":53,"detour":"pool"},
				{"type":"tcp","tag":"public","server":"192.0.2.54","server_port":53}],
				"rules":[{"action":"route","domain_suffix":["home.example.invalid"],"server":"` + tc.target + `"}],
				"final":"syn443_dns_system"}}`)
			checkPreparedStaticMeshDNS(t, raw, tc.ok)
		})
	}
}

func checkPreparedStaticMeshDNS(t *testing.T, raw []byte, ok bool) {
	t.Helper()
	var root map[string]json.RawMessage
	if identity.DecodeConfiguration(raw, &root) != nil || configuration.ValidateOutboundDepth(root["outbounds"]) != nil ||
		configuration.ValidateIssuedCheckPlans(raw) != nil {
		t.Fatal("invalid static fixture outside mesh DNS validation")
	}
	if err := configuration.ValidateStaticMeshDNS(root); (err == nil) != ok {
		t.Fatal("unexpected static DNS decision", err)
	}
	prepared, payload, now := configuredPreparation(t)
	prepared.EngineConfig = raw
	prepared.RequiredCapabilities = []string{"netbird.direct"}
	caps := append(payload.RequiredCapabilities, "netbird.direct")
	err := applyPreparedConfiguration(&payload, prepared, caps, now)
	if ok {
		if err != nil || payload.EngineConfigB64 != base64.RawURLEncoding.EncodeToString(raw) {
			t.Fatal("permitted static DNS document rejected or rewritten", err)
		}
	} else if !errors.Is(err, identity.ErrInvalid) || payload.EngineConfigB64 != "" ||
		payload.ContentHash != "" || len(payload.RequiredCapabilities) != 3 {
		t.Fatal("unsafe static DNS document admitted or candidate modified")
	}
}
