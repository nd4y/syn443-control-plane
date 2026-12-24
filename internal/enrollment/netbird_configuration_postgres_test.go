//go:build postgres

package enrollment

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/subscriptions"
)

func TestSQLRestrictedNetBirdDeliveryRequiresIndependentOptInsAndRetainsIdentity(t *testing.T) {
	f, publisher, brokers := brokerPolicyFixture(t)
	device := f.session.DeviceID
	if err := publisher.publish(t.Context(), device, f.now); err != nil {
		t.Fatal("initial managed publication", err)
	}
	head := currentBrokerHead(t, brokers, f.request.Namespace)
	directRevision, directCipher, direct := publishedConfiguration(t, f.fixture, device)
	a := f.binding.Address
	ref := ManagedOverlayReference{OverlayID: a.OverlayID, ResourceID: a.ResourceID, NetworkID: a.NetworkID, IdentityEpoch: a.IdentityEpoch}
	prepared, _, _ := compiledAdaptivePreparation(t)
	prepared.UntilMs = f.now.Add(time.Hour).UnixMilli()
	prepared.RequiredCapabilities = append(prepared.RequiredCapabilities, policy.CellularDetectionCapability,
		"overlay.credentials.v1", "netbird.direct", "netbird.vless", policy.NetBirdRestricted)
	mutateAdaptivePreparedEngine(t, prepared, func(root, wire map[string]any) {
		addDetectorFixture(root, wire)
		root["outbounds"] = append(root["outbounds"].([]any),
			map[string]any{"type": "vless", "tag": "entry", "server": "entry.example.invalid", "server_port": 443, "uuid": "00000000-0000-4000-8000-000000000001"},
			map[string]any{"type": "netbird", "tag": "home", "management_url": a.ManagementURL, "managed": ref,
				"connection_mode": "direct", "restricted_detour": "entry"})
		route := root["route"].(map[string]any)
		rule := map[string]any{"ip_cidr": []string{"100.64.0.0/10"}, "action": "route", "outbound": "home"}
		route["rules"] = append([]any{rule}, route["rules"].([]any)...)
	})
	publisher.Configurations = fixtureConfigurationAuthority(func(_ context.Context, target ConfigurationTarget, _ time.Time) (*PreparedConfiguration, error) {
		if target.Device != device || target.Thumbprint != f.binding.KeyThumbprint {
			t.Fatal("unexpected policy recipient")
		}
		value := *prepared
		value.Fence = &fixtureConfigurationFence{}
		return &value, nil
	})

	// A real additive approval for the detector and both standalone transports
	// still cannot authorize the automatic variant on this same device.
	c := capabilityFixture{f: f.fixture, key: f.client, session: f.session, publisher: publisher}
	approve := func(id string, extra ...string) {
		t.Helper()
		c.call(t, http.MethodPost, capabilityBody(t, id, c.snapshot(t), extra...), http.StatusOK)
		if err := publisher.ApproveCapabilitiesOnce(t.Context(), f.now); err != nil {
			t.Fatal("capability approval", err)
		}
	}
	approve("standalone", "route.health.v1", policy.RouteDecision, policy.RouteAdaptiveTCP, policy.RouteExitCountry,
		policy.CellularDetectionCapability, "netbird.direct", "netbird.vless")
	if err := publisher.publish(t.Context(), device, f.now); !errors.Is(err, ErrDenied) {
		t.Fatal("standalone transports admitted a restricted alternative", err)
	}
	if rev, sealed, bundle := publishedConfiguration(t, f.fixture, device); rev != directRevision || !bytes.Equal(sealed, directCipher) || bundle != direct {
		t.Fatal("failed negotiation replaced the direct policy")
	}
	legacy := f.fixture.call(t, f.client, http.MethodGet, "/v1/device/policy", f.session.AccessToken, f.session.Nonce, nil)
	if legacy.Code != http.StatusOK || legacy.Body.String() != direct {
		t.Fatal("legacy reader lost the previous managed publication")
	}
	approve("automatic", policy.NetBirdRestricted)
	if err := publisher.publish(t.Context(), device, f.now); err != nil {
		t.Fatal("negotiated restricted publication", err)
	}
	revision, cipher, envelope := publishedConfiguration(t, f.fixture, device)
	if revision != directRevision+1 || envelope == direct {
		t.Fatal("missing new policy revision")
	}
	etag := "\"" + identity.Hash([]byte(envelope)) + "\""
	fetch := func(t *testing.T, cellular, restricted []string, mixed bool) *httptest.ResponseRecorder {
		t.Helper()
		uri := f.origin + "/v1/device/policy"
		r := httptest.NewRequest(http.MethodGet, uri, nil)
		r.Header.Set("Authorization", "DPoP "+f.session.AccessToken)
		r.Header.Set("DPoP", signed(t, f.client, http.MethodGet, uri, f.session.AccessToken, f.session.Nonce, nil, f.now))
		r.Header.Set("If-None-Match", etag)
		for _, value := range cellular {
			r.Header.Add(acceptCellularDetection, value)
		}
		for _, value := range restricted {
			r.Header.Add(acceptRestrictedNetBird, value)
		}
		if mixed {
			r.Header.Set(acceptAdaptiveXMux, "1")
			r.Header.Set(acceptHTTPSBody, "1")
		}
		result := httptest.NewRecorder()
		f.api.ServeHTTP(result, r)
		return result
	}
	denied := func(t *testing.T, cellular, restricted []string, mixed bool) {
		t.Helper()
		r := fetch(t, cellular, restricted, mixed)
		if r.Code != http.StatusConflict || r.Body.String() != "{\"code\":\"client_capability_required\"}\n" ||
			r.Header().Get("Cache-Control") != "no-store" || r.Header().Get("Content-Type") != "application/json" ||
			r.Header().Get("ETag") != "" || r.Header().Get(policy.DiagnosticWindowHeader) != "" || r.Header().Get(measurementScopeHeader) != "" {
			t.Fatalf("incompatible reader obtained a policy or metadata, status %d", r.Code)
		}
	}
	yes := []string{"1"}
	denied(t, nil, nil, false)
	for _, tc := range []struct {
		name   string
		values []string
	}{
		{"missing", nil}, {"empty", []string{""}}, {"disabled", []string{"0"}}, {"unsupported", []string{"2"}},
		{"duplicate", []string{"1", "1"}}, {"combined", []string{"1, 1"}}, {"padded", []string{" 1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			denied(t, tc.values, yes, false)
			denied(t, yes, tc.values, false)
		})
	}
	denied(t, nil, yes, true)
	denied(t, yes, nil, true)
	for _, mixed := range []bool{false, true} {
		r := fetch(t, yes, yes, mixed)
		if r.Code != http.StatusOK || r.Body.String() != envelope || r.Header().Get("ETag") != etag ||
			r.Header().Get("Content-Type") != "application/jose" || r.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("compatible reader did not receive the exact policy, status %d", r.Code)
		}
	}
	payload, err := policy.VerifyBound(envelope, f.api.Roots, device, f.binding.KeyThumbprint, f.now)
	if err != nil || payload.Revision != revision ||
		!slices.Equal(slices.Sorted(slices.Values(payload.RequiredCapabilities)), slices.Sorted(slices.Values(prepared.RequiredCapabilities))) {
		t.Fatal("signed policy lost recipient or capability binding", err)
	}
	previous, err := policy.VerifyBound(direct, f.api.Roots, device, f.binding.KeyThumbprint, f.now)
	if err != nil || previous.Revision != directRevision || previous.SecurityEpoch != payload.SecurityEpoch {
		t.Fatal("managed policy lost its original key or security epoch", err)
	}
	ref.SetupReference, ref.SetupVersion = head.reference, head.version
	checkPeer := func(assigned policy.Payload, reserve string) {
		t.Helper()
		raw, err := base64.RawURLEncoding.Strict().DecodeString(assigned.EngineConfigB64)
		if err != nil || bytes.Contains(raw, []byte(`"setup_key"`)) ||
			reserve != "" && configuration.ValidateAdaptiveIssuedEngine(raw) != nil {
			t.Fatal("invalid broker materialization")
		}
		var engine struct {
			Outbounds []struct {
				Type       string                  `json:"type"`
				Origin     string                  `json:"management_url"`
				Mode       string                  `json:"connection_mode"`
				Restricted string                  `json:"restricted_detour"`
				Managed    ManagedOverlayReference `json:"managed"`
			} `json:"outbounds"`
		}
		if err := json.Unmarshal(raw, &engine); err != nil {
			t.Fatal("invalid engine")
		}
		peers := 0
		for _, node := range engine.Outbounds {
			if node.Type == "netbird" {
				peers++
				// Legacy direct assignments may omit connection_mode.
				if node.Origin != a.ManagementURL || node.Managed != ref || node.Restricted != reserve ||
					node.Mode != "direct" && (reserve != "" || node.Mode != "") {
					t.Fatal("signed reserve changed the peer or its default underlay")
				}
			}
		}
		if peers != 1 {
			t.Fatal("expected one managed peer")
		}
	}
	checkPeer(previous, "")
	checkPeer(payload, "entry")
	var saved []byte
	var view policy.IssuedSettings
	if err := fixtureOwner.QueryRow(`SELECT publication_view->'settings' FROM identity_devices
		WHERE id=$1 AND revision=$2 AND publication_view->>'envelopeHash'=encode(sha256(publication),'hex')`, device, revision).Scan(&saved); err != nil ||
		identity.DecodeConfiguration(saved, &view) != nil || view.Revision != revision || view.NetBird == nil ||
		view.NetBird.Tag != "home" || view.NetBird.Transport != "direct" || view.NetBird.RestrictedDetour != "entry" {
		t.Fatal("saved publication lost the restricted route or its envelope binding", err)
	}
	after := currentBrokerHead(t, brokers, f.request.Namespace)
	var count int
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM identity_overlay_broker WHERE device=$1`, device).Scan(&count); err != nil || count != 1 ||
		!sameBrokerReference(head, after) || after.retired || after.obsolete {
		t.Fatal("unexpected broker identity change or duplicate reservation", err)
	}
	if rev, sealed, bundle := publishedConfiguration(t, f.fixture, device); rev != revision || !bytes.Equal(sealed, cipher) || bundle != envelope {
		t.Fatal("reader negotiation changed the stored publication")
	}
}

func TestSQLPortableNetBirdPublicationRequiresBrokerAndKeepsIdentityAcrossEmergencyTransport(t *testing.T) {
	f, p, brokers := brokerPolicyFixture(t)
	a := f.binding.Address
	plan := configuration.NetworkPlan{SchemaVersion: 1,
		Graph: configuration.Graph{Final: "direct", NetBird: &configuration.NetBirdNode{Tag: "home", OverlayID: a.OverlayID, ResourceID: a.ResourceID, NetworkID: a.NetworkID, IdentityEpoch: a.IdentityEpoch, ManagementURL: a.ManagementURL, Mode: "direct"},
			Profiles: map[string]configuration.ProfileReference{"entry": {SourceID: "synthetic", ProfileID: "entry_profile"}}, Chains: map[string]configuration.Chain{}, Balancers: map[string]configuration.Balancer{}},
		Network: configuration.NetworkSettings{SchemaVersion: 1, RequiredNetworks: []string{"tcp", "udp"}, DNSFinal: "system", DNSStrategy: "prefer_ipv4",
			DNSServers: map[string]configuration.DNSServer{"home-dns": {Transport: "netbird", Outbound: "home"}},
			DNSRules:   []configuration.DNSRule{{ID: "home-name", HostMatch: configuration.HostMatch{DomainSuffixes: []string{"home.example.invalid"}}, Server: "home-dns"}},
			Rules:      []configuration.RouteRule{{ID: "home-ip", IPPrefixes: []string{"100.64.0.0/10"}, Action: "route", Outbound: "home"}}},
		Activation: f.grant.Template.Activation}
	p.Configurations = fixtureConfigurationAuthority(func(ctx context.Context, target ConfigurationTarget, now time.Time) (*PreparedConfiguration, error) {
		if target.Device != f.session.DeviceID || target.Thumbprint != f.binding.KeyThumbprint {
			t.Fatal("recipient/key substitution")
		}
		compiled, e := configuration.CompileNetworkPlan(ctx, plan, func(ref configuration.ProfileReference) (subscriptions.Profile, error) {
			if ref.SourceID != "synthetic" || ref.ProfileID != "entry_profile" {
				return subscriptions.Profile{}, ErrDenied
			}
			return subscriptions.Profile{ID: ref.ProfileID, Kind: "vless", Outbound: json.RawMessage(`{"type":"vless","tag":"entry_profile","server":"entry.example.invalid","server_port":443,"uuid":"00000000-0000-4000-8000-000000000001","tls":{"enabled":true,"server_name":"entry.example.invalid"}}`)}, nil
		})
		if e != nil {
			return nil, e
		}
		return &PreparedConfiguration{EngineConfig: compiled.EngineConfig, Activation: compiled.Activation, RequiredCapabilities: []string{"engine-config.v1", "tun.lease.v1", "policy.keybound.v2", "overlay.credentials.v1"}, UntilMs: now.Add(time.Hour).UnixMilli(), Fence: &fixtureConfigurationFence{}}, nil
	})
	if e := p.publish(context.Background(), f.session.DeviceID, f.now); e != nil {
		t.Fatal("portable direct publication", e)
	}
	head := currentBrokerHead(t, brokers, f.request.Namespace)
	revision, cipher, _ := publishedConfiguration(t, f.fixture, f.session.DeviceID)
	p.Brokers = nil
	if e := p.publish(context.Background(), f.session.DeviceID, f.now.Add(time.Second)); !errors.Is(e, ErrDenied) {
		t.Fatal("managed compiler output signed without independent broker", e)
	}
	retained, after, _ := publishedConfiguration(t, f.fixture, f.session.DeviceID)
	if retained != revision || !bytes.Equal(cipher, after) {
		t.Fatal("missing broker replaced last known good")
	}
	p.Brokers = brokers
	plan.Graph.NetBird.Mode = "vless"
	plan.Graph.NetBird.Detour = "entry"
	if e := p.publish(context.Background(), f.session.DeviceID, f.now.Add(2*time.Second)); e != nil {
		t.Fatal("portable emergency publication", e)
	}
	if next := currentBrokerHead(t, brokers, f.request.Namespace); !sameBrokerReference(head, next) {
		t.Fatal("transport switch allocated a new overlay identity/key")
	}
	var count int
	if e := fixtureOwner.QueryRow(`SELECT count(*) FROM identity_overlay_broker`).Scan(&count); e != nil || count != 1 {
		t.Fatal("duplicate broker admission", e, count)
	}
	_, _, bundle := publishedConfiguration(t, f.fixture, f.session.DeviceID)
	// Read the already verified SQL publication through the existing fixture
	// verifier, then inspect only its server-owned addressed native metadata.
	payload, e := policy.VerifyBound(bundle, f.api.Roots, f.session.DeviceID, f.binding.KeyThumbprint, f.now.Add(2*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	raw, e := base64.RawURLEncoding.DecodeString(payload.EngineConfigB64)
	if e != nil || !bytes.Contains(raw, []byte(`"connection_mode":"vless"`)) || !bytes.Contains(raw, []byte(`"outbound":"home"`)) || bytes.Contains(raw, []byte(`"setup_key"`)) {
		t.Fatal("portable DNS/transport/credential handoff", e)
	}
}
