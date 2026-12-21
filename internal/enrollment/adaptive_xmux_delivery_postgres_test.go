//go:build postgres

package enrollment

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

type policyOptIn struct{ capability, header string }

var xmuxOptIn = policyOptIn{policy.RouteXHTTPXMux, acceptAdaptiveXMux}
var detectorOptIn = policyOptIn{policy.CellularDetectionCapability, acceptCellularDetection}
var bodyOptIn = policyOptIn{policy.RouteHTTPSBody, acceptHTTPSBody}

func addHTTPSBodyFixture(root, _ map[string]any) {
	group := root["route_checks"].([]any)[0].(map[string]any)
	group["checks"] = append(group["checks"].([]any), map[string]any{
		"method": "https_body", "target": "https://service.example.invalid/ready", "expected_body_sha256": strings.Repeat("b", 64),
	})
}

func TestSQLHTTPSBodyDeliveryRequiresExactOptIn(t *testing.T) {
	testPolicyDeliveryOptIn(t, []policyOptIn{bodyOptIn}, addHTTPSBodyFixture)
}

func TestSQLHTTPSBodyAndCellularDetectionRequireIndependentPolicyOptIns(t *testing.T) {
	testPolicyDeliveryOptIn(t, []policyOptIn{detectorOptIn, bodyOptIn}, func(root, wire map[string]any) {
		addDetectorFixture(root, wire)
		addHTTPSBodyFixture(root, wire)
	})
}

func TestSQLAdaptiveXMuxDeliveryRequiresExactOptInWithoutChangingPublication(t *testing.T) {
	testPolicyDeliveryOptIn(t, []policyOptIn{xmuxOptIn}, addXMuxFixture)
}

func TestSQLCellularDetectionDeliveryRequiresExactOptIn(t *testing.T) {
	testPolicyDeliveryOptIn(t, []policyOptIn{detectorOptIn}, addDetectorFixture)
}

func TestSQLCellularDetectionAndXMuxRequireIndependentPolicyOptIns(t *testing.T) {
	testPolicyDeliveryOptIn(t, []policyOptIn{xmuxOptIn, detectorOptIn}, func(root, wire map[string]any) {
		addXMuxFixture(root, wire)
		addDetectorFixture(root, wire)
	})
}

func addXMuxFixture(_, wire map[string]any) {
	catalogue := `{"hop":{"server":"proxy.example.invalid","server_port":443,"tag":"hop","transport":{"type":"xhttp","xmux":{}},"type":"vless","uuid":"11111111-2222-4333-8444-555555555555"}}`
	wire["catalogueB64"] = base64.RawURLEncoding.EncodeToString([]byte(catalogue))
}

func addDetectorFixture(root, _ map[string]any) {
	root["cellular_detection"] = policy.CellularDetectionGrant{
		Control: policy.CellularProbeEndpoint{Address: "8.8.8.8", Hostname: "control.example.invalid", Port: 443, Path: "/probe"},
		Comparisons: []policy.CellularProbeEndpoint{
			{Address: "1.1.1.1", Hostname: "one.example.invalid", Port: 443, Path: "/probe"},
			{Address: "9.9.9.9", Hostname: "two.example.invalid", Port: 443, Path: "/probe"},
		},
	}
}

func TestSQLCellularRecoveryHintRequiresCurrentVerifiedPublication(t *testing.T) {
	f := newFixture(t, 1)
	prepared, _, _ := compiledAdaptivePreparation(t)
	prepared.UntilMs = f.now.Add(time.Minute).UnixMilli()
	mutateAdaptivePreparedEngine(t, prepared, addDetectorFixture)
	prepared.RequiredCapabilities = append(slices.Clone(prepared.RequiredCapabilities), policy.CellularDetectionCapability)
	deviceKey := key(t)
	device, _, _ := f.registerWithCapabilities(t, deviceKey, prepared.RequiredCapabilities)
	current := f.now
	const path = "/v1/device/policy"
	fetch := func() *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, f.origin+path, nil)
		r.Header.Set("Authorization", "DPoP "+device.AccessToken)
		r.Header.Set("DPoP", signed(t, deviceKey, http.MethodGet, f.origin+path, device.AccessToken, device.Nonce, nil, current))
		r.Header.Set(acceptCellularDetection, "1")
		response := httptest.NewRecorder()
		f.api.ServeHTTP(response, r)
		return response
	}
	assertNoHint := func(r *httptest.ResponseRecorder, status int, code string) {
		t.Helper()
		expect(t, r, status)
		if r.Body.String() != "{\"code\":\""+code+"\"}\n" || len(r.Header().Values(deviceCapabilitySchemaHeader)) != 0 ||
			r.Header().Get("ETag") != "" || r.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("unrelated delivery outcome exposed recovery metadata")
		}
	}
	assertNoHint(fetch(), http.StatusAccepted, "provisioning_pending")
	if _, err := fixtureOwner.Exec(`UPDATE identity_devices SET publication_error='reauthentication_required' WHERE id=$1`, device.DeviceID); err != nil {
		t.Fatal(err)
	}
	assertNoHint(fetch(), http.StatusConflict, "reauthentication_required")
	publisher := f.publisher()
	publisher.Configurations = fixtureConfigurationAuthority(func(_ context.Context, _ ConfigurationTarget, _ time.Time) (*PreparedConfiguration, error) {
		value := *prepared
		value.Fence = &fixtureConfigurationFence{}
		return &value, nil
	})
	if err := publisher.publish(t.Context(), device.DeviceID, f.now); err != nil {
		t.Fatal(err)
	}
	r := fetch()
	expect(t, r, http.StatusOK)
	if values := r.Header().Values(deviceCapabilitySchemaHeader); len(values) != 1 || values[0] != "18/15" ||
		identity.MaxDeviceCapabilities != 18 || identity.MaxApprovedCapabilities != 19 || maximumCapabilityRevision != 16 {
		t.Fatal("verified delivery did not match the fixed API schema generation")
	}
	revision, sealed, envelope := publishedConfiguration(t, f, device.DeviceID)
	current = f.now.Add(time.Minute)
	f.api.Clock = func() time.Time { return current }
	assertNoHint(fetch(), http.StatusServiceUnavailable, "temporarily_unavailable")
	if r, after, body := publishedConfiguration(t, f, device.DeviceID); r != revision || !bytes.Equal(sealed, after) || body != envelope {
		t.Fatal("recovery hint read changed publication or expiry")
	}
}

func testPolicyDeliveryOptIn(t *testing.T, markers []policyOptIn, modify func(map[string]any, map[string]any)) {
	t.Helper()
	f := newFixture(t, 2)
	markedKey, legacyKey := key(t), key(t)
	legacy, _, _ := compiledAdaptivePreparation(t)
	legacy.UntilMs = f.now.Add(time.Minute).UnixMilli()
	withMarker := *legacy
	mutateAdaptivePreparedEngine(t, &withMarker, modify)
	withMarker.RequiredCapabilities = slices.Clone(legacy.RequiredCapabilities)
	recoveryHint := ""
	for _, marker := range markers {
		withMarker.RequiredCapabilities = append(withMarker.RequiredCapabilities, marker.capability)
		if marker.capability == policy.CellularDetectionCapability {
			recoveryHint = "18/15"
		}
	}
	if slices.Contains(withMarker.RequiredCapabilities, policy.RouteHTTPSBody) {
		recoveryHint = "19/16"
	}
	device, _, _ := f.registerWithCapabilities(t, markedKey, withMarker.RequiredCapabilities)
	older, _, _ := f.registerWithCapabilities(t, legacyKey, legacy.RequiredCapabilities)
	publisher := f.publisher()
	publisher.Configurations = fixtureConfigurationAuthority(func(_ context.Context, target ConfigurationTarget, _ time.Time) (*PreparedConfiguration, error) {
		prepared := *legacy
		if target.Device == device.DeviceID {
			prepared = withMarker
		}
		prepared.Fence = &fixtureConfigurationFence{}
		return &prepared, nil
	})
	for _, id := range []string{device.DeviceID, older.DeviceID} {
		if err := publisher.publish(t.Context(), id, f.now); err != nil {
			t.Fatal(err)
		}
	}
	revision, sealed, envelope := publishedConfiguration(t, f, device.DeviceID)
	_, _, legacyEnvelope := publishedConfiguration(t, f, older.DeviceID)
	const path = "/v1/device/policy"
	fetch := func(s Session, signer *ecdsa.PrivateKey, etag, variedHeader string, values ...string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, f.origin+path, nil)
		r.RemoteAddr = "127.0.0.1:12345"
		r.Header.Set("Authorization", "DPoP "+s.AccessToken)
		r.Header.Set("DPoP", signed(t, signer, http.MethodGet, f.origin+path, s.AccessToken, s.Nonce, nil, f.now))
		r.Header.Set("If-None-Match", etag)
		for _, marker := range markers {
			if marker.header == variedHeader {
				for _, value := range values {
					r.Header.Add(marker.header, value)
				}
			} else {
				r.Header.Set(marker.header, "1")
			}
		}
		response := httptest.NewRecorder()
		f.api.ServeHTTP(response, r)
		return response
	}
	assertHint := func(r *httptest.ResponseRecorder, expected string) {
		t.Helper()
		values := r.Header().Values(deviceCapabilitySchemaHeader)
		if expected == "" {
			if len(values) != 0 {
				t.Fatal("unmarked or unverified response exposed recovery metadata")
			}
		} else if len(values) != 1 || values[0] != expected {
			t.Fatal("verified marked response omitted the exact recovery schema")
		}
	}
	assertEnvelope := func(r *httptest.ResponseRecorder, expected, hint string) {
		t.Helper()
		expect(t, r, http.StatusOK)
		assertHint(r, hint)
		if r.Body.String() != expected || r.Header().Get("ETag") != `"`+identity.Hash([]byte(expected))+`"` ||
			r.Header().Get("Content-Type") != "application/jose" || r.Header().Get("Cache-Control") != "no-store" ||
			r.Header().Get("Date") != f.now.Format(http.TimeFormat) {
			t.Fatal("policy body, MIME type, immutability validator or no-store changed")
		}
	}
	etag := `"` + identity.Hash([]byte(envelope)) + `"`
	invalidValues := []struct {
		name   string
		values []string
	}{
		{"missing", nil},
		{"empty", []string{""}},
		{"unsupported", []string{"2"}},
		{"duplicate", []string{"1", "1"}},
		{"combined", []string{"1, 1"}},
		{"padded", []string{" 1"}},
	}
	for _, marker := range markers {
		for _, tc := range invalidValues {
			name := tc.name
			if len(markers) > 1 {
				name = marker.capability + "/" + name
			}
			t.Run(name, func(t *testing.T) {
				r := fetch(device, markedKey, etag, marker.header, tc.values...)
				expect(t, r, http.StatusConflict)
				hint := recoveryHint
				if marker.header == acceptHTTPSBody {
					hint = "18/15"
				}
				assertHint(r, hint)
				if r.Body.String() != "{\"code\":\"client_capability_required\"}\n" ||
					r.Header().Get("Cache-Control") != "no-store" || r.Header().Get("Content-Type") != "application/json" ||
					r.Header().Get("Date") != f.now.Format(http.TimeFormat) ||
					r.Header().Get("ETag") != "" || r.Header().Get(policy.DiagnosticWindowHeader) != "" ||
					r.Header().Get(measurementScopeHeader) != "" {
					t.Fatal("incompatible request gained policy metadata")
				}
				assertEnvelope(fetch(older, legacyKey, `"`+identity.Hash([]byte(legacyEnvelope))+`"`, marker.header, tc.values...), legacyEnvelope, "")
			})
		}
	}
	assertEnvelope(fetch(device, markedKey, etag, ""), envelope, recoveryHint)
	unauthorized := fetch(device, legacyKey, etag, "")
	expect(t, unauthorized, http.StatusForbidden)
	assertHint(unauthorized, "")
	for _, tc := range []struct {
		name, method string
		status       int
	}{
		{"missing_authorization", http.MethodGet, http.StatusUnauthorized},
		{"invalid_proof", http.MethodGet, http.StatusUnauthorized},
		{"wrong_method", http.MethodPost, http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, f.origin+path, nil)
			r.Header.Set("Authorization", "DPoP "+device.AccessToken)
			r.Header.Set("DPoP", signed(t, markedKey, tc.method, f.origin+path, device.AccessToken, device.Nonce, nil, f.now))
			for _, marker := range markers {
				r.Header.Set(marker.header, "1")
			}
			if tc.name == "missing_authorization" {
				r.Header.Del("Authorization")
			} else if tc.name == "invalid_proof" {
				r.Header.Set("DPoP", "invalid")
			}
			response := httptest.NewRecorder()
			f.api.ServeHTTP(response, r)
			expect(t, response, tc.status)
			assertHint(response, "")
		})
	}
	t.Run("unverified_policy", func(t *testing.T) {
		roots := f.api.Roots
		f.api.Roots = map[string]*ecdsa.PublicKey{"fixture-root": &legacyKey.PublicKey}
		defer func() { f.api.Roots = roots }()
		r := fetch(device, markedKey, etag, "")
		expect(t, r, http.StatusServiceUnavailable)
		assertHint(r, "")
		if r.Header().Get("ETag") != "" || r.Header().Get(policy.DiagnosticWindowHeader) != "" ||
			r.Header().Get(measurementScopeHeader) != "" {
			t.Fatal("unverified policy exposed delivery metadata")
		}
	})
	if r, after, current := publishedConfiguration(t, f, device.DeviceID); r != revision ||
		!bytes.Equal(after, sealed) || envelope != current {
		t.Fatal("a read mutated the signed publication")
	}
}
