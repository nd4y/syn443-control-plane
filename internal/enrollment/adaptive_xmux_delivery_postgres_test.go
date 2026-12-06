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
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

func TestSQLAdaptiveXMuxDeliveryRequiresExactOptInWithoutChangingPublication(t *testing.T) {
	f := newFixture(t, 2)
	xmuxKey, legacyKey := key(t), key(t)
	legacy, _, _ := compiledAdaptivePreparation(t)
	legacy.UntilMs = f.now.Add(time.Minute).UnixMilli()
	withXMux := *legacy
	mutateAdaptivePreparedEngine(t, &withXMux, func(_ map[string]any, wire map[string]any) {
		catalogue := `{"hop":{"server":"proxy.example.invalid","server_port":443,"tag":"hop","transport":{"type":"xhttp","xmux":{}},"type":"vless","uuid":"11111111-2222-4333-8444-555555555555"}}`
		wire["catalogueB64"] = base64.RawURLEncoding.EncodeToString([]byte(catalogue))
	})
	withXMux.RequiredCapabilities = append(slices.Clone(legacy.RequiredCapabilities), policy.RouteXHTTPXMux)
	device, _, _ := f.registerWithCapabilities(t, xmuxKey, withXMux.RequiredCapabilities)
	older, _, _ := f.registerWithCapabilities(t, legacyKey, legacy.RequiredCapabilities)
	publisher := f.publisher()
	publisher.Configurations = fixtureConfigurationAuthority(func(_ context.Context, target ConfigurationTarget, _ time.Time) (*PreparedConfiguration, error) {
		prepared := *legacy
		if target.Device == device.DeviceID {
			prepared = withXMux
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
	fetch := func(s Session, signer *ecdsa.PrivateKey, etag string, values ...string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, f.origin+path, nil)
		r.RemoteAddr = "127.0.0.1:12345"
		r.Header.Set("Authorization", "DPoP "+s.AccessToken)
		r.Header.Set("DPoP", signed(t, signer, http.MethodGet, f.origin+path, s.AccessToken, s.Nonce, nil, f.now))
		r.Header.Set("If-None-Match", etag)
		for _, value := range values {
			r.Header.Add(acceptAdaptiveXMux, value)
		}
		response := httptest.NewRecorder()
		f.api.ServeHTTP(response, r)
		return response
	}
	assertEnvelope := func(r *httptest.ResponseRecorder, expected string) {
		t.Helper()
		expect(t, r, http.StatusOK)
		if r.Body.String() != expected || r.Header().Get("ETag") != `"`+identity.Hash([]byte(expected))+`"` ||
			r.Header().Get("Content-Type") != "application/jose" || r.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("policy body, MIME type, immutability validator or no-store changed")
		}
	}
	etag := `"` + identity.Hash([]byte(envelope)) + `"`
	for _, tc := range []struct {
		name   string
		values []string
	}{
		{"missing", nil},
		{"empty", []string{""}},
		{"unsupported", []string{"2"}},
		{"duplicate", []string{"1", "1"}},
		{"combined", []string{"1, 1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := fetch(device, xmuxKey, etag, tc.values...)
			expect(t, r, http.StatusConflict)
			if r.Body.String() != "{\"code\":\"client_capability_required\"}\n" ||
				r.Header().Get("Cache-Control") != "no-store" || r.Header().Get("Content-Type") != "application/json" ||
				r.Header().Get("ETag") != "" || r.Header().Get(policy.DiagnosticWindowHeader) != "" ||
				r.Header().Get(measurementScopeHeader) != "" {
				t.Fatal("incompatible request gained policy metadata")
			}
			assertEnvelope(fetch(older, legacyKey, `"`+identity.Hash([]byte(legacyEnvelope))+`"`, tc.values...), legacyEnvelope)
		})
	}
	assertEnvelope(fetch(device, xmuxKey, etag, "1"), envelope)
	unauthorized := fetch(device, legacyKey, etag, "1")
	expect(t, unauthorized, http.StatusForbidden)
	if r, after, current := publishedConfiguration(t, f, device.DeviceID); r != revision ||
		!bytes.Equal(after, sealed) || envelope != current {
		t.Fatal("a read mutated the signed publication")
	}
}
