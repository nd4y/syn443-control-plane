package chatweb

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

const syntheticReconnectPayload = `{"schemaVersion":1,"action":"runtime.reconnect.suggest.v1","targetDevice":"device-a","ttlSeconds":300}`

func syntheticReconnectAction(payload string) string {
	return `{"version":1,"action":"support.reconnect.suggest","requestId":"synthetic-reconnect-action-1","payload":` + payload + `}`
}

func TestConsoleAdmitsOnlyExplicitClosedReconnectSuggestion(t *testing.T) {
	raw := syntheticReconnectAction(syntheticReconnectPayload)
	on := consoleActionCapabilities{reconnect: true}
	if validConsoleAction([]byte(raw), false, consoleActionCapabilities{}) ||
		validConsoleAction([]byte(raw), false, consoleActionCapabilities{status: true}) ||
		validConsoleAction([]byte(raw), true, on) || !validConsoleAction([]byte(raw), false, on) {
		t.Fatal("reconnect capability was coupled to status, import, or disabled settings")
	}
	for _, bad := range []string{
		strings.Replace(raw, "support.reconnect.suggest", "support.reconnect.cancel", 1),
		strings.Replace(raw, "runtime.reconnect.suggest.v1", "runtime.status.v1", 1),
		strings.Replace(raw, `"ttlSeconds":300`, `"ttlSeconds":901`, 1),
		strings.Replace(raw, `"ttlSeconds":300`, `"ttlSeconds":300,"desiredOn":true`, 1),
		strings.Replace(raw, `"ttlSeconds":300`, `"ttlSeconds":59`, 1),
		strings.Replace(raw, `"device-a"`, `"../device-a"`, 1),
		strings.Replace(raw, "synthetic-reconnect-action-1", "short-operation-id", 1),
		raw + strings.Repeat(" ", 4096),
	} {
		if validConsoleAction([]byte(bad), false, on) {
			t.Fatal("open, unsafe or out-of-scope reconnect request was admitted")
		}
	}
}

func TestConsoleReconnectCapabilityIsIndependentAndAuthenticated(t *testing.T) {
	s, cookie, _ := reauthenticationFixture(t)
	s.config.ControlSupportStatus = true
	for _, enabled := range []bool{false, true} {
		s.config.ControlSupportReconnect = enabled
		w := webCall(s, "/session", "{}", cookie)
		var result map[string]any
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || result["supportStatusActions"] != true {
			t.Fatal("ordinary control session or independent status capability disappeared")
		}
		value, present := result["supportReconnectActions"]
		if present != enabled || enabled && value != true {
			t.Fatal("unexpected reconnect session capability")
		}
	}
	if w := webCall(s, "/session", "{}", nil); strings.Contains(w.Body.String(), "supportReconnectActions") {
		t.Fatal("anonymous response disclosed reconnect capability")
	}
	config := s.config
	config.ControlConsole, config.ControlSupportStatus, config.ReauthenticationACR = false, false, ""
	transport := consoleTransportFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("invalid support-only configuration accessed an identity provider")
		return nil, nil
	})
	if server, err := New(context.Background(), config, transport); server != nil || err != invalid {
		t.Fatal("reconnect was configured for a non-control console")
	}
}

func TestConsoleReconnectForwardsExactDPoPAndFreshAssuranceChallenge(t *testing.T) {
	s, cookie, _ := reauthenticationFixture(t)
	raw := syntheticReconnectAction(syntheticReconnectPayload)
	underlying := s.client.Transport
	forwarded := 0
	const challenge = `{"code":"catalog_reauthentication_required"}`
	s.client.Transport = consoleTransportFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/v1/control/action" {
			return underlying.RoundTrip(r)
		}
		forwarded++
		data, err := io.ReadAll(r.Body)
		auth := r.Header.Get("Authorization")
		if err != nil || string(data) != raw || !strings.HasPrefix(auth, "DPoP ") {
			t.Fatal("reconnect lost its exact authorized action body")
		}
		token := strings.TrimPrefix(auth, "DPoP ")
		if _, err := identity.VerifyProof(r.Header.Get("DPoP"), identity.ProofContext{
			Method: http.MethodPost, URI: r.URL.String(), Token: token, BodyHash: identity.Hash(data), Now: time.Now(),
		}); err != nil {
			t.Fatal("forwarded reconnect proof did not bind the exact body")
		}
		return &http.Response{StatusCode: 403, Header: http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(strings.NewReader(challenge))}, nil
	})
	if w := webCall(s, "/control/action", raw, cookie); w.Code != 400 || forwarded != 0 {
		t.Fatal("disabled reconnect reached upstream")
	}
	s.config.ControlSupportReconnect = true
	if w := webCall(s, "/control/action", raw, cookie); w.Code != 403 || strings.TrimSpace(w.Body.String()) != challenge || forwarded != 1 {
		t.Fatal("fresh MFA challenge did not survive the ordinary Control route")
	}
}
