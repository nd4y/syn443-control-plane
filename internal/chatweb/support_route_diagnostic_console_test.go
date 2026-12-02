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
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

func syntheticRouteDiagnosticAction(t *testing.T) string {
	t.Helper()
	raw := `{"version":1,"action":"support.route-diagnostic.request","requestId":"synthetic-route-request-0001","payload":{"schemaVersion":1,"action":"runtime.diagnostics.route.v1","targetDevice":"synthetic-device","ttlSeconds":300,"routeRef":{"policyRevision":13,"contentHash":"` + strings.Repeat("1", 64) + `","outboundTag":"direct","profileId":"synthetic-check","profileRevision":4}}}`
	canonical, err := policy.Canonical([]byte(raw))
	if err != nil {
		t.Fatal("synthetic route action is invalid")
	}
	return string(canonical)
}

func TestConsoleAcceptsOnlyCanonicalAssignedRouteRequest(t *testing.T) {
	raw := syntheticRouteDiagnosticAction(t)
	enabled := consoleActionCapabilities{routeDiagnostic: true}
	if validConsoleAction([]byte(raw), false, consoleActionCapabilities{}) ||
		validConsoleAction([]byte(raw), false, consoleActionCapabilities{status: true, reconnect: true, archive: true}) ||
		validConsoleAction([]byte(raw), true, enabled) ||
		!validConsoleAction([]byte(raw), false, enabled) {
		t.Fatal("route diagnostic action was coupled to a different capability or route")
	}
	for _, bad := range []string{
		" " + raw,
		raw + strings.Repeat(" ", 4096),
		strings.Replace(raw, "synthetic-route-request-0001", "short-request-0001", 1),
		strings.Replace(raw, "support.route-diagnostic.request", "support.route-diagnostic.cancel", 1),
		strings.Replace(raw, `"schemaVersion":1`, `"schemaVersion":2`, 1),
		strings.Replace(raw, `"profileRevision":4`, `"profileRevision":4,"target":"example.invalid"`, 1),
		strings.Replace(raw, `"profileRevision":4`, `"profileRevision":0`, 1),
		strings.Replace(raw, `"ttlSeconds":300`, `"ttlSeconds":59`, 1),
		strings.Replace(raw, `"synthetic-device"`, `"../synthetic-device"`, 1),
	} {
		if validConsoleAction([]byte(bad), false, enabled) {
			t.Fatal("unbound or malformed diagnostic request reached the Control route")
		}
	}
}

func TestConsoleRouteDiagnosticCapabilityRequiresControlAndAssurance(t *testing.T) {
	s, cookie, _ := reauthenticationFixture(t)
	s.config.ControlSupportArchive = true
	for _, enabled := range []bool{false, true} {
		s.config.ControlSupportRouteDiagnostic = enabled
		w := webCall(s, "/session", "{}", cookie)
		var fields map[string]any
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &fields) != nil || fields["supportArchiveActions"] != true {
			t.Fatal("independent archive capability changed")
		}
		value, present := fields["supportRouteDiagnosticActions"]
		if present != enabled || enabled && value != true {
			t.Fatal("unexpected route diagnostic capability")
		}
	}
	if w := webCall(s, "/session", "{}", nil); strings.Contains(w.Body.String(), "supportRouteDiagnosticActions") {
		t.Fatal("an unbound browser session saw diagnostics capability")
	}
	transport := consoleTransportFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("invalid console attempted to access the identity provider")
		return nil, nil
	})
	c := s.config
	c.ControlSupportArchive = false
	c.ReauthenticationACR = ""
	if server, err := New(context.Background(), c, transport); server != nil || err != invalid {
		t.Fatal("missing step-up assurance enabled assigned diagnostics")
	}
	c = s.config
	c.ControlSupportArchive = false
	c.ControlConsole, c.ReauthenticationACR = false, ""
	if server, err := New(context.Background(), c, transport); server != nil || err != invalid {
		t.Fatal("non-Control console enabled assigned diagnostics")
	}
}

func TestConsoleRouteDiagnosticForwardsExactProofAndAssuranceChallenge(t *testing.T) {
	s, cookie, _ := reauthenticationFixture(t)
	body := syntheticRouteDiagnosticAction(t)
	base := s.client.Transport
	calls := 0
	const challenge = `{"code":"catalog_reauthentication_required"}`
	s.client.Transport = consoleTransportFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/v1/control/action" {
			return base.RoundTrip(r)
		}
		calls++
		data, err := io.ReadAll(r.Body)
		auth := r.Header.Get("Authorization")
		if err != nil || string(data) != body || !strings.HasPrefix(auth, "DPoP ") {
			t.Fatal("Control received a different route diagnostic body")
		}
		if _, err := identity.VerifyProof(r.Header.Get("DPoP"), identity.ProofContext{
			Method: http.MethodPost, URI: r.URL.String(), Token: strings.TrimPrefix(auth, "DPoP "),
			BodyHash: identity.Hash(data), Now: time.Now(),
		}); err != nil {
			t.Fatal("Control proof did not bind the original body")
		}
		return &http.Response{StatusCode: 403, Header: http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(strings.NewReader(challenge))}, nil
	})
	if w := webCall(s, "/control/action", body, cookie); w.Code != 400 || calls != 0 {
		t.Fatal("disabled route diagnostic action reached Control")
	}
	s.config.ControlSupportRouteDiagnostic = true
	if w := webCall(s, "/control/action", body, cookie); w.Code != 403 || calls != 1 || strings.TrimSpace(w.Body.String()) != challenge {
		t.Fatal("Control assurance rejection did not reach the original browser")
	}
}
