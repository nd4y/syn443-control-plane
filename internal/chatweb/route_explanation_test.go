package chatweb

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestManualRouteExplanationDoesNotForwardOrRetainTheDestination(t *testing.T) {
	s, _, p := webFixture(t)
	const path = "/control/route-explanation"
	const raw = `{"rules":[{"id":"deny","match":{"domains":["manual.example.invalid"]},"action":"reject","matchAll":false}],"dnsRules":[],"dnsFinal":"system","routeFinal":"direct","query":{"domain":"manual.example.invalid","dnsType":"A"}}`
	chat := loginWeb(t, s)
	if w := webCall(s, path, raw, chat); w.Code != 404 {
		t.Fatal("standalone chat exposed the preview", w.Code)
	}
	s.config.ControlConsole = true
	p.Scope = "syn443.control"
	cookie := loginWeb(t, s)
	s.client.Transport = consoleTransportFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("manual preview forwarded the destination")
		return nil, nil
	})
	response := webCall(s, path, raw, cookie)
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"rule":"deny"`) || strings.Contains(response.Body.String(), "manual.example.invalid") || !strings.Contains(response.Header().Get("Cache-Control"), "no-store") {
		t.Fatal("expected a noncacheable, destination-free result")
	}
	for _, tc := range []struct {
		dnsType string
		want    bool
	}{
		{"AAAA", true},
		{"A", false},
	} {
		const address = "fd00:1::53"
		input := strings.Replace(raw, `"dnsType":"A"`, `"address":"`+address+`","dnsType":"`+tc.dnsType+`"`, 1)
		w := webCall(s, path, input, cookie)
		var result map[string]json.RawMessage
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &result) != nil ||
			!strings.Contains(w.Header().Get("Cache-Control"), "no-store") ||
			!strings.Contains(w.Body.String(), `"rule":"deny"`) ||
			strings.Contains(w.Body.String(), "manual.example.invalid") || strings.Contains(w.Body.String(), address) {
			t.Fatalf("%s: expected a noncacheable reject decision without the supplied destination", tc.dnsType)
		}
		flag, present := result["privateResolution"]
		if present != tc.want || present && string(flag) != "true" {
			t.Fatalf("%s: privateResolution must be true for a matching private address and omitted otherwise", tc.dnsType)
		}
	}
	hiddenDomain := strings.Replace(raw, `"domain":"manual.example.invalid"`, `"address":"2001:db8::a","domainUnavailable":true`, 1)
	observed := webCall(s, path, hiddenDomain, cookie)
	if observed.Code != 200 || !strings.Contains(observed.Body.String(), `"status":"incomplete","rule":"deny"`) ||
		strings.Contains(observed.Body.String(), "2001:db8") || strings.Contains(observed.Body.String(), "manual.example.invalid") {
		t.Fatal("unavailable hostname was disclosed or treated as a literal")
	}
	for _, bad := range []string{strings.Replace(raw, `"domain":"manual.example.invalid"`, `"domain":"manual.example.invalid","domainUnavailable":true`, 1), strings.Replace(raw, "manual.example.invalid", "bad/host", 1), strings.Replace(raw, `"query":`, `"providerToken":"unused","query":`, 1)} {
		if w := webCall(s, path, bad, cookie); w.Code != 400 {
			t.Fatal("invalid shape accepted")
		}
	}
	conflict := strings.Replace(raw, `"dnsRules":[]`, `"dnsRules":[{"id":"main","match":{"domains":["manual.example.invalid"]},"server":"system"},{"id":"duplicate","match":{"domains":["manual.example.invalid"]},"server":"secure"}]`, 1)
	rejected := webCall(s, path, conflict, cookie)
	if rejected.Code != 400 || !strings.Contains(rejected.Header().Get("Content-Type"), "application/json") ||
		strings.TrimSpace(rejected.Body.String()) != `{"code":"dns_rule_conflict"}` ||
		!strings.Contains(rejected.Header().Get("Cache-Control"), "no-store") {
		t.Fatal("conflicting DNS preview did not return a bounded, noncacheable reason")
	}
	if w := webCall(s, path, strings.Repeat("x", routeExplanationLimit+1), cookie); w.Code != 413 {
		t.Fatal("request limit missing")
	}
	if w := webCall(s, path, raw, nil); w.Code != 401 {
		t.Fatal("session missing")
	}
	s.sessions[cookie.Value].principal.Scope = "openid"
	if w := webCall(s, path, raw, cookie); w.Code != 403 {
		t.Fatal("scope missing")
	}
}
