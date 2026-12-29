package chatweb

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

func TestConsoleResourceEditsKeepCredentialsAndRequireReviewedExistingRevision(t *testing.T) {
	hash := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	const fields = `"id":"panel-a","name":"Reviewed","providerType":"panel.remnawave","apiVersion":"3.4","enabled":true,"revision":2`
	body := `{"version":1,"action":"resource.put","requestId":"synthetic-request-123","payload":{"resource":{` + fields + `},"secret":{"operation":"keep"},"impactHash":"` + hash + `"}}`
	if !validConsoleAction([]byte(body), false, consoleActionCapabilities{}) || validConsoleAction([]byte(body), true, consoleActionCapabilities{}) {
		t.Fatal("existing metadata edit did not use the control action boundary")
	}
	for _, pair := range [][2]string{
		{`"revision":2`, `"revision":0`}, {`"enabled":true,`, ""}, {"panel.remnawave", "panel.3x-ui"},
		{`"operation":"keep"`, `"operation":"delete"`}, {`"operation":"keep"`, `"operation":"keep","value":{}`},
		{`"name":"Reviewed"`, `"name":"  "`}, {hash, "missing-impact"},
	} {
		if validConsoleAction([]byte(strings.Replace(body, pair[0], pair[1], 1)), false, consoleActionCapabilities{}) {
			t.Fatal("unsupported resource edit reached the catalog boundary")
		}
	}
}

func TestConsoleInvitationActionsAreBoundedAndSeparateFromImport(t *testing.T) {
	for _, action := range []string{"invite.issue", "invite.get", "invite.approve", "invite.revoke", "invite.list", "invite.complete", "invite.admin"} {
		raw, err := json.Marshal(map[string]any{"version": 1, "action": action, "requestId": "synthetic-request-for-invitation", "payload": map[string]any{"id": "sample"}})
		if err != nil {
			t.Fatal(err)
		}
		allowed := action == "invite.issue" || action == "invite.get" || action == "invite.approve" || action == "invite.revoke"
		if validConsoleAction(raw, false, consoleActionCapabilities{}) != allowed || validConsoleAction(raw, true, consoleActionCapabilities{}) || validConsoleAction(append(raw, []byte(strings.Repeat(" ", 8192))...), false, consoleActionCapabilities{}) {
			t.Fatalf("unexpected boundary for %s", action)
		}
	}
}

func TestConsoleLayerDraftLimitIncludesEnvelopeAndUTF8(t *testing.T) {
	for _, suffix := range []string{`}}`, `,"promotion":{}}}`} {
		const prefix = `{"version":1,"action":"configuration.layers.draft.put","requestId":"synthetic-promotion-request","payload":{"draft":{"label":"тест"}`
		raw := []byte(prefix + strings.Repeat(" ", 262144-len(prefix)-len(suffix)) + suffix)
		if !validConsoleAction(raw, false, consoleActionCapabilities{}) ||
			validConsoleAction(append(raw, ' '), false, consoleActionCapabilities{}) ||
			validConsoleAction(raw, true, consoleActionCapabilities{}) {
			t.Fatal("draft write must respect the complete control receipt byte limit")
		}
	}
}

func TestConsolePromotionReadsRequireExactScalarAndBothCapabilities(t *testing.T) {
	const selection = `{"sourceDevice":"device-a","sourceBaseRevision":7,"sourceBaseHash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","sourceDraftId":"source-a","sourceDraftRevision":3,"targetKind":"group","targetId":"group-a","targetDraftId":"copy-a","field":"/network/dnsStrategy","expectedValue":"ipv4_only"}`
	const protocol = "configuration.protocol.get"
	const prepare = "configuration.promotion.prepare"
	check := func(name, payload string, allowed bool) {
		t.Helper()
		raw := []byte(`{"version":1,"action":"` + name + `","requestId":"synthetic-promotion-request","payload":` + payload + `}`)
		if validConsoleAction(raw, false, consoleActionCapabilities{}) != allowed ||
			validConsoleAction(raw, true, consoleActionCapabilities{}) ||
			validConsoleAction(append(raw, []byte(strings.Repeat(" ", 1024))...), false, consoleActionCapabilities{}) {
			t.Fatal("incorrect promotion read boundary")
		}
	}
	check(protocol, `{"includePromotionPrepare":true,"includePromotionDraftCreate":true}`, true)
	check(protocol, `{"includePromotionPrepare":true}`, false)
	check(protocol, `{"includePromotionPrepare":true,"includePromotionDraftCreate":false}`, false)
	check(protocol, `{"includePromotionPrepare":true,"includePromotionDraftCreate":true,"extra":true}`, false)
	check(prepare, selection, true)
	check(prepare, strings.Replace(selection, `"group"`, `"template"`, 1), true)
	for _, pair := range [][2]string{{"/network/dnsStrategy", "/network"}, {"ipv4_only", "other"}, {"copy-a", "source-a"}, {`"group"`, `"device"`}, {"Revision\":7", "Revision\":0"}, {"aaaaaa", "xxxxxx"}, {"}", `,"credentials":{}}`}} {
		check(prepare, strings.Replace(selection, pair[0], pair[1], 1), false)
	}
	check("configuration.promotion.publish", selection, false)
}

func TestConsoleSourceMutationsRemainInTheClosedActionAllowlist(t *testing.T) {
	for _, action := range []string{"source.put", "source.sync", "source.shares.put", "job.get", "job.list", "configuration.preview.request", "configuration.publish", "configuration.request.get", "configuration.inventory.get", "configuration.devices.list", "configuration.users.list", "configuration.layers.draft.get", "configuration.layers.draft.put", "configuration.layers.drafts.list", "configuration.layers.draft.discard", "configuration.history.get"} {
		raw := []byte(`{"version":1,"action":"` + action + `","requestId":"synthetic-request-123","payload":{}}`)
		if !validConsoleAction(raw, false, consoleActionCapabilities{}) {
			t.Fatal("implemented scoped source action rejected")
		}
	}
	for _, action := range []string{"source.delete", "configuration.force-apply", "resource.delete", "users.grant", "configuration.users.get", "configuration.users.put", "/v1/admin"} {
		raw := []byte(`{"version":1,"action":"` + action + `","requestId":"synthetic-request-123","payload":{}}`)
		if validConsoleAction(raw, false, consoleActionCapabilities{}) {
			t.Fatal("unimplemented or arbitrary upstream action admitted")
		}
	}
}

func TestConsoleAllowsOnlyExactBoundedDiagnosticResultRead(t *testing.T) {
	raw := `{"version":1,"action":"diagnostics.window.result.read","requestId":"synthetic-result-read-request","payload":{"id":"device-a","windowId":"` +
		base64.RawURLEncoding.EncodeToString(make([]byte, 32)) + `"}}`
	if !validConsoleAction([]byte(raw), false, consoleActionCapabilities{}) || validConsoleAction([]byte(raw), true, consoleActionCapabilities{}) {
		t.Fatal("diagnostic result must use the ordinary scoped control action")
	}
	for _, invalid := range []string{
		strings.Replace(raw, "result.read", "result.list", 1),
		strings.Replace(raw, "result.read", "result.download", 1),
		strings.Replace(raw, `"version":1`, `"version":2`, 1),
		raw + strings.Repeat(" ", 1024),
	} {
		if validConsoleAction([]byte(invalid), false, consoleActionCapabilities{}) {
			t.Fatal("sibling or oversized diagnostic result route was accepted")
		}
	}
}

func TestConsoleAdmitsOnlyOptedInClosedSupportStatusActions(t *testing.T) {
	const create = `{"schemaVersion":1,"action":"runtime.status.v1","targetDevice":"device-a","ttlSeconds":300}`
	id := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	address := `{"schemaVersion":1,"targetDevice":"device-a","commandId":"` + id + `"}`
	action := func(verb, payload string) []byte {
		return []byte(`{"version":1,"action":"` + verb + `","requestId":"synthetic-support-status-case","payload":` + payload + `}`)
	}
	for verb, body := range map[string]string{
		"support.status.request": create, "support.status.get": address,
		"support.status.cancel": address, "support.status.result.read": address,
	} {
		raw := action(verb, body)
		if validConsoleAction(raw, false, consoleActionCapabilities{}) || validConsoleAction(raw, true, consoleActionCapabilities{status: true}) ||
			!validConsoleAction(raw, false, consoleActionCapabilities{status: true}) {
			t.Fatalf("incorrect support scope for %s", verb)
		}
	}
	for _, raw := range [][]byte{
		action("support.status.result.list", address),
		action("support.status.result.read", strings.Replace(address, id, "invalid", 1)),
		action("support.status.get", strings.Replace(address, `"schemaVersion":1`, `"schemaVersion":1,"extra":true`, 1)),
		action("support.status.request", strings.Replace(create, "300", "901", 1)),
		[]byte(strings.Replace(string(action("support.status.request", create)), "synthetic-support-status-case", "short-request-id", 1)),
		append(action("support.status.request", create), []byte(strings.Repeat(" ", 4096))...),
	} {
		if validConsoleAction(raw, false, consoleActionCapabilities{status: true}) {
			t.Fatal("unrecognized or malformed support action reached the control API")
		}
	}
}

func TestConsoleSupportStatusCapabilityIsExplicitAndControlOnly(t *testing.T) {
	s, cookie, _ := reauthenticationFixture(t)
	for _, enabled := range []bool{false, true} {
		s.config.ControlSupportStatus = enabled
		w := webCall(s, "/session", "{}", cookie)
		var result map[string]any
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil {
			t.Fatal("session status unavailable")
		}
		value, present := result["supportStatusActions"]
		if present != enabled || enabled && value != true {
			t.Fatal("unexpected availability of device status actions")
		}
	}
	config := s.config
	config.ControlConsole, config.ReauthenticationACR = false, ""
	transport := consoleTransportFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("a support-only configuration must be refused before creating an identity provider")
		return nil, nil
	})
	if server, err := New(context.Background(), config, transport); server != nil || err != invalid {
		t.Fatal("support status can only be configured on a control console")
	}
}

type consoleTransportFunc func(*http.Request) (*http.Response, error)

func (f consoleTransportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestConsoleDeviceTargetStaysInBoundPendingLogin(t *testing.T) {
	s, _, principal := webFixture(t)
	s.config.ControlConsole = true
	principal.Scope = "syn443.control"
	device := "synthetic-device_" + strings.Repeat("x", 47)
	underlying := s.client.Transport
	s.client.Transport = consoleTransportFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/protocol/openid-connect/token" || r.GetBody == nil {
			t.Error("unexpected outbound request during login")
			return underlying.RoundTrip(r)
		}
		body, err := r.GetBody()
		if err != nil {
			t.Error("token exchange body unavailable")
			return underlying.RoundTrip(r)
		}
		raw, err := io.ReadAll(body)
		body.Close()
		if err != nil || strings.Contains(string(raw), device) || strings.Contains(r.URL.String(), device) {
			t.Error("device leaked to token endpoint")
		}
		return underlying.RoundTrip(r)
	})
	w := webCall(s, "/login", `{"device":"`+device+`"}`, nil)
	if w.Code != 200 || strings.Contains(w.Body.String(), device) || strings.Contains(w.Header().Get("Set-Cookie"), device) {
		t.Fatal("device leaked before authorization or login failed")
	}
	var link map[string]string
	if json.Unmarshal(w.Body.Bytes(), &link) != nil {
		t.Fatal("authorization URL missing")
	}
	auth, err := url.Parse(link["url"])
	if err != nil || auth.Query().Get("redirect_uri") != s.config.Origin+"/callback" {
		t.Fatal("OIDC redirect URI changed")
	}
	state := auth.Query().Get("state")
	if state == "" || s.pending[state].device != device {
		t.Fatal("device target is not bound to pending state")
	}
	path := "/callback?" + url.Values{"code": {"test-code"}, "state": {state}, "iss": {s.config.Issuer}}.Encode()
	other := webCall(s, "/login", `{}`, nil)
	if other.Code != 200 {
		t.Fatal("unrelated pending login")
	}
	call := func(cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		r.AddCookie(cookie)
		out := httptest.NewRecorder()
		s.ServeHTTP(out, r)
		return out
	}
	if out := call(other.Result().Cookies()[0]); out.Code != 401 || out.Header().Get("Location") != "" || strings.Contains(out.Body.String(), device) {
		t.Fatal("unrelated cookie accessed pending device")
	}
	cookie := w.Result().Cookies()[0]
	if out := call(cookie); out.Code != 303 || out.Header().Get("Location") != "/#device="+device {
		t.Fatal("bound callback did not restore device target")
	}
	if out := call(cookie); out.Code != 401 || out.Header().Get("Location") != "" {
		t.Fatal("device callback was replayable")
	}
}

func TestConsoleLoginRejectsInvalidDeviceTargetsWithoutCreatingPendingState(t *testing.T) {
	s, _, _ := webFixture(t)
	s.config.ControlConsole = true
	for name, body := range map[string]string{
		"empty":     `{"device":""}`,
		"long":      `{"device":"` + strings.Repeat("a", 65) + `"}`,
		"url":       `{"device":"//foreign.example.invalid/"}`,
		"fragment":  `{"device":"device#other"}`,
		"unicode":   `{"device":"устройство"}`,
		"null":      `{"device":null}`,
		"number":    `{"device":42}`,
		"duplicate": `{"device":"device-a","device":"device-b"}`,
		"case":      `{"Device":"device-a"}`,
		"unknown":   `{"returnTo":"/"}`,
		"oversize":  `{` + strings.Repeat(" ", 512) + `}`,
	} {
		w := webCall(s, "/login", body, nil)
		if w.Code != 400 || len(w.Result().Cookies()) != 0 || len(s.pending) != 0 {
			t.Fatalf("invalid device target admitted: %s", name)
		}
	}
}

func TestConsoleCallbackRecoveryKeepsStatusAndDoesNotReflectOAuthData(t *testing.T) {
	s, _, _ := webFixture(t)
	const browserAccept = "text/html,application/xhtml+xml,*/*;q=0.8"
	for _, tc := range []struct {
		name, accept string
		control      bool
		malformed    bool
		status       int
		wantHTML     bool
	}{
		{"missing state binding", browserAccept, true, false, 401, true},
		{"invalid response", browserAccept, true, true, 400, true},
		{"API request", "application/json", true, false, 401, false},
		{"HTML unacceptable", "text/html;q=0.00, */*", true, false, 401, false},
		{"chat browser", browserAccept, false, false, 401, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s.config.ControlConsole = tc.control
			const code, state = "synthetic-callback-code", "synthetic-callback-state"
			query := url.Values{"code": {code}, "state": {state}, "iss": {s.config.Issuer}}
			if tc.malformed {
				query.Add("code", "duplicate")
			}
			r := httptest.NewRequest("GET", "/callback?"+query.Encode(), nil)
			r.Header.Set("Accept", tc.accept)
			w := httptest.NewRecorder()
			s.ServeHTTP(w, r)
			if w.Code != tc.status || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "no-referrer" || w.Header().Get("Location") != "" {
				t.Fatal("callback failure changed HTTP or privacy contract")
			}
			body := w.Body.String()
			if strings.Contains(body, code) || strings.Contains(body, state) {
				t.Fatal("OAuth data reflected in callback error")
			}
			if tc.wantHTML {
				if w.Header().Get("Content-Type") != "text/html; charset=utf-8" || !strings.Contains(body, `href="/"`) || !strings.Contains(body, "Вернуться ко входу") {
					t.Fatal("missing same-origin login recovery")
				}
			} else if body != "chat_web_unavailable\n" {
				t.Fatal("non-console browser or API response changed")
			}
		})
	}
}

func TestConsoleUsesSeparateCookieAudienceAndOnlyClosedControlActions(t *testing.T) {
	s, _, principal := webFixture(t)
	s.config.ControlConsole = true
	principal.Scope = "syn443.control"
	underlying := s.client.Transport
	var mu sync.Mutex
	var forwarded []string
	var reviews []string
	s.client.Transport = consoleTransportFunc(func(r *http.Request) (*http.Response, error) {
		if strings.HasPrefix(r.URL.Path, "/v1/") {
			mu.Lock()
			forwarded = append(forwarded, r.URL.Path)
			reviews = append(reviews, r.Header.Get("X-SYN443-Configuration-Review"))
			mu.Unlock()
		}
		return underlying.RoundTrip(r)
	})
	cookie := loginWeb(t, s)
	if cookie.Name != "__Host-syn443-control" || !cookie.Secure {
		t.Fatal("support/control cookie collision")
	}
	body := `{"version":1,"action":"source.list","requestId":"synthetic-request-123","payload":{"owner":"synthetic-user","after":""}}`
	if w := webCall(s, "/control/action", body, cookie); w.Code != 200 {
		t.Fatal("control forwarding", w.Code)
	}
	mu.Lock()
	if len(forwarded) != 2 || forwarded[0] != "/v1/control/action" || forwarded[1] != "/v1/control/action" ||
		reviews[0] != "" || reviews[1] != "" {
		t.Fatal("proxy URI/nonce retry changed authority")
	}
	mu.Unlock()
	job := `{"version":1,"action":"configuration.request.get","requestId":"synthetic-poll-request","payload":{"id":"synthetic-preview-request"}}`
	if w := webCall(s, "/control/action", job, cookie); w.Code != 200 {
		t.Fatal("configuration job did not reach the control API", w.Code)
	}
	mu.Lock()
	if reviews[len(reviews)-1] != "1" {
		t.Fatal("configuration job did not request web review")
	}
	mu.Unlock()
	history := `{"version":1,"action":"job.list","requestId":"synthetic-history-request","payload":{"sourceId":"source-a","after":""}}`
	if w := webCall(s, "/control/action", history, cookie); w.Code != 200 {
		t.Fatal("scoped job history did not reach the control API", w.Code)
	}
	report := `{"version":1,"action":"telemetry.summary.get","requestId":"synthetic-report-request","payload":{"hour":"2026-01-02T01:00Z"}}`
	if w := webCall(s, "/control/action", report, cookie); w.Code != 200 {
		t.Fatal("scoped telemetry report did not reach the control API", w.Code)
	}
	shares := `{"version":1,"action":"source.shares.put","requestId":"synthetic-share-request","payload":{"id":"source-a","revision":1,"shares":{"revision":0,"recipients":[]}}}`
	if w := webCall(s, "/control/action", shares, cookie); w.Code != 200 {
		t.Fatal("source recipient mutation did not reach the control API", w.Code)
	}
	request := httptest.NewRequest("POST", "/control/action", strings.NewReader(body))
	request.AddCookie(cookie)
	blocked := httptest.NewRecorder()
	s.ServeHTTP(blocked, request)
	if blocked.Code != 403 {
		t.Fatal("console bypassed CSRF")
	}
	if w := webCall(s, "/chat/self", `{}`, cookie); w.Code != 404 {
		t.Fatal("control token reached chat", w.Code)
	}
	for _, bad := range []string{
		strings.Replace(body, "source.list", "source.delete", 1),
		strings.Replace(body, "source.list", "configuration.force-apply", 1),
		strings.Replace(body, `"version":1`, `"version":2`, 1),
		strings.Replace(body, `"version":1`, `"version":1,"version":1`, 1),
		strings.Replace(body, `"requestId":"synthetic-request-123"`, `"requestId":"short"`, 1),
		strings.Replace(body, `"payload":`, `"unknown":true,"payload":`, 1),
	} {
		if w := webCall(s, "/control/action", bad, cookie); w.Code != 400 {
			t.Fatal("open control envelope", w.Code)
		}
	}
	if w := webCall(s, "/control/action", strings.Repeat("x", 278529), cookie); w.Code != 413 {
		t.Fatal("console body bound", w.Code)
	}
	principal.Scope = "syn443.chat"
	for _, session := range s.sessions {
		session.accessUntil = s.clock()
	}
	if w := webCall(s, "/control/action", body, cookie); w.Code != 401 {
		t.Fatal("refresh crossed administrative scope", w.Code)
	}
	for _, path := range []string{"/", "/app.js", "/style.css"} {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 200 || w.Header().Get("Content-Security-Policy") == "" || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("console asset boundary", path, w.Code)
		}
	}
	if strings.Contains(s.cookieName(true), "admin") {
		t.Fatal("login cookie collision")
	}
}

// Reserved providers and administrative writes outside the adapter contract
// must stop at the console even when the browser has a valid control session.
func TestConsoleProviderMutationsStopBeforeAnyUpstreamRequest(t *testing.T) {
	s, _, principal := webFixture(t)
	s.config.ControlConsole = true
	principal.Scope = "syn443.control"
	cookie := loginWeb(t, s)

	transport := s.client.Transport
	calls := 0
	s.client.Transport = consoleTransportFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		return transport.RoundTrip(r)
	})

	for _, action := range []string{
		"remnawave.user.put", "remnawave.quota.put", "remnawave.squad.put",
		"netbird.group.delete", "x-ui.user.put", "3x-ui.user.put",
		"tailscale.peer.delete", "zerotier.network.put",
	} {
		t.Run(action, func(t *testing.T) {
			body := `{"version":1,"action":"` + action + `","requestId":"synthetic-provider-request","payload":{}}`
			response := webCall(s, "/control/action", body, cookie)
			if response.Code != http.StatusBadRequest || calls != 0 {
				t.Fatalf("unexpected provider admission: HTTP %d, %d outbound requests", response.Code, calls)
			}
		})
	}
}

func TestConsolePlannedProvidersReturnFixedReasonOnlyForExactRequests(t *testing.T) {
	s, _, principal := webFixture(t)
	s.config.ControlConsole = true
	principal.Scope = "syn443.control"
	cookie := loginWeb(t, s)
	s.client.Transport = consoleTransportFunc(func(*http.Request) (*http.Response, error) {
		t.Error("reserved provider reached an upstream service")
		return nil, invalid
	})
	const path = "/control/action"
	const probe = `{"version":1,"action":"x-ui.user.put","requestId":"synthetic-provider-request","payload":{}}`
	hash := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	edit := `{"version":1,"action":"resource.put","requestId":"synthetic-provider-request","payload":{"resource":{"id":"panel-a","name":"Reserved","providerType":"panel.x-ui","apiVersion":"design-v1","enabled":true,"revision":2},"secret":{"operation":"keep"},"impactHash":"` + hash + `"}}`
	check := func(body string) {
		t.Helper()
		if validConsoleAction([]byte(body), false, consoleActionCapabilities{}) {
			t.Fatal("planned action became dispatchable")
		}
		w := webCall(s, path, body, cookie)
		if w.Code != 400 || w.Header().Get("Content-Type") != "application/json" || w.Body.String() != "{\"code\":\"not_implemented\"}\n" {
			t.Fatal("missing fixed provider refusal")
		}
	}
	for _, action := range []string{"x-ui.user.put", "3x-ui.user.put", "tailscale.peer.delete", "zerotier.network.put"} {
		check(strings.Replace(probe, "x-ui.user.put", action, 1))
	}
	for _, kind := range []string{"panel.x-ui", "panel.3x-ui", "overlay.tailscale", "overlay.zerotier"} {
		check(strings.Replace(edit, "panel.x-ui", kind, 1))
	}
	for _, bad := range []string{
		strings.Replace(probe, "x-ui.user.put", "netbird.group.delete", 1),
		strings.Replace(probe, "x-ui.user.put", "x-ui.user.put.extra", 1),
		strings.Replace(probe, "{}", `{"target":"untrusted"}`, 1),
		strings.Replace(probe, "{}", "null", 1),
		strings.Replace(probe, "synthetic-provider-request", "bad", 1),
		strings.Replace(probe, `"version":1`, `"version":1,"version":1`, 1),
		strings.Replace(edit, `"apiVersion":"design-v1",`, "", 1),
		strings.Replace(edit, "panel.x-ui", "panel.other", 1),
		strings.Replace(edit, "keep", "delete", 1),
		strings.Replace(edit, hash, "incorrect", 1),
		edit + strings.Repeat(" ", 4096),
	} {
		if w := webCall(s, path, bad, cookie); w.Code != 400 || w.Body.String() != "chat_web_unavailable\n" {
			t.Fatal("invalid input acquired a provider classification")
		}
	}
	if w := webCall(s, path, probe, nil); w.Code != 401 {
		t.Fatal("provider reply without a session")
	}
	r := httptest.NewRequest("POST", path, strings.NewReader(probe))
	r.Header.Set("Origin", s.config.Origin)
	r.Header.Set("Content-Type", "application/json")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("provider reply without CSRF")
	}
	v := s.sessions[cookie.Value]
	v.principal.Scope = "openid"
	if w := webCall(s, path, probe, cookie); w.Code != 403 {
		t.Fatal("provider reply without control scope")
	}
	v.principal.Scope = "syn443.control"
	v.accessUntil = s.clock()
	if w := webCall(s, path, probe, cookie); w.Code != 401 {
		t.Fatal("expired provider request should not refresh its session")
	}
}

func TestConsoleMissingScopeCannotCreateSessionAndSupportCannotProxyControl(t *testing.T) {
	s, _, _ := webFixture(t)
	s.config.ControlConsole = true
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.token(context.Background(), &session{key: key}, nil); e == nil {
		t.Fatal("support token created administrative session")
	}
	s.config.ControlConsole = false
	cookie := loginWeb(t, s)
	if w := webCall(s, "/control/action", `{}`, cookie); w.Code != 404 {
		t.Fatal("support BFF reached control API", w.Code)
	}
	for _, action := range []string{"source.list", "source.get", "source.snapshot", "source.shares.get", "resource.get", "configuration.draft.get", "configuration.draft.put"} {
		raw := []byte(`{"version":1,"action":"` + action + `","requestId":"synthetic-request-123","payload":{}}`)
		if !validConsoleAction(raw, false, consoleActionCapabilities{}) {
			t.Fatal("implemented action unavailable", action)
		}
	}
	request := httptest.NewRequest(http.MethodGet, "/app.js", nil)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, request)
	data, _ := io.ReadAll(w.Result().Body)
	if strings.Contains(string(data), "configuration.draft.put") {
		t.Fatal("support served console assets")
	}
}

func TestManualSourceImportUsesSeparateBoundAndExactControlBody(t *testing.T) {
	s, _, principal := webFixture(t)
	s.config.ControlConsole = true
	principal.Scope = "syn443.control"
	const path = "/control/source/import"
	raw := `{"version":1,"action":"source.import","requestId":"synthetic-import-request","payload":{"id":"source-a","revision":1,"data":"` +
		strings.Repeat("YWFh", 72000) + `"}}`
	upstream := s.client.Transport
	var forwarded int
	s.client.Transport = consoleTransportFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/v1/control/action" {
			return upstream.RoundTrip(r)
		}
		body, e := io.ReadAll(r.Body)
		if e != nil || string(body) != raw || r.Header.Get("DPoP") == "" || !strings.HasPrefix(r.Header.Get("Authorization"), "DPoP ") {
			t.Fatal("import reached upstream without its exact body or bound authority")
		}
		forwarded++
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(strings.NewReader(`{"id":"synthetic-import-job","sourceId":"source-a","phase":"queued"}`))}, nil
	})
	cookie := loginWeb(t, s)
	if w := webCall(s, "/control/action", raw, cookie); w.Code != 413 {
		t.Fatal("ordinary action admitted the large upload", w.Code)
	}
	if w := webCall(s, path, strings.Replace(raw, "source.import", "source.put", 1), cookie); w.Code != 400 {
		t.Fatal("import endpoint admitted another action", w.Code)
	}
	s.sourceImports <- struct{}{}
	if w := webCall(s, path, raw, cookie); w.Code != 503 {
		t.Fatal("concurrent source import exceeded its slot budget", w.Code)
	}
	<-s.sourceImports
	if w := webCall(s, path, raw, cookie); w.Code != 200 || forwarded != 1 {
		t.Fatal("valid source import did not reach its existing job API", w.Code)
	}
}

func TestPatternFlyAssetsAreScopedToControlConsole(t *testing.T) {
	if !ControlAssetsReady() {
		t.Skip("GitHub Actions builds the console bundle before running Go tests")
	}
	s, _, _ := webFixture(t)
	entries, err := assets.ReadDir("assets/control/ui")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		path := "/ui/" + entry.Name()
		t.Run(entry.Name(), func(t *testing.T) {
			s.config.ControlConsole = true
			w := httptest.NewRecorder()
			s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
			types := map[string]string{
				".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8",
				".woff2": "font/woff2", ".svg": "image/svg+xml",
			}
			_, ext, _ := strings.Cut(entry.Name(), ".")
			if w.Code != http.StatusOK || w.Header().Get("Content-Type") != types["."+ext] || w.Body.Len() == 0 {
				t.Fatalf("expected embedded PatternFly asset, got HTTP %d", w.Code)
			}
			csp := w.Header().Get("Content-Security-Policy")
			if !strings.Contains(csp, "font-src 'self'; img-src 'self'") || strings.Contains(csp, "unsafe-") {
				t.Fatal("control console asset policy is not same-origin")
			}
			s.config.ControlConsole = false
			w = httptest.NewRecorder()
			s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
			if w.Code == http.StatusOK || strings.Contains(w.Header().Get("Content-Security-Policy"), "font-src") {
				t.Fatal("support surface unexpectedly served console assets")
			}
		})
	}
}

func TestOnlySourceDetailCanReturnAllBoundedProfileIdentifiers(t *testing.T) {
	s, _, principal := webFixture(t)
	s.config.ControlConsole = true
	principal.Scope = "syn443.control"
	upstream := s.client.Transport
	size := 600 * 1024
	s.client.Transport = consoleTransportFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/v1/control/action" {
			return upstream.RoundTrip(r)
		}
		data := `"` + strings.Repeat("p", size-2) + `"`
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(data))}, nil
	})
	cookie := loginWeb(t, s)
	raw := `{"version":1,"action":"source.get","requestId":"fixture-dependency-result","payload":{"id":"source-a"}}`
	if w := webCall(s, "/control/action", raw, cookie); w.Code != 200 || w.Body.Len() != size {
		t.Fatal("source detail was truncated", w.Code)
	}
	if w := webCall(s, "/control/action", strings.Replace(raw, "source.get", "source.shares.get", 1), cookie); w.Code != 502 {
		t.Fatal("foreign action received the larger allowance", w.Code)
	}
	size = 704*1024 + 1
	if w := webCall(s, "/control/action", raw, cookie); w.Code != 502 {
		t.Fatal("oversize source detail succeeded", w.Code)
	}
}
