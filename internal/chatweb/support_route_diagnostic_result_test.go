package chatweb

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
)

type retainedRouteWriter struct {
	*httptest.ResponseRecorder
	readErr, writeErr bool
	writes            int
	beforeFinal       func()
}

func (w *retainedRouteWriter) SetReadDeadline(time.Time) error {
	if w.readErr {
		return errors.New("synthetic unsupported read")
	}
	return nil
}
func (w *retainedRouteWriter) SetWriteDeadline(deadline time.Time) error {
	if deadline.IsZero() {
		return nil
	}
	w.writes++
	if w.writes == 2 && w.beforeFinal != nil {
		w.beforeFinal()
	}
	if w.writeErr {
		return errors.New("synthetic unsupported write")
	}
	return nil
}
func retainedRouteBody(t *testing.T) string {
	t.Helper()
	v := contract.ResultReadRequest{SchemaVersion: 1, Action: contract.Action, TargetDevice: "synthetic-device", CommandID: identity.Hash([]byte("synthetic retained route"))}
	payload, _ := json.Marshal(v)
	raw, _ := json.Marshal(struct {
		Version   int             `json:"version"`
		Action    string          `json:"action"`
		RequestID string          `json:"requestId"`
		Payload   json.RawMessage `json:"payload"`
	}{1, contract.ReadResultGrant, "synthetic-retained-read-0001", payload})
	body, err := policy.Canonical(raw)
	if err != nil {
		t.Fatal("synthetic request")
	}
	return string(body)
}
func retainedRouteView(t *testing.T) contract.RetainedResultView {
	t.Helper()
	request, err := decodeConsoleRouteResult([]byte(retainedRouteBody(t)))
	if err != nil {
		t.Fatal("synthetic request")
	}
	return contract.RetainedResultView{SchemaVersion: 1, Action: contract.Action, TargetDevice: request.TargetDevice, CommandID: request.CommandID,
		RouteRef: contract.RouteReference{PolicyRevision: 13, ContentHash: strings.Repeat("a", 64), OutboundTag: "direct", ProfileID: "synthetic-check", ProfileRevision: 4},
		State:    "completed", Observation: "retained", AcceptedAtMs: time.Now().Add(-time.Minute).UnixMilli(), RetainedUntilMs: time.Now().Add(time.Hour).UnixMilli(), Outcome: "TRUE", Checks: []contract.CheckResult{{Outcome: "TRUE", Code: "ok"}}}
}
func retainedRouteJSON(t *testing.T, value contract.RetainedResultView) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal("synthetic view")
	}
	raw, err = policy.Canonical(raw)
	if err != nil {
		t.Fatal("synthetic view")
	}
	return raw
}
func retainedRouteResponse(body []byte) *http.Response {
	return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body)), Header: http.Header{"Content-Type": {"application/json"}, http.CanonicalHeaderKey(contract.ResultReadBudgetHeader): {"v1:5000"}}}
}
func retainedRouteFixture(t *testing.T) (*Server, *http.Cookie) {
	t.Helper()
	s, cookie, _ := reauthenticationFixture(t)
	s.config.ControlSupportRouteDiagnosticResult = true
	strongAuthentication(&s.sessions[cookie.Value].principal)
	return s, cookie
}
func retainedRouteRequest(s *Server, path, body string, cookie *http.Cookie) *http.Request {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	r.Header.Set("Origin", s.config.Origin)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Syn443-CSRF", "1")
	if cookie != nil {
		r.AddCookie(cookie)
	}
	return r
}
func retainedRouteCall(s *Server, path, body string, cookie *http.Cookie, change func(*http.Request)) *retainedRouteWriter {
	r := retainedRouteRequest(s, path, body, cookie)
	if change != nil {
		change(r)
	}
	w := &retainedRouteWriter{ResponseRecorder: httptest.NewRecorder()}
	s.ServeHTTP(w, r)
	return w
}
func noRetainedResult(t *testing.T, w *retainedRouteWriter) {
	t.Helper()
	if w.Code == 200 || strings.Contains(w.Body.String(), `"observation"`) || strings.Contains(w.Body.String(), `"routeRef"`) || w.Header().Get(contract.ResultReadBudgetHeader) != "" {
		t.Fatal("unauthorized retained bytes or hop metadata released")
	}
}

func TestConsoleRouteResultOptInAndPurposeAreSeparate(t *testing.T) {
	s, cookie := retainedRouteFixture(t)
	body := retainedRouteBody(t)
	calls := 0
	s.client.Transport = consoleTransportFunc(func(*http.Request) (*http.Response, error) {
		calls++
		return retainedRouteResponse(retainedRouteJSON(t, retainedRouteView(t))), nil
	})
	s.config.ControlSupportRouteDiagnosticResult = false
	s.config.ControlSupportRouteDiagnostic = true
	if w := retainedRouteCall(s, routeResultConsolePath, body, cookie, nil); w.Code != 404 || calls != 0 {
		t.Fatal("request flag opened read relay")
	}
	if w := webCall(s, "/session", "{}", cookie); strings.Contains(w.Body.String(), `"supportRouteDiagnosticResults"`) {
		t.Fatal("read capability inferred")
	}
	s.config.ControlSupportRouteDiagnosticResult = true
	s.config.ControlSupportRouteDiagnostic = false
	if w := webCall(s, "/session", "{}", cookie); !strings.Contains(w.Body.String(), `"supportRouteDiagnosticResults":true`) {
		t.Fatal("explicit read capability absent")
	}
	if w := retainedRouteCall(s, routeResultConsolePath, body, nil, nil); w.Code != 401 || calls != 0 {
		t.Fatal("anonymous relay")
	}
	if w := retainedRouteCall(s, "/control/action", body, cookie, nil); w.Code != 400 || calls != 0 {
		t.Fatal("result reached generic consumption")
	}
	for _, bad := range []string{" " + body, strings.Replace(body, `"support.route-diagnostic.result.read"`, `"support.route-diagnostic.request"`, 1), strings.Replace(body, `"commandId":`, `"url":"https://example.invalid","commandId":`, 1)} {
		w := retainedRouteCall(s, routeResultConsolePath, bad, cookie, nil)
		if w.Code != 400 || calls != 0 {
			t.Fatal("noncanonical or open payload forwarded")
		}
	}
	for _, change := range []func(*http.Request){func(r *http.Request) { r.Header.Add("Origin", s.config.Origin) }, func(r *http.Request) { r.Header.Add("X-Syn443-CSRF", "1") }, func(r *http.Request) { r.Header.Set("Range", "bytes=0-1") }, func(r *http.Request) { r.TransferEncoding = []string{"chunked"} }, func(r *http.Request) { r.ContentLength = -1 }, func(r *http.Request) { r.URL.ForceQuery = true }} {
		w := retainedRouteCall(s, routeResultConsolePath, body, cookie, change)
		noRetainedResult(t, w)
		if calls != 0 {
			t.Fatal("unbound headers forwarded")
		}
	}
	w := retainedRouteCall(s, routeResultConsolePath, strings.Repeat("x", 4097), cookie, nil)
	if w.Code != 413 || calls != 0 {
		t.Fatal("request bound")
	}
	for _, without := range []string{"control", "mfa"} {
		bad := s.config
		if without == "control" {
			bad.ControlConsole = false
		} else {
			bad.ReauthenticationACR = ""
		}
		if got, err := New(t.Context(), bad, s.client.Transport); got != nil || err == nil {
			t.Fatal("unsafe result opt-in")
		}
	}
}

func TestConsoleRouteResultSignsExactPrivateURIAndOriginalBodyOnce(t *testing.T) {
	s, cookie := retainedRouteFixture(t)
	body := retainedRouteBody(t)
	reply := retainedRouteJSON(t, retainedRouteView(t))
	calls := 0
	s.client.Transport = consoleTransportFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		actual, err := io.ReadAll(r.Body)
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "DPoP ")
		if err != nil || !ok || r.Method != http.MethodPost || r.URL.String() != s.config.APIOrigin+contract.ResultReadPath || !bytes.Equal(actual, []byte(body)) || r.Header.Get("Origin") != "" || r.Header.Get("X-Syn443-CSRF") != "" || r.Header.Get("Accept-Encoding") != "identity" {
			t.Fatal("request did not use exact private wire")
		}
		proof, err := identity.RequestProof(r.Header.Get("DPoP"), identity.ProofContext{Method: http.MethodPost, URI: r.URL.String(), Token: token, BodyHash: identity.Hash(actual), Now: time.Now()})
		if err != nil || proof.Thumbprint != s.sessions[cookie.Value].principal.Thumbprint || proof.Claims.Nonce != "" {
			t.Fatal("wrong URI/body/key proof")
		}
		if _, err = identity.RequestProof(r.Header.Get("DPoP"), identity.ProofContext{Method: http.MethodPost, URI: s.config.APIOrigin + "/v1/control/action", Token: token, BodyHash: identity.Hash(actual), Now: time.Now()}); err == nil {
			t.Fatal("generic URI accepted private proof")
		}
		return retainedRouteResponse(reply), nil
	})
	w := retainedRouteCall(s, routeResultConsolePath, body, cookie, nil)
	if w.Code != 200 || calls != 1 || !bytes.Equal(w.Body.Bytes(), reply) || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get(contract.ResultReadBudgetHeader) != "" {
		t.Fatal("exact retained projection not relayed once")
	}

	// A normal token refresh may precede the sole Control dispatch. It must not
	// refresh MFA, change the original body or send through the generic path.
	refreshed, refreshCookie, principal := reauthenticationFixture(t)
	refreshed.config.ControlSupportRouteDiagnosticResult = true
	strongAuthentication(principal)
	strongAuthentication(&refreshed.sessions[refreshCookie.Value].principal)
	refreshed.sessions[refreshCookie.Value].accessUntil = time.Now().Add(10 * time.Second)
	base := refreshed.client.Transport
	refreshes, reads := 0, 0
	refreshed.client.Transport = consoleTransportFunc(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "/protocol/openid-connect/token") {
			refreshes++
			return base.RoundTrip(r)
		}
		reads++
		actual, _ := io.ReadAll(r.Body)
		if r.URL.String() != refreshed.config.APIOrigin+contract.ResultReadPath || string(actual) != body {
			t.Fatal("refresh changed private read")
		}
		return retainedRouteResponse(reply), nil
	})
	if w := retainedRouteCall(refreshed, routeResultConsolePath, body, refreshCookie, nil); w.Code != 200 || refreshes != 1 || reads != 1 || !bytes.Equal(w.Body.Bytes(), reply) {
		t.Fatal("bounded refresh/private single-dispatch")
	}
}

func TestConsoleRouteResultRequiresFreshMFAAndRelaysOnlyVerifiedChallenge(t *testing.T) {
	s, cookie := retainedRouteFixture(t)
	body := retainedRouteBody(t)
	v := s.sessions[cookie.Value]
	v.principal.ACR = "0"
	calls := 0
	extra := false
	s.client.Transport = consoleTransportFunc(func(*http.Request) (*http.Response, error) {
		calls++
		data := []byte(`{"code":"catalog_reauthentication_required"}`)
		if extra {
			data = []byte(`{"code":"catalog_reauthentication_required","extra":"hostile"}`)
		}
		return &http.Response{StatusCode: 403, Body: io.NopCloser(bytes.NewReader(data)), ContentLength: int64(len(data)), Header: http.Header{"Content-Type": {"application/json"}}}, nil
	})
	w := retainedRouteCall(s, routeResultConsolePath, body, cookie, nil)
	if w.Code != 403 || !reauthenticationChallenge(w.Body.Bytes()) || calls != 0 {
		t.Fatal("local verified MFA challenge")
	}
	strongAuthentication(&v.principal)
	w = retainedRouteCall(s, routeResultConsolePath, body, cookie, nil)
	if w.Code != 403 || !reauthenticationChallenge(w.Body.Bytes()) || calls != 1 {
		t.Fatal("private verified MFA challenge changed or retried")
	}
	extra = true
	w = retainedRouteCall(s, routeResultConsolePath, body, cookie, nil)
	if w.Code != 403 || reauthenticationChallenge(w.Body.Bytes()) || strings.Contains(w.Body.String(), "hostile") || calls != 2 {
		t.Fatal("untrusted challenge reflected")
	}
	s.client.Transport = consoleTransportFunc(func(*http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 401, Body: io.NopCloser(strings.NewReader(`{"code":"use_dpop_nonce"}`)), Header: http.Header{"DPoP-Nonce": {"synthetic-new-nonce"}}}, nil
	})
	w = retainedRouteCall(s, routeResultConsolePath, body, cookie, nil)
	if w.Code != 401 || calls != 3 || w.Header().Get("DPoP-Nonce") != "" || strings.Contains(w.Body.String(), "nonce") {
		t.Fatal("upstream authentication was reflected or retried")
	}
}

func TestConsoleRouteResultRejectsMalformedAndUncorrelatedViews(t *testing.T) {
	for _, mode := range []string{"wrong-device", "wrong-command", "live", "empty-checks", "private-code", "extra", "noncanonical", "large", "truncated", "media", "encoding", "chunked", "redirect", "unexpected-status"} {
		t.Run(mode, func(t *testing.T) {
			s, cookie := retainedRouteFixture(t)
			calls := 0
			s.client.Transport = consoleTransportFunc(func(*http.Request) (*http.Response, error) {
				calls++
				view := retainedRouteView(t)
				switch mode {
				case "wrong-device":
					view.TargetDevice = "other-device"
				case "wrong-command":
					view.CommandID = identity.Hash([]byte("other command"))
				case "live":
					view.Observation = "live"
				case "empty-checks":
					view.Checks = nil
				case "private-code":
					view.Checks[0].Code = "private_address"
				}
				data := retainedRouteJSON(t, view)
				switch mode {
				case "extra":
					data = bytes.Replace(data, []byte(`"schemaVersion":`), []byte(`"targetAddress":"hostile","schemaVersion":`), 1)
				case "noncanonical":
					data = append([]byte{' '}, data...)
				case "large":
					data = bytes.Repeat([]byte{'x'}, 4097)
				}
				r := retainedRouteResponse(data)
				switch mode {
				case "truncated":
					r.ContentLength++
				case "media":
					r.Header.Set("Content-Type", "text/html")
				case "encoding":
					r.Header.Set("Content-Encoding", "gzip")
				case "chunked":
					r.TransferEncoding = []string{"chunked"}
				case "redirect":
					r.StatusCode = 307
					r.Header.Set("Location", "https://elsewhere.example.invalid/")
				case "unexpected-status":
					r.StatusCode = http.StatusTeapot
				}
				return r, nil
			})
			w := retainedRouteCall(s, routeResultConsolePath, retainedRouteBody(t), cookie, nil)
			noRetainedResult(t, w)
			if w.Code != 502 || calls != 1 {
				t.Fatal("malformed retained response was accepted or retried")
			}
		})
	}
}

func TestConsoleRouteResultBudgetIsCanonicalAndNeverForwarded(t *testing.T) {
	start := time.Now().Add(-time.Second)
	header := http.Header{http.CanonicalHeaderKey(contract.ResultReadBudgetHeader): {"v1:2500"}}
	got, err := retainedRouteHopDeadline(header, start)
	if err != nil || !got.Equal(start.Add(2500*time.Millisecond)) {
		t.Fatal("round trip was renewed or shaved twice")
	}
	for _, value := range []string{"", "v1:0", "v1:5001", "v2:5000", "v1:050", "v1:+50", "v1:1.0", "v1:50 ", "v1:-1", "v1:5000,v1:5000"} {
		if _, err = retainedRouteHopDeadline(http.Header{http.CanonicalHeaderKey(contract.ResultReadBudgetHeader): {value}}, start); err == nil {
			t.Fatal("noncanonical budget accepted")
		}
	}
	if _, err = retainedRouteHopDeadline(http.Header{http.CanonicalHeaderKey(contract.ResultReadBudgetHeader): {"v1:50", "v1:50"}}, start); err == nil {
		t.Fatal("ambiguous budget accepted")
	}
	for _, mode := range []string{"missing", "duplicate", "zero", "version"} {
		t.Run(mode, func(t *testing.T) {
			s, cookie := retainedRouteFixture(t)
			calls := 0
			s.client.Transport = consoleTransportFunc(func(*http.Request) (*http.Response, error) {
				calls++
				r := retainedRouteResponse(retainedRouteJSON(t, retainedRouteView(t)))
				switch mode {
				case "missing":
					r.Header.Del(contract.ResultReadBudgetHeader)
				case "duplicate":
					r.Header.Add(contract.ResultReadBudgetHeader, "v1:50")
				case "zero":
					r.Header.Set(contract.ResultReadBudgetHeader, "v1:0")
				case "version":
					r.Header.Set(contract.ResultReadBudgetHeader, "v2:5000")
				}
				return r, nil
			})
			w := retainedRouteCall(s, routeResultConsolePath, retainedRouteBody(t), cookie, nil)
			noRetainedResult(t, w)
			if w.Code != 502 || calls != 1 {
				t.Fatal("budget fallback or retry")
			}
		})
	}
}

func TestConsoleRouteResultStopsOnSessionOrOriginalWindowLoss(t *testing.T) {
	for _, mode := range []string{"logout", "access", "session", "mfa", "retention", "clock-forward", "final-logout"} {
		t.Run(mode, func(t *testing.T) {
			s, cookie := retainedRouteFixture(t)
			v := s.sessions[cookie.Value]
			calls := 0
			s.client.Transport = consoleTransportFunc(func(*http.Request) (*http.Response, error) {
				calls++
				view := retainedRouteView(t)
				switch mode {
				case "logout":
					s.Close()
				case "access":
					v.accessUntil = time.Now().Add(-time.Second)
				case "session":
					v.expires = time.Now().Add(-time.Second)
				case "mfa":
					v.principal.ACR = "0"
				case "retention":
					view.AcceptedAtMs = time.Now().Add(-time.Hour).UnixMilli()
					view.RetainedUntilMs = time.Now().Add(-time.Second).UnixMilli()
				case "clock-forward":
					later := time.Now().Add(time.Hour)
					s.clock = func() time.Time { return later }
				}
				return retainedRouteResponse(retainedRouteJSON(t, view)), nil
			})
			w := &retainedRouteWriter{ResponseRecorder: httptest.NewRecorder()}
			if mode == "final-logout" {
				w.beforeFinal = s.Close
			}
			s.ServeHTTP(w, retainedRouteRequest(s, routeResultConsolePath, retainedRouteBody(t), cookie))
			noRetainedResult(t, w)
			if calls != 1 {
				t.Fatal("lost window retried")
			}
			if mode == "mfa" && (w.Code != 403 || !reauthenticationChallenge(w.Body.Bytes())) {
				t.Fatal("MFA loss did not preserve verified challenge")
			}
		})
	}
}

type retainedBufferedTransport struct {
	base  http.RoundTripper
	delay time.Duration
}

func (b retainedBufferedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	res, err := b.base.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, 4097))
	res.Body.Close()
	if err != nil {
		return nil, err
	}
	if b.delay > 0 {
		timer := time.NewTimer(b.delay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	}
	res.Body = io.NopCloser(bytes.NewReader(data))
	return res, nil
}
func TestConsoleRouteResultPreservesMonotonicBudgetAcrossBufferedHop(t *testing.T) {
	for _, mode := range []string{"fresh", "buffered-expired"} {
		t.Run(mode, func(t *testing.T) {
			s, cookie := retainedRouteFixture(t)
			raw := retainedRouteBody(t)
			body := retainedRouteJSON(t, retainedRouteView(t))
			var calls atomic.Int32
			var upstream *httptest.Server
			upstream = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				actual, _ := io.ReadAll(r.Body)
				token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "DPoP ")
				_, err := identity.RequestProof(r.Header.Get("DPoP"), identity.ProofContext{Method: http.MethodPost, URI: upstream.URL + contract.ResultReadPath, Token: token, BodyHash: identity.Hash(actual), Now: time.Now()})
				if !ok || err != nil || r.Method != http.MethodPost || r.URL.Path != contract.ResultReadPath || !bytes.Equal(actual, []byte(raw)) || r.Header.Get("Origin") != "" {
					t.Error("real TLS private proof wire")
					w.WriteHeader(401)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Content-Length", strconv.Itoa(len(body)))
				budget := "v1:5000"
				if mode == "buffered-expired" {
					budget = "v1:100"
				}
				w.Header().Set(contract.ResultReadBudgetHeader, budget)
				_, _ = w.Write(body)
			}))
			defer upstream.Close()
			s.config.APIOrigin = upstream.URL
			delay := time.Duration(0)
			if mode == "buffered-expired" {
				delay = 200 * time.Millisecond
			}
			s.client.Transport = retainedBufferedTransport{upstream.Client().Transport, delay}
			browser := httptest.NewServer(s)
			defer browser.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, browser.URL+routeResultConsolePath, strings.NewReader(raw))
			req.Header.Set("Origin", s.config.Origin)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Syn443-CSRF", "1")
			req.AddCookie(cookie)
			res, err := browser.Client().Do(req)
			if err != nil {
				t.Fatal("real browser-facing HTTP", err)
			}
			defer res.Body.Close()
			data, err := io.ReadAll(res.Body)
			if err != nil || calls.Load() != 1 || res.Header.Get(contract.ResultReadBudgetHeader) != "" || res.Header.Get("Cache-Control") != "no-store" {
				t.Fatal("wire count/privacy")
			}
			if mode == "fresh" {
				if res.StatusCode != 200 || !bytes.Equal(data, body) {
					t.Fatal("supported transport did not relay exact bytes")
				}
			} else if res.StatusCode == 200 || bytes.Contains(data, []byte(`"observation"`)) {
				t.Fatal("buffer renewed original read deadline")
			}
		})
	}
}

func TestConsoleRouteResultRejectsUnsupportedWriterBeforeRelease(t *testing.T) {
	for _, mode := range []string{"bare", "read", "write"} {
		t.Run(mode, func(t *testing.T) {
			s, cookie := retainedRouteFixture(t)
			calls := 0
			s.client.Transport = consoleTransportFunc(func(*http.Request) (*http.Response, error) {
				calls++
				return nil, errors.New("unexpected private dispatch")
			})
			base := httptest.NewRecorder()
			var output http.ResponseWriter = base
			if mode != "bare" {
				output = &retainedRouteWriter{ResponseRecorder: base, readErr: mode == "read", writeErr: mode == "write"}
			}
			s.ServeHTTP(output, retainedRouteRequest(s, routeResultConsolePath, retainedRouteBody(t), cookie))
			if base.Code != 503 || calls != 0 || strings.Contains(base.Body.String(), `"observation"`) {
				t.Fatal("unsupported deadline transport reached authority")
			}
		})
	}
}
