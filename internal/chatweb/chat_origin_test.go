package chatweb

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func readChatContext(t *testing.T, s *Server, cookie *http.Cookie) string {
	t.Helper()
	w := webCall(s, "/session", "{}", cookie)
	var status struct {
		Authenticated bool   `json:"authenticated"`
		ChatContext   string `json:"chatContext"`
	}
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" ||
		identity.Decode(w.Body.Bytes(), &status, false) != nil || !status.Authenticated {
		t.Fatal("authenticated session metadata unavailable")
	}
	ctx := status.ChatContext
	raw, err := base64.RawURLEncoding.Strict().DecodeString(ctx)
	if err != nil || len(raw) != 32 || len(ctx) != 43 || ctx == cookie.Value ||
		strings.Contains(w.Body.String(), cookie.Value) || strings.Contains(w.Body.String(), "synthetic-access") ||
		strings.Contains(w.Body.String(), "synthetic-refresh") {
		t.Fatal("invalid chat context or exposed credential")
	}
	return ctx
}

func chatSurfaceFixture(t *testing.T, surface string) *Server {
	t.Helper()
	s, _, p := webFixture(t)
	if surface == "console" {
		s.config.ControlConsole = true
		s.config.ChatAPIOrigin = "https://chat.example.invalid"
		p.Scope = "syn443.control"
	}
	return s
}

func TestChatContextBoundToLoginAndNeverForwarded(t *testing.T) {
	for _, surface := range []string{"standalone", "console"} {
		t.Run(surface, func(t *testing.T) {
			s := chatSurfaceFixture(t, surface)
			old := loginWeb(t, s)
			prior := readChatContext(t, s, old)
			if readChatContext(t, s, old) != prior {
				t.Fatal("session read rotated the chat context")
			}
			fresh := loginWebReplacing(t, s, old)
			current := readChatContext(t, s, fresh)
			if current == prior || fresh.Value == old.Value {
				t.Fatal("new login reused an old browser binding")
			}
			for _, cookie := range []*http.Cookie{nil, old} {
				w := webCall(s, "/session", "{}", cookie)
				if w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), "chatContext") {
					t.Fatal("anonymous or replaced session published a chat context")
				}
			}
			calls := 0
			s.client.Transport = consoleTransportFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.URL.Path != "/v1/admin/chat/send" || len(r.Header.Values("X-Syn443-Chat-Context")) != 0 ||
					len(r.Header.Values("Cookie")) != 0 {
					t.Fatal("unexpected forward or browser credentials sent upstream")
				}
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
					Body: io.NopCloser(strings.NewReader("{}"))}, nil
			})
			// A stale tab supplies its original context with the browser's new cookie.
			w := requestWithChatContext(s, "/chat/send", strings.NewReader("{}"), fresh, prior)
			if w.Code != http.StatusUnauthorized || calls != 0 || strings.Contains(w.Body.String(), current) ||
				strings.Contains(w.Body.String(), prior) {
				t.Fatal("stale tab reached the new session or received its context")
			}
			w = requestWithChatContext(s, "/chat/send", strings.NewReader("{}"), fresh, current)
			if w.Code != http.StatusOK || calls != 1 {
				t.Fatal("current browser binding did not forward exactly once")
			}
		})
	}
}

type observedChatBody struct {
	io.Reader
	read bool
}

func (b *observedChatBody) Read(p []byte) (int, error) {
	b.read = true
	return b.Reader.Read(p)
}

func TestChatContextRejectsInvalidHeadersBeforeBodyAndGate(t *testing.T) {
	for _, surface := range []string{"standalone", "console"} {
		t.Run(surface, func(t *testing.T) {
			s := chatSurfaceFixture(t, surface)
			cookie := loginWeb(t, s)
			current := readChatContext(t, s, cookie)
			foreign := readChatContext(t, s, loginWeb(t, s))
			if foreign == current || readChatContext(t, s, cookie) != current {
				t.Fatal("contexts are not independent for two live sessions")
			}
			s.client.Transport = consoleTransportFunc(func(*http.Request) (*http.Response, error) {
				t.Fatal("invalid context reached an upstream")
				return nil, invalid
			})
			wrong := "A" + current[1:]
			if wrong == current {
				wrong = "B" + current[1:]
			}
			for _, action := range []string{"self", "inbox", "incident/lookup", "messages", "send", "read",
				"uploads/begin", "uploads/part", "uploads/status", "uploads/complete", "uploads/cancel", "download"} {
				for _, tc := range []struct {
					name   string
					values []string
				}{
					{"missing", nil}, {"empty", []string{""}}, {"wrong", []string{wrong}},
					{"foreign", []string{foreign}}, {"duplicate", []string{current, current}},
					{"mixed", []string{current, foreign}}, {"merged", []string{current + "," + current}},
					{"padded", []string{" " + current}},
				} {
					body := &observedChatBody{Reader: strings.NewReader("{}")}
					w := requestWithChatContext(s, "/chat/"+action, body, cookie, tc.values...)
					if w.Code != http.StatusUnauthorized || body.read || strings.Contains(w.Body.String(), current) {
						t.Fatalf("invalid binding reached body or was not refused: %s %s status %d", action, tc.name, w.Code)
					}
				}
			}
			s.mu.Lock()
			v := s.sessions[cookie.Value]
			s.mu.Unlock()
			if v == nil {
				t.Fatal("invalid binding retired the current user's session")
			}
			select {
			case v.gate <- struct{}{}:
			default:
				t.Fatal("invalid binding left the session busy")
			}
			defer func() { <-v.gate }()
			if w := requestWithChatContext(s, "/chat/self", strings.NewReader("{}"), cookie, foreign); w.Code != http.StatusUnauthorized {
				t.Fatal("invalid context competed for the session gate")
			}
			if w := webCall(s, "/chat/self", "{}", cookie); w.Code != http.StatusServiceUnavailable {
				t.Fatal("the occupied gate did not exclude a valid context")
			}
		})
	}
}

func TestConsoleWithoutChatOmitsChatContext(t *testing.T) {
	s, _, p := webFixture(t)
	s.config.ControlConsole = true
	p.Scope = "syn443.control"
	cookie := loginWeb(t, s)
	w := webCall(s, "/session", "{}", cookie)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "chatContext") {
		t.Fatal("unavailable chat advertised a context")
	}
	if w := requestWithChatContext(s, "/chat/self", strings.NewReader("{}"), cookie); w.Code != http.StatusNotFound {
		t.Fatal("disabled chat exposed a session check")
	}
}

func TestConsoleChatAndControlUseTheirPinnedOriginsAndIndependentNonces(t *testing.T) {
	s, _, principal := webFixture(t)
	s.config.ControlConsole = true
	s.config.ChatAPIOrigin = "https://chat.example.invalid"
	principal.Scope = "syn443.control"
	cookie := loginWeb(t, s)
	s.config.APIOrigin = "https://control.example.invalid"
	challenges := map[string]int{}
	calls := map[string]int{}
	s.client.Transport = consoleTransportFunc(func(r *http.Request) (*http.Response, error) {
		origin := r.URL.Scheme + "://" + r.URL.Host
		expected := "control-nonce"
		if origin == s.config.ChatAPIOrigin {
			expected = "chat-nonce"
			if r.URL.Path != "/v1/admin/chat/inbox" {
				t.Fatal("chat path escaped its allowlist")
			}
		} else if origin != s.config.APIOrigin || r.URL.Path != "/v1/control/action" {
			t.Fatal("request escaped pinned origins")
		}
		body, e := io.ReadAll(r.Body)
		if e != nil {
			t.Fatal(e)
		}
		proof, e := identity.RequestProof(r.Header.Get("DPoP"), identity.ProofContext{Method: "POST", URI: r.URL.String(), Token: "synthetic-access", BodyHash: identity.Hash(body), Now: s.clock()})
		if e != nil || proof.Thumbprint != principal.Thumbprint {
			t.Fatal("wrong target, access token or key proof", e)
		}
		calls[origin]++
		status := 200
		headers := http.Header{"Content-Type": []string{"application/json"}}
		if proof.Claims.Nonce != expected {
			if proof.Claims.Nonce != "" {
				t.Fatal("nonce borrowed from the other API")
			}
			challenges[origin]++
			status = 401
			headers.Set("DPoP-Nonce", expected)
		}
		return &http.Response{StatusCode: status, Header: headers, Body: io.NopCloser(strings.NewReader(`{}`))}, nil
	})
	for i := 0; i < 3; i++ {
		for _, request := range []struct{ path, body string }{{"/chat/inbox", `{}`}, {"/control/action", `{"version":1,"action":"source.list","requestId":"synthetic-request-123","payload":{}}`}} {
			w := webCall(s, request.path, request.body, cookie)
			if w.Code != 200 {
				t.Fatalf("routed request rejected: %s status%d", request.path, w.Code)
			}
		}
	}
	for _, origin := range []string{s.config.APIOrigin, s.config.ChatAPIOrigin} {
		if challenges[origin] != 1 || calls[origin] != 4 {
			t.Fatal("repeated challenge or missing actual request")
		}
	}
}

func TestConsoleRejectsUnsafeChatOriginsBeforeIssuerDiscovery(t *testing.T) {
	s, _, _ := webFixture(t)
	for _, origin := range []string{"http://chat.example.invalid", "https://user@chat.example.invalid", "https://chat.example.invalid/v1", "https://chat.example.invalid?x=1", "https://chat.example.invalid#x", "https://chat.example.invalid/", "http://127.0.0.1:17845"} {
		c := s.config
		c.FixtureHTTP = false
		c.ChatAPIOrigin = origin
		// Keep every other field valid so this specifically checks the override.
		c.APIOrigin = "https://control.example.invalid"
		c.Issuer = "https://id.example.invalid/realms/test"
		tr := consoleTransportFunc(func(*http.Request) (*http.Response, error) {
			t.Fatal("unsafe origin reached discovery")
			return nil, invalid
		})
		if got, e := New(context.Background(), c, tr); e == nil || got != nil {
			t.Fatal("unsafe chat origin accepted")
		}
	}
}
