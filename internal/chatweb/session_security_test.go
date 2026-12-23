package chatweb

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestHTTPSChatCookiesStaySecureWithFixtureIssuer(t *testing.T) {
	for _, surface := range []string{"standalone", "console"} {
		for _, tc := range []struct {
			name, origin    string
			fixture, secure bool
		}{
			{"https", "https://web.example.invalid", false, true},
			{"https-fixture", "https://web.example.invalid", true, true},
			{"loopback-http", "http://127.0.0.1:17850", true, false},
		} {
			t.Run(surface+"/"+tc.name, func(t *testing.T) {
				s := chatSurfaceFixture(t, surface)
				s.config.Origin, s.config.FixtureHTTP = tc.origin, tc.fixture
				name := "syn443-admin"
				if surface == "console" {
					name = "syn443-control"
				}
				if tc.secure {
					name = "__Host-" + name
				}
				check := func(cookies []*http.Cookie, want string, age int) {
					t.Helper()
					if len(cookies) != 1 {
						t.Fatal("expected exactly one browser cookie")
					}
					c := cookies[0]
					if c.Name != want || c.Secure != tc.secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode ||
						c.Path != "/" || c.Domain != "" || c.MaxAge != age || (c.Value == "") != (age < 0) {
						t.Fatal("incorrect browser cookie binding or lifetime")
					}
				}
				login := webCall(s, "/login", "{}", nil)
				check(login.Result().Cookies(), name+"-login", 300)
				cookie := loginWeb(t, s)
				check([]*http.Cookie{cookie}, name, 3600)
				logout := webCall(s, "/logout", "{}", cookie)
				check(logout.Result().Cookies(), name, -1)
			})
		}
	}
}

type chatEndOfBody func()

func (f chatEndOfBody) Read([]byte) (int, error) {
	f()
	return 0, io.EOF
}

func TestChatSessionExpiresBeforeRelayOrRelease(t *testing.T) {
	for _, surface := range []string{"standalone", "console"} {
		for _, stage := range []string{"request", "refresh", "refresh-nonce", "nonce", "response", "live"} {
			t.Run(surface+"/"+stage, func(t *testing.T) {
				s := chatSurfaceFixture(t, surface)
				cookie := loginWeb(t, s)
				v := s.sessions[cookie.Value]
				if _, ok := v.ctx.Deadline(); !ok {
					t.Fatal("browser session has no absolute deadline")
				}
				// Keep the injected clock far from the machine clock. A fresh
				// access token cannot extend the browser session.
				v.expires = time.Unix(946684800, 0)
				now := v.expires.Add(-5 * time.Second)
				s.clock = func() time.Time { return now }
				v.accessUntil = now.Add(time.Minute)
				if stage == "request" || strings.HasPrefix(stage, "refresh") {
					v.accessUntil = now
				}
				expire := chatEndOfBody(func() { now = v.expires })
				var request io.Reader = strings.NewReader("{}")
				if stage == "request" {
					request = io.MultiReader(request, expire)
				}
				const content = `{"data":"synthetic-private-chunk"}`
				calls := 0
				s.client.Transport = consoleTransportFunc(func(r *http.Request) (*http.Response, error) {
					calls++
					until, ok := r.Context().Deadline()
					if !ok || time.Until(until) > 5*time.Second || r.Context().Err() != nil {
						t.Fatal("relay did not inherit the remaining browser lifetime")
					}
					token := strings.HasSuffix(r.URL.Path, "/token")
					if token != strings.HasPrefix(stage, "refresh") || !token && r.URL.Path != "/v1/admin/chat/download" {
						t.Fatal("unexpected upstream request")
					}
					code, data := http.StatusOK, content
					header := http.Header{"Content-Type": {"application/json"}}
					if token {
						data = `{"access_token":"synthetic-access","refresh_token":"synthetic-refresh","token_type":"DPoP","expires_in":300}`
					}
					if strings.HasSuffix(stage, "nonce") {
						code = http.StatusUnauthorized
						header.Set("DPoP-Nonce", "synthetic-nonce")
					}
					var body io.Reader = strings.NewReader(data)
					if stage != "live" {
						body = io.MultiReader(body, expire)
					}
					return &http.Response{StatusCode: code, Header: header, Body: io.NopCloser(body)}, nil
				})
				w := requestWithChatContext(s, "/chat/download", request, cookie, v.chatContext)
				if stage == "live" {
					if calls != 1 || w.Code != http.StatusOK || w.Body.String() != content ||
						w.Header().Get("Content-Disposition") != `attachment; filename="chunk.json"` {
						t.Fatal("authorized download failed before expiry")
					}
					return
				}
				want := 1
				if stage == "request" {
					want = 0
				}
				if calls != want || w.Code != http.StatusUnauthorized || w.Header().Get("Content-Disposition") != "" ||
					strings.Contains(w.Body.String(), "synthetic-") || webCall(s, "/session", "{}", cookie).Code != http.StatusUnauthorized {
					t.Fatal("expired session relayed a request, retried or released private data", calls, w.Code)
				}
			})
		}
	}
}

func TestChatLogoutCancelsInFlightRelay(t *testing.T) {
	for _, action := range []string{"logout", "replace-login"} {
		t.Run(action, func(t *testing.T) {
			s := chatSurfaceFixture(t, "console")
			old := loginWeb(t, s)
			upstream := s.client.Transport
			entered := make(chan struct{})
			s.client.Transport = consoleTransportFunc(func(r *http.Request) (*http.Response, error) {
				if strings.HasSuffix(r.URL.Path, "/token") {
					return upstream.RoundTrip(r)
				}
				close(entered)
				<-r.Context().Done()
				// A buffered response can still arrive after cancellation.
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
					Body: io.NopCloser(strings.NewReader(`{"data":"synthetic-private-chunk"}`))}, nil
			})
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { done <- webCall(s, "/chat/download", "{}", old) }()
			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				t.Fatal("chat relay did not start")
			}
			if action == "logout" {
				if webCall(s, "/logout", "{}", old).Code != http.StatusOK {
					t.Fatal("logout failed")
				}
			} else {
				fresh := loginWebReplacing(t, s, old)
				if webCall(s, "/session", "{}", fresh).Code != http.StatusOK {
					t.Fatal("login replacement lost its new session")
				}
			}
			select {
			case w := <-done:
				if w.Code != http.StatusUnauthorized || w.Header().Get("Content-Disposition") != "" ||
					strings.Contains(w.Body.String(), "synthetic-private-chunk") {
					t.Fatal("late download escaped its original session", w.Code)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("session termination did not cancel the relay")
			}
		})
	}
}

func TestChatRelayCancellationPreservesLiveSession(t *testing.T) {
	t.Run("relay-timeout", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			cfg := Config{Origin: "https://web.example.invalid", Issuer: "https://issuer.example.invalid", APIOrigin: "https://api.example.invalid", ClientID: "support-web"}
			principal := identity.Principal{Issuer: cfg.Issuer, Subject: "test-admin", Expires: time.Now().Add(5 * time.Minute).Unix()}
			s := newServer(cfg, verifyFunc(func(context.Context, string, time.Time) (identity.Principal, error) {
				return principal, nil
			}), consoleTransportFunc(func(r *http.Request) (*http.Response, error) {
				data := `{"data":"synthetic-private-chunk"}`
				if strings.HasSuffix(r.URL.Path, "/token") {
					proof, err := identity.VerifyProof(r.Header.Get("DPoP"), identity.ProofContext{Method: "POST", URI: r.URL.String(), Now: time.Now()})
					if err != nil {
						t.Fatal(err)
					}
					principal.Thumbprint = proof.Thumbprint
					data = `{"access_token":"synthetic-access","refresh_token":"synthetic-refresh","token_type":"DPoP","expires_in":300}`
				} else {
					time.Sleep(20 * time.Second)
					synctest.Wait()
					if r.Context().Err() != context.DeadlineExceeded {
						t.Fatal("relay did not enforce its own deadline")
					}
				}
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
					Body: io.NopCloser(strings.NewReader(data))}, nil
			}))
			defer s.Close()
			s.client.Timeout = 0 // Isolate the BFF budget from the HTTP client's shorter timeout.
			cookie := loginWeb(t, s)
			v := s.sessions[cookie.Value]
			w := webCall(s, "/chat/download", "{}", cookie)
			if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "synthetic-private-chunk") ||
				webCall(s, "/session", "{}", cookie).Code != http.StatusOK {
				t.Fatal("relay deadline released a response or invalidated the login", w.Code)
			}
			time.Sleep(time.Until(v.expires))
			synctest.Wait()
			s.mu.Lock()
			defer s.mu.Unlock()
			if v.ctx.Err() != context.DeadlineExceeded || s.sessions[cookie.Value] != nil {
				t.Fatal("idle session retained credentials past its absolute deadline")
			}
		})
	})
	for _, stage := range []string{"deadline", "refresh", "refresh-timeout", "response"} {
		t.Run(stage, func(t *testing.T) {
			s, _, _ := webFixture(t)
			cookie := loginWeb(t, s)
			v := s.sessions[cookie.Value]
			refresh := strings.HasPrefix(stage, "refresh")
			if refresh {
				v.accessUntil = s.clock().Add(10 * time.Second)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if stage == "deadline" {
				expired, stop := context.WithDeadline(ctx, time.Now().Add(-time.Second))
				defer stop()
				ctx = expired
			}
			r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/chat/download", strings.NewReader("{}"))
			r.AddCookie(cookie)
			r.Header.Set("Origin", s.config.Origin)
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-Syn443-CSRF", "1")
			r.Header.Set("X-Syn443-Chat-Context", v.chatContext)
			upstream := s.client.Transport
			calls := 0
			s.client.Transport = consoleTransportFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				if strings.HasSuffix(r.URL.Path, "/token") != refresh {
					t.Fatal("unexpected upstream request")
				}
				if stage == "refresh-timeout" {
					return nil, context.DeadlineExceeded
				}
				cancel()
				if stage == "refresh" {
					return nil, r.Context().Err()
				}
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
					Body: io.NopCloser(strings.NewReader(`{"data":"synthetic-private-chunk"}`))}, nil
			})
			w := httptest.NewRecorder()
			s.ServeHTTP(w, r)
			s.client.Transport = upstream
			want := 1
			if stage == "deadline" {
				want = 0
			}
			if calls != want || w.Code != http.StatusServiceUnavailable || w.Header().Get("Content-Disposition") != "" ||
				strings.Contains(w.Body.String(), "synthetic-private-chunk") || v.ctx.Err() != nil {
				t.Fatal("request cancellation invalidated a live session or released content", calls, w.Code)
			}
			if webCall(s, "/chat/self", "{}", cookie).Code != http.StatusOK {
				t.Fatal("session did not survive a cancelled request")
			}
		})
	}
}
