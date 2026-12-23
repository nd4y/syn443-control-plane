package chatweb

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

const expiryChunk = `{"data":"synthetic-private-chunk"}`

// The transport, verifier and response reader advance one injected clock on
// the handler's goroutine. The issuer always reports a lifetime of 120 seconds.
type signedExpiryFixture struct {
	s                           *Server
	now, releaseAt              time.Time
	exp                         int64
	verifyDelay                 time.Duration
	grants, verified, downloads int
}

func newSignedExpiryFixture(t *testing.T, refresh bool) (*signedExpiryFixture, *http.Cookie) {
	t.Helper()
	f := &signedExpiryFixture{now: time.Unix(1_900_000_000, 0)}
	cfg := Config{Origin: "https://web.example.invalid", Issuer: "https://id.example.invalid",
		APIOrigin: "https://api.example.invalid", ClientID: "support-web", Audience: "support-api"}
	var thumb, access string
	verify := verifyFunc(func(_ context.Context, token string, _ time.Time) (identity.Principal, error) {
		if token != access || thumb == "" {
			t.Fatal("unexpected verification input")
		}
		f.verified++
		f.now = f.now.Add(f.verifyDelay)
		return identity.Principal{Issuer: cfg.Issuer, Subject: "synthetic", Thumbprint: thumb, Expires: f.exp}, nil
	})
	transport := consoleTransportFunc(func(r *http.Request) (*http.Response, error) {
		defer r.Body.Close()
		var body io.Reader
		switch r.URL.String() {
		case cfg.Issuer + "/protocol/openid-connect/token":
			proof, err := identity.VerifyProof(r.Header.Get("DPoP"), identity.ProofContext{
				Method: "POST", URI: r.URL.String(), Now: f.now,
			})
			if err != nil || r.ParseForm() != nil {
				t.Fatal("invalid token request")
			}
			f.grants++
			switch f.grants {
			case 1:
				if r.PostForm.Get("grant_type") != "authorization_code" {
					t.Fatal("missing code exchange")
				}
				thumb = proof.Thumbprint
			case 2:
				if !refresh || proof.Thumbprint != thumb || r.PostForm.Get("grant_type") != "refresh_token" ||
					r.PostForm.Get("refresh_token") != "refresh-1" {
					t.Fatal("unexpected refresh")
				}
			default:
				t.Fatal("unexpected token retry")
			}
			access = fmt.Sprintf("access-%d", f.grants)
			f.now = f.now.Add(2 * time.Second)
			body = strings.NewReader(fmt.Sprintf(`{"access_token":"%s","refresh_token":"refresh-%d","token_type":"DPoP","expires_in":120}`, access, f.grants))
		case cfg.APIOrigin + "/v1/admin/chat/download":
			f.downloads++
			if r.Header.Get("Authorization") != "DPoP "+access {
				t.Fatal("relay used the wrong credential")
			}
			body = io.MultiReader(strings.NewReader(expiryChunk), chatEndOfBody(func() {
				if !f.releaseAt.IsZero() {
					f.now = f.releaseAt
				}
			}))
		default:
			t.Fatal("unexpected request")
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(body)}, nil
	})
	f.s = newServer(cfg, verify, transport)
	f.s.clock = func() time.Time { return f.now }
	t.Cleanup(f.s.Close)
	if !refresh {
		return f, nil
	}
	// The initial credential remains valid but has entered the refresh window.
	start := f.now
	f.exp = start.Add(3 * time.Minute).Unix()
	cookie := loginWeb(t, f.s)
	f.now = start.Add(100 * time.Second)
	return f, cookie
}

func TestChatAccessLifetimeUsesEarlierSignedOrReportedExpiry(t *testing.T) {
	for _, flow := range []string{"callback", "refresh"} {
		for _, tc := range []struct {
			name         string
			signed, want time.Duration
		}{
			{"signed", time.Minute, time.Minute},
			{"reported", 3 * time.Minute, 2 * time.Minute},
		} {
			t.Run(flow+"/"+tc.name, func(t *testing.T) {
				f, cookie := newSignedExpiryFixture(t, flow == "refresh")
				start := f.now
				f.exp = start.Add(tc.signed).Unix()
				f.verifyDelay = 3 * time.Second
				if cookie == nil {
					cookie = loginWeb(t, f.s)
				}
				w := webCall(f.s, "/chat/download", "{}", cookie)
				if w.Code != http.StatusOK || w.Body.String() != expiryChunk || f.downloads != 1 ||
					f.verified != f.grants || (flow == "refresh" && f.grants != 2) {
					t.Fatal("valid token did not authorize exactly one download")
				}
				v := f.s.sessions[cookie.Value]
				if v == nil || !v.accessUntil.Equal(start.Add(tc.want)) {
					t.Fatal("access deadline ignored signed expiry, issuer lifetime or elapsed verification time")
				}
			})
		}
	}
}

func TestChatAccessRejectsMissingExpiryAndExpiryDuringVerification(t *testing.T) {
	for _, flow := range []string{"callback", "refresh"} {
		for _, tc := range []struct {
			name          string
			signed, delay time.Duration
		}{
			{"zero", 0, 0},
			{"signed", 5 * time.Second, 3 * time.Second},
			{"reported", 3 * time.Minute, 118 * time.Second},
		} {
			t.Run(flow+"/"+tc.name, func(t *testing.T) {
				f, cookie := newSignedExpiryFixture(t, flow == "refresh")
				f.exp = 0
				if tc.signed > 0 {
					f.exp = f.now.Add(tc.signed).Unix()
				}
				f.verifyDelay = tc.delay
				prior := f.verified
				if cookie == nil {
					login := webCall(f.s, "/login", "{}", nil)
					var link map[string]string
					if login.Code != http.StatusOK || json.Unmarshal(login.Body.Bytes(), &link) != nil {
						t.Fatal("login failed")
					}
					u, err := url.Parse(link["url"])
					if err != nil || u.Query().Get("state") == "" || len(login.Result().Cookies()) != 1 {
						t.Fatal("missing browser binding")
					}
					w := reauthenticationCallback(f.s, u, login.Result().Cookies()[0], nil)
					if w.Code != http.StatusUnauthorized || w.Header().Get("Location") != "" || len(f.s.sessions) != 0 {
						t.Fatal("callback accepted an invalid access lifetime")
					}
					for _, c := range w.Result().Cookies() {
						if c.Name == f.s.cookieName(false) && c.Value != "" {
							t.Fatal("invalid callback issued a session cookie")
						}
					}
				} else {
					v := f.s.sessions[cookie.Value]
					deadline := v.accessUntil
					w := webCall(f.s, "/chat/download", "{}", cookie)
					if w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), "synthetic-private") ||
						v.access != "access-1" || v.refresh != "refresh-1" || !v.accessUntil.Equal(deadline) {
						t.Fatal("invalid refresh installed credentials or released data")
					}
				}
				if f.verified != prior+1 || f.grants != f.verified || f.downloads != 0 {
					t.Fatal("expected one verification and no relay")
				}
			})
		}
	}
}

func TestChatAccessExpiryBlocksBufferedDownload(t *testing.T) {
	for _, flow := range []string{"callback", "refresh"} {
		for _, offset := range []time.Duration{-time.Nanosecond, 0, time.Nanosecond} {
			t.Run(flow+"/"+offset.String(), func(t *testing.T) {
				f, cookie := newSignedExpiryFixture(t, flow == "refresh")
				deadline := f.now.Add(time.Minute)
				f.exp = deadline.Unix()
				f.releaseAt = deadline.Add(offset)
				if cookie == nil {
					cookie = loginWeb(t, f.s)
				}
				w := webCall(f.s, "/chat/download", "{}", cookie)
				if f.downloads != 1 || !f.now.Equal(f.releaseAt) || flow == "refresh" && f.verified != 2 {
					t.Fatal("expected one complete buffered response")
				}
				if offset < 0 {
					if w.Code != http.StatusOK || w.Body.String() != expiryChunk ||
						w.Header().Get("Content-Disposition") != `attachment; filename="chunk.json"` {
						t.Fatal("valid response withheld before signed expiry")
					}
				} else if w.Code != http.StatusUnauthorized || w.Header().Get("Content-Disposition") != "" ||
					strings.Contains(w.Body.String(), "synthetic-private") {
					t.Fatal("download released at or after signed expiry")
				}
			})
		}
	}
}
