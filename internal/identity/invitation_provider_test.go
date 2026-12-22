package identity

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	invitationIssuer    = "https://id.example.invalid/realms/test"
	invitationJWKS      = invitationIssuer + "/protocol/openid-connect/certs"
	invitationDiscovery = `{"issuer":"` + invitationIssuer + `","jwks_uri":"` + invitationJWKS + `"}`
)

// This transport never opens a socket. The only allowed operations are public
// metadata reads, even when discovery returns a redirect or an untrusted URI.
type invitationMetadata struct {
	calls   int
	keys    []byte
	faultAt string
	status  int
	body    string
	err     error
	cancel  context.CancelFunc
}

func (m *invitationMetadata) transport(t *testing.T) roundTrip {
	return func(r *http.Request) (*http.Response, error) {
		m.calls++
		if r.Method != http.MethodGet || r.Body != nil || r.Header.Get("Authorization") != "" {
			t.Error("unexpected authenticated or non-metadata request")
			return nil, ErrInvalid
		}
		var stage, body string
		switch r.URL.String() {
		case invitationIssuer + "/.well-known/openid-configuration":
			stage, body = "discovery", invitationDiscovery
		case invitationJWKS:
			stage, body = "jwks", string(m.keys)
		default:
			t.Error("request escaped the pinned metadata endpoints")
			return nil, ErrInvalid
		}
		status := http.StatusOK
		if stage == m.faultAt {
			if m.cancel != nil {
				m.cancel()
			}
			if m.err != nil {
				return nil, m.err
			}
			status, body = m.status, m.body
		}
		headers := make(http.Header)
		if status >= 300 && status < 400 {
			headers.Set("Location", "https://other.example.invalid/redirect")
		}
		return &http.Response{StatusCode: status, Header: headers, Body: io.NopCloser(strings.NewReader(body))}, nil
	}
}

func (m *invitationMetadata) open(t *testing.T, ctx context.Context) (*Provider, error) {
	return NewInvitationEnrollmentProvider(ctx, invitationIssuer, "syn443-api", "syn443-android", m.transport(t), false)
}

func TestInvitationProviderTransientStartup(t *testing.T) {
	ctx := context.Background()
	for _, stage := range []string{"discovery", "jwks"} {
		for _, fault := range []struct {
			name   string
			status int
			err    error
		}{
			{"502", 502, nil}, {"503", 503, nil}, {"504", 504, nil},
			{"dns", 0, &net.DNSError{Err: "lookup failed", IsNotFound: true}},
			{"refused", 0, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}},
			{"timeout", 0, &net.OpError{Op: "read", Net: "tcp", Err: os.ErrDeadlineExceeded}},
		} {
			t.Run(stage+"/"+fault.name, func(t *testing.T) {
				m := invitationMetadata{faultAt: stage, status: fault.status, err: fault.err}
				if p, err := NewProvider(ctx, invitationIssuer, "syn443-api", "syn443-android", m.transport(t), false); err == nil || p != nil {
					t.Fatal("regular provider accepted a startup outage")
				}
				m.calls = 0
				p, err := m.open(t, ctx)
				if err != nil || p == nil || !p.loaded.IsZero() || p.attempted.IsZero() || len(p.oidc.Keys) != 0 {
					t.Fatal("expected invitation-only startup without OIDC keys")
				}
				want := 1
				if stage == "jwks" {
					want = 2
				}
				requireInvitationDenied(t, p, "invalid", time.Now())
				if m.calls != want {
					t.Fatal("unexpected metadata request during startup backoff")
				}
			})
		}
	}
}

func TestInvitationProviderRejectsUntrustedMetadata(t *testing.T) {
	ctx := context.Background()
	reject := func(t *testing.T, m invitationMetadata) {
		t.Helper()
		if p, err := m.open(t, ctx); err == nil || p != nil {
			t.Fatal("untrusted metadata enabled enrollment")
		}
		want := 1
		if m.faultAt == "jwks" {
			want = 2
		}
		if m.calls != want {
			t.Fatal("metadata request did not stop at the rejected endpoint")
		}
	}
	for _, stage := range []string{"discovery", "jwks"} {
		for _, status := range []int{300, 301, 302, 303, 307, 308, 400, 401, 403, 404, 429, 500, 501, 505} {
			t.Run(stage+"/"+strconv.Itoa(status), func(t *testing.T) {
				reject(t, invitationMetadata{faultAt: stage, status: status})
			})
		}
		for _, tc := range []struct {
			name string
			err  error
		}{
			{"certificate", x509.UnknownAuthorityError{Cert: &x509.Certificate{}}},
			{"unclassified", errors.New("unclassified transport error")},
			{"cancelled-transport", context.Canceled},
		} {
			t.Run(stage+"/"+tc.name, func(t *testing.T) {
				reject(t, invitationMetadata{faultAt: stage, err: tc.err})
			})
		}
	}
	for _, issuer := range []string{"http://id.example.invalid", "http://127.0.0.1:1234", invitationIssuer + "/", invitationIssuer + "?query"} {
		m := invitationMetadata{faultAt: "discovery", status: 503}
		if p, err := NewInvitationEnrollmentProvider(ctx, issuer, "syn443-api", "syn443-android", m.transport(t), false); err == nil || p != nil || m.calls != 0 {
			t.Fatal("invalid issuer reached discovery or enabled enrollment")
		}
	}
	for _, tc := range []struct {
		stage, name, body string
	}{
		{"discovery", "malformed", "not JSON"},
		{"discovery", "wrong-issuer", strings.Replace(invitationDiscovery, invitationIssuer, "https://other.example.invalid", 1)},
		{"discovery", "downgrade", strings.Replace(invitationDiscovery, invitationJWKS, "http://id.example.invalid/realms/test/protocol/openid-connect/certs", 1)},
		{"discovery", "foreign-host", strings.Replace(invitationDiscovery, invitationJWKS, "https://other.example.invalid/certs", 1)},
		{"discovery", "wrong-path", strings.Replace(invitationDiscovery, invitationJWKS, invitationIssuer+"/other", 1)},
		{"jwks", "empty", `{"keys":[]}`},
		{"jwks", "invalid-key", `{"keys":[{"kty":"RSA","kid":"fixture","alg":"RS256","use":"sig"}]}`},
	} {
		t.Run(tc.stage+"/"+tc.name, func(t *testing.T) {
			reject(t, invitationMetadata{faultAt: tc.stage, status: 200, body: tc.body})
		})
	}
}

func TestInvitationProviderRejectsCancelledContext(t *testing.T) {
	for _, stage := range []string{"discovery", "jwks"} {
		t.Run(stage, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			m := invitationMetadata{faultAt: stage, cancel: cancel, status: 503}
			if p, err := m.open(t, ctx); err == nil || p != nil || ctx.Err() == nil {
				t.Fatal("cancellation during metadata request treated as an outage")
			}
			before := m.calls
			m.err = os.ErrDeadlineExceeded
			if p, err := m.open(t, ctx); err == nil || p != nil || m.calls != before {
				t.Fatal("cancelled startup accepted a transport timeout")
			}
		})
	}
}

func requireInvitationDenied(t *testing.T, p *Provider, token string, now time.Time) {
	t.Helper()
	if principal, err := p.Verify(context.Background(), token, now); err == nil || !reflect.DeepEqual(principal, Principal{}) {
		t.Fatal("rejected login returned an identity or succeeded")
	}
}

func TestInvitationProviderRecoveryKeepsOIDCBindings(t *testing.T) {
	ctx := context.Background()
	key, keys := rsaFixture(t)
	thumb, err := PublicJWK(&ec(t).PublicKey).Thumbprint()
	if err != nil {
		t.Fatal("fixture thumbprint failed")
	}
	now := time.Unix(1800000000, 0)
	claims := map[string]any{
		"iss": invitationIssuer, "sub": "test-user", "aud": "syn443-api", "azp": "syn443-android",
		"iat": now.Unix(), "exp": now.Unix() + 300, "cnf": map[string]string{"jkt": thumb},
	}
	header := []byte(`{"alg":"RS256","typ":"JWT","kid":"fixture"}`)
	token := jwt(t, key, header, jsonBytes(t, claims))
	m := invitationMetadata{keys: keys, faultAt: "jwks", status: 503}
	p, err := m.open(t, ctx)
	if err != nil || p == nil || m.calls != 2 {
		t.Fatal("JWKS outage prevented invitation-only startup")
	}
	// Cache age uses the process clock. JWT claim time is independent.
	requireInvitationDenied(t, p, token, now)
	p.attempted = time.Now().Add(-15 * time.Second)
	requireInvitationDenied(t, p, token, now)
	if m.calls != 2 {
		t.Fatal("reloaded before the backoff elapsed")
	}
	p.attempted = time.Now().Add(-30 * time.Second)
	requireInvitationDenied(t, p, token, now)
	if m.calls != 4 || !p.loaded.IsZero() || len(p.oidc.Keys) != 0 {
		t.Fatal("failed retry installed keys or skipped rediscovery")
	}
	m.faultAt = ""
	requireInvitationDenied(t, p, token, now)
	if m.calls != 4 {
		t.Fatal("failed retry did not renew backoff")
	}
	p.attempted = time.Now().Add(-30 * time.Second)
	principal, err := p.Verify(ctx, token, now)
	if err != nil || principal.Issuer != invitationIssuer || principal.Subject != "test-user" ||
		principal.Thumbprint != thumb || principal.Expires != now.Unix()+300 || m.calls != 6 || p.loaded.IsZero() {
		t.Fatal("recovery did not verify the bound signed identity")
	}
	for field, invalid := range map[string]any{
		"iss": "https://other.example.invalid", "aud": "other", "azp": "other", "cnf": map[string]string{}, "exp": now.Unix(),
	} {
		previous := claims[field]
		claims[field] = invalid
		requireInvitationDenied(t, p, jwt(t, key, header, jsonBytes(t, claims)), now)
		claims[field] = previous
	}
	other, _ := rsaFixture(t)
	requireInvitationDenied(t, p, jwt(t, other, header, jsonBytes(t, claims)), now)
	if _, err := p.Verify(ctx, token, now); err != nil || m.calls != 6 {
		t.Fatal("invalid tokens evicted or reloaded verified keys")
	}
}
