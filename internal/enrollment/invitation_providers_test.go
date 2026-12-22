package enrollment

import (
	"context"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestAPIProvidersIsolateInvitationOutageFromOtherIssuers(t *testing.T) {
	c := chatIssuerConfig()
	other := "https://other.example.invalid/realms/operators"
	for _, tc := range []struct {
		name        string
		invitations bool
		webIssuer   string
		accepted    bool
	}{
		{"no-invitations", false, "", false},
		{"same-issuer", true, c.Issuer, true},
		{"inherited-issuer", true, "", true},
		{"independent-issuer", true, other, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := c
			config.ChatWebIssuer = tc.webIssuer
			var paths []string
			unavailable := chatIssuerTransport(func(r *http.Request) (*http.Response, error) {
				paths = append(paths, r.URL.String())
				return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(""))}, nil
			})
			ctx := context.Background()
			device, web, err := config.APIProviders(ctx, unavailable, tc.invitations)
			if !tc.accepted {
				if err == nil || device != nil || web != nil {
					t.Fatal("inapplicable startup exception")
				}
			} else {
				if err != nil || device == nil || web == nil || web == device {
					t.Fatal("expected two separate verifiers")
				}
				for _, verifier := range []Verifier{device, web} {
					p, err := verifier.Verify(ctx, "unverified", time.Now())
					if err == nil || !reflect.DeepEqual(p, identity.Principal{}) {
						t.Fatal("missing JWKS granted an identity")
					}
				}
			}
			const path = "/.well-known/openid-configuration"
			want := []string{c.Issuer + path}
			if tc.invitations {
				issuer := tc.webIssuer
				if issuer == "" {
					issuer = c.Issuer
				}
				want = append(want, issuer+path)
			}
			if !reflect.DeepEqual(paths, want) {
				t.Fatal("unexpected issuer lookup or repeated attempt")
			}
		})
	}
	c.ChatWebAudience = c.Audience
	if device, web, err := c.APIProviders(t.Context(), chatIssuerTransport(func(*http.Request) (*http.Response, error) {
		t.Fatal("invalid chat configuration contacted the provider")
		return nil, identity.ErrInvalid
	}), true); err == nil || device != nil || web != nil {
		t.Fatal("startup accepted an overlapping audience")
	}
}
