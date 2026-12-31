//go:build postgres

package deviceprovisioning

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
)

const (
	trialProcessAudience = identity.ControlAudience
	trialProcessClient   = identity.ControlMobileClient
)

// The children discover this issuer using the lab CA in their own environment.
// Keep its HTTPS key separate from the ephemeral access-token signing key.
func trialProcessIssuer(t *testing.T, lab *trialProcessLab) (string, invitation.Verifier, func(*fixture) string) {
	t.Helper()
	peer := lab.peer(true)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal("trial issuer signing key unavailable")
	}
	signer := &configurationAdminOIDCFixture{key: key}
	enc := base64.RawURLEncoding
	jwks, err := json.Marshal(map[string]any{"keys": []any{map[string]string{
		"kty": "RSA", "kid": "synthetic-oidc-key", "alg": "RS256", "use": "sig",
		"n": enc.EncodeToString(key.N.Bytes()), "e": enc.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}}})
	if err != nil {
		t.Fatal("trial issuer JWKS encoding failed")
	}

	const realm = "/realms/admin"
	const certs = "/protocol/openid-connect/certs"
	server := httptest.NewUnstartedServer(nil)
	host := server.Listener.Addr().String()
	issuer := "https://" + host + realm
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.Host != host || r.Method != http.MethodGet || r.URL.RawQuery != "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case realm + "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": issuer, "jwks_uri": issuer + certs})
		case realm + certs:
			_, _ = w.Write(jwks)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{peer.cert}}
	server.StartTLS()
	t.Cleanup(server.Close)

	// Exercise discovery and the exact mobile verifier without changing global
	// roots or inheriting a proxy. The processes still verify independently.
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: peer.roots, MinVersion: tls.VersionTLS13}}
	t.Cleanup(transport.CloseIdleConnections)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	provider, err := identity.NewControlProvider(ctx, issuer, trialProcessAudience, trialProcessClient,
		transport, false, identity.ControlMobileACR, "")
	if err != nil {
		t.Fatal("trial issuer discovery or JWKS rejected")
	}
	return issuer, provider, func(f *fixture) string {
		t.Helper()
		if f == nil || f.v == nil || f.key == nil {
			t.Fatal("trial issuer requires an administrative fixture")
		}
		p := f.v.p
		thumbprint, err := identity.PublicJWK(&f.key.PublicKey).Thumbprint()
		if err != nil || p.Issuer != issuer || p.Subject != "synthetic-admin" || p.Thumbprint != thumbprint ||
			p.Scope != "syn443.control" || p.AuthTime != f.now.Unix() || p.Expires != p.AuthTime+300 {
			t.Fatal("trial issuer received a different administrative binding")
		}
		token := signer.signedToken(t, issuer, trialProcessAudience, trialProcessClient,
			p.Subject, p.Thumbprint, p.Scope, f.now)
		verified, err := provider.Verify(t.Context(), token, f.now)
		if err != nil || !reflect.DeepEqual(verified, p) || verified.ControlMFAUntil(identity.ControlMobileACR, f.now) != p.Expires {
			t.Fatal("trial issuer did not reproduce the administrative principal")
		}
		return token
	}
}
