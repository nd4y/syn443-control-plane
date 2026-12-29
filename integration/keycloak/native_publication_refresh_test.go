//go:build keycloak && nativepublication

package keycloak_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/bootstrap"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

// Only in memory for the isolated Keycloak session. A refresh must use the
// original proof key, and is never an independent authentication event.
type nativeTokenPair struct {
	access, refresh, nonce, thumb string
	authTime                      int64
}

func (p nativeTokenPair) String() string   { return "NativeTokenPair([redacted])" }
func (p nativeTokenPair) GoString() string { return p.String() }

func nativeRefreshBody(token string) string {
	return url.Values{"grant_type": {"refresh_token"}, "client_id": {bootstrap.AdminClientID}, "refresh_token": {token}}.Encode()
}

func (a *nativeAuthorization) refresh(t *testing.T, previous nativeTokenPair) nativeTokenPair {
	thumb, err := identity.PublicJWK(&a.key.PublicKey).Thumbprint()
	if err != nil || thumb != previous.thumb {
		t.Fatal("native refresh key mismatch")
	}
	return a.exchange(t, nativeRefreshBody(previous.refresh), previous.nonce, thumb, false, &previous)
}

var nativeScopeName = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

func nativeScopes(t *testing.T, raw string) map[string]bool {
	scopes := make(map[string]bool)
	for _, name := range strings.Split(raw, " ") {
		if !nativeScopeName.MatchString(name) || scopes[name] || len(scopes) >= 32 {
			t.Fatal("invalid native scope list")
		}
		scopes[name] = true
	}
	return scopes
}

func nativePrintable(raw string, lower, upper int) bool {
	return len(raw) >= lower && len(raw) <= upper && strings.IndexFunc(raw, func(r rune) bool { return r < 33 || r > 126 }) == -1
}

// Exercise both OAuth grants with the mobile client's nonce and retry contract.
// The browser's SSO cookies are not available to the mobile token exchange.
func (a *nativeAuthorization) exchange(t *testing.T, body, nonce, thumb string, strong bool, previous *nativeTokenPair) nativeTokenPair {
	if len(body) == 0 || len(body) > 8192 {
		t.Fatal("native token form exceeds mobile limit")
	}
	endpoint := a.f.issuer + "/protocol/openid-connect/token"
	client := browser()
	client.Jar = nil
	challenge := ""
	for attempt := 0; attempt < 2; attempt++ {
		started := time.Now()
		req, err := http.NewRequestWithContext(t.Context(), "POST", endpoint, strings.NewReader(body))
		if err != nil {
			t.Fatal("native token request failed")
		}
		req.Header.Set("Cache-Control", "no-store")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("DPoP", signFixtureProof(t, a.key, identity.ProofClaims{Jti: random(), Htm: "POST", Htu: endpoint, Iat: started.Unix(), Nonce: challenge}))
		res, err := client.Do(req)
		if err != nil {
			t.Fatal("native token transport failed")
		}
		raw, err := io.ReadAll(io.LimitReader(res.Body, 65537))
		res.Body.Close()
		now := time.Now()
		if err != nil || len(raw) == 0 || len(raw) > 65536 || now.Sub(started) > 20*time.Second {
			t.Fatal("native token reply bound failed")
		}
		// The disposable direct HTTP issuer shares the runner clock. Without
		// an intervening HTTPS gateway, use its request interval if Date is absent.
		lower, upper := started.Truncate(time.Second), now.Add(time.Second)
		if dates := res.Header.Values("Date"); len(dates) > 0 {
			date, parseErr := time.Parse(http.TimeFormat, dates[0])
			if len(dates) != 1 || parseErr != nil {
				t.Fatal("invalid native token response date")
			}
			lower, upper = date, date.Add(time.Second+now.Sub(started))
		}
		media, _, _ := strings.Cut(res.Header.Get("Content-Type"), ";")
		if len(res.Header.Values("Content-Type")) != 1 || !strings.EqualFold(strings.TrimSpace(media), "application/json") {
			t.Fatal("native token response metadata mismatch")
		}
		var fields map[string]json.RawMessage
		if identity.Decode(raw, &fields, false) != nil {
			t.Fatal("native token JSON invalid")
		}
		challenge = res.Header.Get("DPoP-Nonce")
		if len(challenge) > 256 {
			t.Fatal("native token nonce bound failed")
		}
		if (res.StatusCode == 400 || res.StatusCode == 401) && attempt == 0 {
			var code string
			if json.Unmarshal(fields["error"], &code) != nil || code != "use_dpop_nonce" ||
				len(res.Header.Values("DPoP-Nonce")) != 1 || !nativePrintable(challenge, 1, 256) {
				t.Fatal("native token nonce challenge mismatch")
			}
			continue
		}
		requireStatus(t, reply{res.StatusCode, res.Header, raw}, 200)
		pair := nativeTokenPair{nonce: nonce, thumb: thumb}
		var kind string
		var expires, refreshExpires int64
		if json.Unmarshal(fields["token_type"], &kind) != nil || kind != "DPoP" {
			t.Fatal("native DPoP token type missing")
		}
		if json.Unmarshal(fields["access_token"], &pair.access) != nil || !nativePrintable(pair.access, 24, 16384) {
			t.Fatal("native access token shape")
		}
		if json.Unmarshal(fields["refresh_token"], &pair.refresh) != nil || !nativePrintable(pair.refresh, 24, 16384) ||
			pair.access == pair.refresh || len(nativeRefreshBody(pair.refresh)) > 8192 {
			t.Fatal("native refresh token shape")
		}
		if json.Unmarshal(fields["expires_in"], &expires) != nil || expires < 1 || expires > 600 {
			t.Fatal("native access token lifetime")
		}
		if json.Unmarshal(fields["refresh_expires_in"], &refreshExpires) != nil || refreshExpires < 1 || refreshExpires > 86400 {
			t.Fatal("native refresh token lifetime")
		}
		if previous != nil && (pair.access == previous.access || pair.refresh == previous.refresh) {
			t.Fatal("native refresh did not rotate both tokens")
		}
		principal, err := a.provider.Verify(t.Context(), pair.access, now)
		if err != nil {
			t.Fatal("native signed token rejected")
		}
		if principal.Issuer != a.f.issuer || principal.Subject != a.f.userID || principal.Thumbprint != thumb {
			t.Fatal("native token issuer, subject or key mismatch")
		}
		if !principal.HasScope("openid") {
			t.Fatal("missing OpenID scope")
		}
		if !principal.HasScope("syn443.control") || principal.HasScope("offline_access") {
			t.Fatal("native control scope mismatch")
		}
		// Check the authenticated claim explicitly. No unsigned client hint or
		// browser assurance setting may replace the native client's signed ACR.
		claims := object(t, decode(t, strings.Split(pair.access, ".")[1]))
		cnf, ok := claims["cnf"].(map[string]any)
		if claims["azp"] != bootstrap.AdminClientID || !ok || cnf["jkt"] != thumb {
			t.Fatal("native authorized party or proof confirmation mismatch")
		}
		// The pinned Keycloak fixture must exercise the typed DPoP form on
		// both exchanges. Legacy jkt-only proofs are covered independently.
		if len(cnf) != 2 || cnf["kc-jkt-type"] != "DPoP" {
			t.Fatal("native typed confirmation missing")
		}
		nativeAccessAudience(t, claims["aud"])
		scopes := nativeScopes(t, principal.Scope)
		if rawScope, present := fields["scope"]; present {
			var scope string
			if json.Unmarshal(rawScope, &scope) != nil || !maps.Equal(scopes, nativeScopes(t, scope)) {
				t.Fatal("native response and signed scopes differ")
			}
		}
		signedUntil := principal.MFAUntil(bootstrap.AdminAssuranceACR, now)
		if principal.ControlMFAUntil("2", now) != signedUntil {
			t.Fatal("native control context mismatch")
		}
		if principal.MFAUntil("2", now) != 0 || principal.ControlMFAUntil(bootstrap.AdminAssuranceACR, now) != 0 {
			t.Fatal("native context accepted for a different policy")
		}
		if previous == nil && (signedUntil > 0) != strong {
			t.Fatal("native signed assurance mismatch")
		}
		if previous != nil && principal.AuthTime > previous.authTime {
			t.Fatal("native refresh advanced auth time")
		}
		pair.authTime = principal.AuthTime
		if principal.Expires < lower.Unix()+expires-1 || principal.Expires > upper.Unix()+expires+1 {
			t.Fatal("native signed and reported expiry differ")
		}
		if rawID, present := fields["id_token"]; previous == nil || present {
			var idToken string
			if json.Unmarshal(rawID, &idToken) != nil || !nativePrintable(idToken, 1, 16384) {
				t.Fatal("native ID token missing")
			}
			a.verifyNativeID(t, pair, idToken, previous == nil, lower, upper)
		}
		return pair
	}
	t.Fatal("native token nonce retry exhausted")
	return nativeTokenPair{}
}

func nativeAccessAudience(t *testing.T, value any) {
	values, ok := value.([]any)
	if !ok {
		values = []any{value}
	}
	seen := map[string]bool{}
	for _, item := range values {
		v, ok := item.(string)
		if !ok || v == "" || len(v) > 128 || len(seen) >= 8 || seen[v] || v == "syn443-api" || v == "syn443-android" {
			t.Fatal("invalid native audience")
		}
		seen[v] = true
	}
	if !seen[bootstrap.AdminAudience] {
		t.Fatal("native control audience missing")
	}
}

func (a *nativeAuthorization) verifyNativeID(t *testing.T, pair nativeTokenPair, idToken string, initial bool, lower, upper time.Time) {
	f := *a.f
	f.t = t
	id := f.verified(idToken)
	value, hasNonce := id["nonce"]
	if id["aud"] != bootstrap.AdminClientID {
		t.Fatal("native ID token audience mismatch")
	}
	if id["azp"] != bootstrap.AdminClientID {
		t.Fatal("native ID token authorized party mismatch")
	}
	if (initial || hasNonce) && value != pair.nonce {
		t.Fatal("native ID token callback binding failed")
	}
	if initial {
		authTime, ok := id["auth_time"].(float64)
		if !ok || authTime <= 0 || authTime > float64(lower.Unix()+30) || authTime != float64(int64(authTime)) ||
			time.Unix(int64(authTime), 0).Before(upper.Add(-330*time.Second)) {
			t.Fatal("native ID token authentication time mismatch")
		}
	}
	if hash, present := id["at_hash"]; present {
		sum := sha256.Sum256([]byte(pair.access))
		if hash != base64.RawURLEncoding.EncodeToString(sum[:16]) {
			t.Fatal("native ID token access hash mismatch")
		}
	}
	if confirmation, present := id["cnf"]; present {
		key, ok := confirmation.(map[string]any)
		if !ok || key["jkt"] != pair.thumb || !(len(key) == 1 || len(key) == 2 && key["kc-jkt-type"] == "DPoP") {
			t.Fatal("native ID token key mismatch")
		}
	}
}
