package identity

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	testControlAudience = "syn443-control-api"
	testControlWeb      = "syn443-control-web"
	testControlMobile   = "syn443-control-mobile"
	testControlURN      = "urn:syn443:loa:2"
)

type controlAssuranceFixture struct {
	key       *rsa.PrivateKey
	issuer    string
	transport http.RoundTripper
	now       time.Time
}

func controlAssuranceTLS(t *testing.T) controlAssuranceFixture {
	t.Helper()
	key, jwks := rsaFixture(t)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.Method != http.MethodGet || r.Header.Get("Authorization") != "" {
			t.Error("unexpected discovery transport")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/realms/control/.well-known/openid-configuration":
			issuer := "https://" + r.Host + "/realms/control"
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer": issuer, "jwks_uri": issuer + "/protocol/openid-connect/certs",
			})
		case "/realms/control/protocol/openid-connect/certs":
			_, _ = w.Write(jwks)
		default:
			t.Error("unexpected discovery path")
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return controlAssuranceFixture{key, server.URL + "/realms/control", server.Client().Transport, time.Unix(1_800_000_000, 0)}
}

func (f controlAssuranceFixture) provider(t *testing.T, client, base string, mobile MobileAssuranceACR) *Provider {
	t.Helper()
	p, err := NewControlProvider(context.Background(), f.issuer, testControlAudience, client, f.transport, false, base, mobile)
	if err != nil || p == nil {
		t.Fatal("control provider setup failed")
	}
	return p
}

func (f controlAssuranceFixture) token(t *testing.T, client, acr string, overrides map[string]any) string {
	t.Helper()
	header := jsonBytes(t, map[string]string{"alg": "RS256", "typ": "JWT", "kid": "fixture"})
	claims := map[string]any{
		"iss": f.issuer, "sub": "synthetic-operator", "aud": []string{"account", testControlAudience},
		"azp": client, "iat": f.now.Unix(), "exp": f.now.Unix() + 300,
		"auth_time": f.now.Unix() - 60, "amr": []string{"pwd", "otp"}, "acr": acr,
		"scope": "openid syn443.control", "cnf": map[string]string{"jkt": Hash([]byte("synthetic-control-key"))},
	}
	for name, value := range overrides {
		claims[name] = value
	}
	return jwt(t, f.key, header, jsonBytes(t, claims))
}

func (f controlAssuranceFixture) verify(t *testing.T, provider *Provider, token string) Principal {
	t.Helper()
	p, err := provider.Verify(context.Background(), token, f.now)
	if err != nil || !p.HasScope("syn443.control") || p.Issuer != f.issuer {
		t.Fatal("expected a verified scoped identity")
	}
	return p
}

func TestControlAssuranceBindsSignedClientAndExactACR(t *testing.T) {
	f := controlAssuranceTLS(t)
	for _, client := range []string{testControlWeb, testControlMobile} {
		provider := f.provider(t, client, "2", testControlURN)
		for index, acr := range []string{"2", testControlURN, "urn:syn443:loa:20", "URN:syn443:loa:2", "02", "2 ", ""} {
			p := f.verify(t, provider, f.token(t, client, acr, nil))
			var want int64
			if client == testControlWeb && acr == "2" || client == testControlMobile && acr == testControlURN {
				want = f.now.Unix() + 300
			}
			if p.ControlMFAUntil("2", f.now) != want || p.ACR != acr {
				t.Fatalf("wrong client assurance at case %d", index)
			}
			if acr != "" && p.MFAUntil(acr, f.now) != p.Expires {
				t.Fatal("ordinary assurance lost its original claim")
			}
			for _, other := range []string{"", testControlURN, "other", "02"} {
				if p.ControlMFAUntil(other, f.now) != 0 {
					t.Fatal("a different caller policy overrode the control binding")
				}
			}
		}
	}
	for _, invalid := range []MobileAssuranceACR{"2", "*", "urn:syn443:loa:3", testControlURN + " "} {
		if p, err := NewControlProvider(context.Background(), f.issuer, testControlAudience, testControlMobile,
			f.transport, false, "2", invalid); err == nil || p != nil {
			t.Fatal("invalid mobile assurance configuration accepted")
		}
	}
	var configured MobileAssuranceACR
	if !configured.ValidFor([]string{testControlWeb}) ||
		json.Unmarshal(jsonBytes(t, testControlURN), &configured) != nil ||
		!configured.ValidFor([]string{testControlWeb, testControlMobile}) ||
		configured.ValidFor([]string{testControlWeb}) {
		t.Fatal("mobile assurance must be explicit and limited to enabled clients")
	}
	for _, invalid := range []any{nil, "", 2, testControlURN + " ", "urn:syn443:loa:3"} {
		var value MobileAssuranceACR
		if json.Unmarshal(jsonBytes(t, invalid), &value) == nil {
			t.Fatal("invalid mobile assurance decoded")
		}
	}
	for _, invalid := range []struct{ audience, client, base string }{
		{"syn443-api", testControlMobile, "2"}, {testControlAudience, "syn443-android", "2"},
		{testControlAudience, testControlMobile, ""}, {testControlAudience, testControlWeb, strings.Repeat("x", 129)},
	} {
		if p, err := NewControlProvider(context.Background(), f.issuer, invalid.audience, invalid.client,
			f.transport, false, invalid.base, configured); err == nil || p != nil {
			t.Fatal("invalid control provider policy accepted")
		}
	}
	offline := invitationMetadata{faultAt: "discovery", status: http.StatusServiceUnavailable}
	if p, err := NewControlProvider(context.Background(), invitationIssuer, testControlAudience, testControlMobile,
		offline.transport(t), false, "2", configured); err == nil || p != nil || offline.calls != 1 {
		t.Fatal("an unavailable control issuer produced a provider")
	}
}

func TestControlAssuranceKeepsAMRFreshnessAndOIDCBindings(t *testing.T) {
	f := controlAssuranceTLS(t)
	now := f.now.Unix()
	mobile := f.provider(t, testControlMobile, "2", testControlURN)
	web := f.provider(t, testControlWeb, "2", testControlURN)
	for index, tc := range []struct {
		claims map[string]any
		until  int64
	}{
		{map[string]any{"amr": []string{"webauthn"}, "exp": now + 10}, now + 10},
		{map[string]any{"amr": []string{"hwk"}, "auth_time": now - 599}, now + 1},
		{map[string]any{"auth_time": now - 600}, 0},
		{map[string]any{"auth_time": 0}, 0},
		{map[string]any{"iat": now + 1, "auth_time": now + 31}, 0},
		{map[string]any{"amr": []string{"pwd"}}, 0},
		{map[string]any{"amr": []string{}}, 0},
	} {
		for _, principal := range []Principal{
			f.verify(t, mobile, f.token(t, testControlMobile, testControlURN, tc.claims)),
			f.verify(t, web, f.token(t, testControlWeb, "2", tc.claims)),
		} {
			if principal.ControlMFAUntil("2", f.now) != tc.until {
				t.Fatalf("wrong freshness bound at case %d", index)
			}
			// A later receipt check must evaluate the still-valid identity at its own time.
			if tc.until == now+1 && principal.ControlMFAUntil("2", f.now.Add(time.Second)) != 0 {
				t.Fatal("receipt retained expired assurance")
			}
		}
	}
	for _, claims := range []map[string]any{
		{"azp": testControlWeb}, {"azp": "syn443-android"}, {"iss": "https://other.example.invalid"},
		{"aud": []string{"account", "syn443-api"}}, {"exp": now}, {"amr": []string{"otp", "otp"}},
	} {
		requireInvitationDenied(t, mobile, f.token(t, testControlMobile, testControlURN, claims), f.now)
	}
	requireInvitationDenied(t, web, f.token(t, testControlMobile, "2", nil), f.now)
}

func TestControlMobileConfirmationRestrictsSignedJktType(t *testing.T) {
	f := controlAssuranceTLS(t)
	correct := Hash([]byte("synthetic-control-key"))
	for _, mobile := range []MobileAssuranceACR{"", testControlURN} {
		provider := f.provider(t, testControlMobile, "2", mobile)
		for _, cnf := range []map[string]any{{"jkt": correct}, {"jkt": correct, "kc-jkt-type": "DPoP"}} {
			p := f.verify(t, provider, f.token(t, testControlMobile, testControlURN, map[string]any{"cnf": cnf}))
			if p.Thumbprint != correct {
				t.Fatal("verified proof binding changed")
			}
		}
		for index, bad := range []map[string]any{
			{"cnf": map[string]any{"jkt": correct, "kc-jkt-type": "dpop"}},
			{"cnf": map[string]any{"jkt": correct, "kc-jkt-type": "DPoP "}},
			{"cnf": map[string]any{"jkt": correct, "kc-jkt-type": "ABCA"}},
			{"cnf": map[string]any{"jkt": correct, "kc-jkt-type": nil}},
			{"cnf": map[string]any{"jkt": correct, "kc-jkt-type": []string{"DPoP"}}},
			{"cnf": map[string]any{"jkt": correct, "kc-jkt-type": true}},
			{"cnf": map[string]any{"jkt": correct, "KC-JKT-TYPE": "DPoP"}},
			{"cnf": map[string]any{"jkt": correct, "x5t#S256": correct}},
			{"cnf": map[string]any{"jkt": correct, "kc-jkt-type": "DPoP", "extra": false}},
			{"cnf": map[string]any{"JKT": correct, "kc-jkt-type": "DPoP"}},
			{"cnf": map[string]any{"jkt": "invalid", "kc-jkt-type": "DPoP"}},
			{"cnf": map[string]any{"kc-jkt-type": "DPoP"}},
			{"CNF": map[string]any{"jkt": correct}}, {"AZP": testControlMobile},
		} {
			if _, err := provider.Verify(context.Background(), f.token(t, testControlMobile, testControlURN, bad), f.now); err == nil {
				t.Fatalf("unrecognized mobile proof at case %d", index)
			}
		}
	}
}

func TestControlAssurancePreservesLegacyAndReloadedKeys(t *testing.T) {
	key, jwks := rsaFixture(t)
	metadata := invitationMetadata{keys: jwks}
	f := controlAssuranceFixture{key, invitationIssuer, metadata.transport(t), time.Now().UTC().Truncate(time.Second)}
	for _, client := range []string{testControlWeb, testControlMobile} {
		for _, base := range []string{"2", testControlURN} {
			legacy := f.provider(t, client, base, "")
			for _, acr := range []string{"2", testControlURN} {
				p := f.verify(t, legacy, f.token(t, client, acr, nil))
				var want int64
				if acr == base {
					want = f.now.Unix() + 300
				}
				if p.ControlMFAUntil(base, f.now) != want || p.MFAUntil(base, f.now) != want {
					t.Fatal("legacy control policy changed")
				}
			}
		}
	}

	provider := f.provider(t, testControlMobile, "2", testControlURN)
	original := f.token(t, testControlMobile, testControlURN, nil)
	rotated := f
	rotated.key, jwks = rsaFixture(t)
	replacement := rotated.token(t, testControlMobile, testControlURN, nil)
	// Same kid, different signing key. The initial rejection must not establish MFA.
	requireInvitationDenied(t, provider, replacement, f.now)
	before := metadata.calls
	metadata.keys = jwks
	provider.attempted = time.Now().Add(-time.Minute)
	p := f.verify(t, provider, replacement)
	if metadata.calls != before+2 || p.ControlMFAUntil("2", f.now) != p.Expires || p.MFAUntil("2", f.now) != 0 {
		t.Fatal("key rotation lost the verified mobile binding")
	}
	requireInvitationDenied(t, provider, original, f.now)
	if f.verify(t, provider, rotated.token(t, testControlMobile, "2", nil)).ControlMFAUntil("2", f.now) != 0 {
		t.Fatal("rotated mobile provider accepted web assurance")
	}
	if metadata.calls != before+2 {
		t.Fatal("unexpected repeat discovery during backoff")
	}
}
