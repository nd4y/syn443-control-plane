//go:build keycloak && nativepublication

package keycloak_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/bootstrap"
	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
)

// The runner invokes this tagged trace alone in a new disposable database.
// Existing Keycloak tests retain their own database, roles and outcome stream.
func nativePublicationDatabases(t *testing.T) (owner, device, signer, control *sql.DB) {
	t.Helper()
	owner, device, signer = issuanceDatabases(t)
	if _, err := owner.ExecContext(t.Context(), catalog.Schema+"\n"+invitation.Schema+"\n"+deviceprovisioning.ConfigurationSchema); err != nil {
		t.Fatal("native schema initialization failed")
	}
	for _, name := range []string{"syn443_control_api", "syn443_source_worker"} {
		var statement string
		password := random()
		if err := owner.QueryRowContext(t.Context(), `SELECT format('CREATE ROLE %I LOGIN NOINHERIT NOBYPASSRLS PASSWORD %L',$1::text,$2::text)`, name, password).Scan(&statement); err != nil {
			t.Fatal("native role preparation failed")
		}
		if _, err := owner.ExecContext(t.Context(), statement); err != nil {
			t.Fatal("native role creation failed")
		}
		if name == "syn443_control_api" {
			u, err := url.Parse(os.Getenv("SYN443_TEST_DATABASE"))
			if err != nil {
				t.Fatal("native database endpoint failed")
			}
			u.User = url.UserPassword(name, password)
			control, err = sql.Open("pgx", u.String())
			if err != nil {
				t.Fatal("native role connection failed")
			}
			t.Cleanup(func() { control.Close() })
		}
	}
	if _, err := owner.ExecContext(t.Context(), catalog.Roles+"\n"+invitation.Roles+"\n"+deviceprovisioning.ConfigurationRoles); err != nil {
		t.Fatal("native role grants failed")
	}
	if deviceprovisioning.ConfigurationRuntimeRole(t.Context(), control, false) != nil ||
		deviceprovisioning.ConfigurationRuntimeRole(t.Context(), signer, true) != nil {
		t.Fatal("native runtime role separation failed")
	}
	return
}

type nativeAuthorization struct {
	f        *fixture
	key      *ecdsa.PrivateKey
	secret   string
	provider *identity.Provider
	lastOTP  string
}

func prepareNativeAuthorization(t *testing.T, f *fixture) *nativeAuthorization {
	t.Helper()
	flow := f.assuranceFlow()
	secret := random()[:32]
	data, _ := json.Marshal(map[string]string{"value": secret})
	requireStatus(t, f.api("PUT", "/users/"+f.userID, map[string]any{"credentials": []any{map[string]any{
		"type": "otp", "userLabel": "Synthetic native fixture", "secretData": string(data),
		"credentialData": `{"subType":"totp","digits":6,"counter":0,"period":30,"algorithm":"HmacSHA1"}`}}}), 204)
	mapper := func(name, provider string, config map[string]string) any {
		return map[string]any{"name": name, "protocol": "openid-connect", "protocolMapper": provider, "config": config}
	}
	client := f.api("POST", "/clients", map[string]any{
		"clientId": bootstrap.AdminClientID, "enabled": true, "protocol": "openid-connect", "publicClient": true,
		"standardFlowEnabled": true, "directAccessGrantsEnabled": false, "implicitFlowEnabled": false, "serviceAccountsEnabled": false,
		"redirectUris": []string{"syn443://admin/oauth/callback"}, "webOrigins": []string{},
		"attributes": map[string]string{"pkce.code.challenge.method": "S256", "dpop.bound.access.tokens": "true",
			"acr.loa.map": `{"1":1,"urn:syn443:loa:2":2}`},
		"authenticationFlowBindingOverrides": map[string]string{"browser": flow},
		"protocolMappers": []any{
			mapper("native-audience", "oidc-audience-mapper", map[string]string{"included.custom.audience": bootstrap.AdminAudience, "access.token.claim": "true"}),
			mapper("native-amr", "oidc-amr-mapper", map[string]string{"access.token.claim": "true", "id.token.claim": "true"}),
		}})
	requireStatus(t, client, 201)
	clientPath := client.headers.Get("Location")
	clientID := clientPath[strings.LastIndex(clientPath, "/")+1:]
	t.Cleanup(func() { requireStatus(t, f.api("DELETE", "/clients/"+clientID, nil), 204) })
	scope := f.api("POST", "/client-scopes", map[string]any{"name": "syn443.control", "protocol": "openid-connect", "attributes": map[string]string{"include.in.token.scope": "true"}})
	requireStatus(t, scope, 201)
	scopePath := scope.headers.Get("Location")
	scopeID := scopePath[strings.LastIndex(scopePath, "/")+1:]
	t.Cleanup(func() { requireStatus(t, f.api("DELETE", "/client-scopes/"+scopeID, nil), 204) })
	requireStatus(t, f.api("PUT", "/clients/"+clientID+"/optional-client-scopes/"+scopeID, nil), 204)
	provider, err := identity.NewProvider(t.Context(), f.issuer, bootstrap.AdminAudience, bootstrap.AdminClientID, nil, true)
	if err != nil {
		t.Fatal("native real issuer initialization failed")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("native proof key generation failed")
	}
	return &nativeAuthorization{f: f, key: key, secret: secret, provider: provider}
}

// A second real login must not depend on whether the IdP accepts TOTP replay
// within one time step. Wait only in the disposable hosted fixture, bounded by
// its monotonic timer and the test's cancellation, without changing realm policy.
func (a *nativeAuthorization) nextOTP(t *testing.T) string {
	t.Helper()
	deadline := time.NewTimer(35 * time.Second)
	defer deadline.Stop()
	for {
		code := fixtureOTP(a.secret)
		if code != a.lastOTP {
			a.lastOTP = code
			return code
		}
		select {
		case <-t.Context().Done():
			t.Fatal("native authentication cancelled")
		case <-deadline.C:
			t.Fatal("native OTP time step unavailable")
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// No JWT is minted by the fixture. ACR, AMR and auth_time come from completed
// real Keycloak authenticators, and the production Provider verifies them.
func (a *nativeAuthorization) login(t *testing.T, strong bool) string {
	t.Helper()
	f := a.f
	verifier, state, nonce := random(), random(), random()
	thumb, err := identity.PublicJWK(&a.key.PublicKey).Thumbprint()
	if err != nil {
		t.Fatal("native proof binding failed")
	}
	acr := "1"
	if strong {
		acr = bootstrap.AdminAssuranceACR
	}
	fields := url.Values{"response_type": {"code"}, "client_id": {bootstrap.AdminClientID}, "redirect_uri": {"syn443://admin/oauth/callback"},
		"scope": {"openid syn443.control"}, "state": {state}, "nonce": {nonce}, "code_challenge": {identity.Hash([]byte(verifier))},
		"code_challenge_method": {"S256"}, "dpop_jkt": {thumb}, "acr_values": {acr}, "max_age": {"300"}}
	browser := browser()
	page := f.request(browser, "GET", f.issuer+"/protocol/openid-connect/auth?"+fields.Encode(), "", nil, false)
	form := func(page reply, id string) string {
		requireStatus(t, page, 200)
		match := regexp.MustCompile(`<form[^>]*id="` + id + `"[^>]*action="([^"]+)"`).FindSubmatch(page.body)
		if len(match) != 2 {
			t.Fatal("native authentication form missing")
		}
		action := html.UnescapeString(string(match[1]))
		u, err := url.Parse(action)
		if err != nil || u.Scheme+"://"+u.Host != f.origin || !strings.HasPrefix(u.Path, "/realms/syn443-test/login-actions/") {
			t.Fatal("native authentication form origin failed")
		}
		return action
	}
	page = f.form(browser, form(page, "kc-form-login"), url.Values{"username": {f.username}, "password": {f.password}, "credentialId": {""}})
	if strong {
		page = f.form(browser, form(page, "kc-otp-login-form"), url.Values{"otp": {""}})
		page = f.form(browser, form(page, "kc-otp-login-form"), url.Values{"otp": {a.nextOTP(t)}})
	}
	if page.status != 302 && page.status != 303 {
		t.Fatal("native authentication did not redirect")
	}
	u, err := url.Parse(page.headers.Get("Location"))
	if err != nil || u.Scheme != "syn443" || u.Host != "admin" || u.Path != "/oauth/callback" ||
		u.Query().Get("state") != state || u.Query().Get("code") == "" {
		t.Fatal("native callback binding failed")
	}
	endpoint := f.issuer + "/protocol/openid-connect/token"
	formBody := url.Values{"grant_type": {"authorization_code"}, "client_id": {bootstrap.AdminClientID},
		"redirect_uri": {"syn443://admin/oauth/callback"}, "code_verifier": {verifier}, "code": {u.Query().Get("code")}}.Encode()
	challenge := ""
	for attempt := 0; attempt < 2; attempt++ {
		req, _ := http.NewRequestWithContext(t.Context(), "POST", endpoint, strings.NewReader(formBody))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("DPoP", signFixtureProof(t, a.key, identity.ProofClaims{Jti: random(), Htm: "POST", Htu: endpoint, Iat: time.Now().Unix(), Nonce: challenge}))
		res, err := browser.Do(req)
		if err != nil {
			t.Fatal("native token transport failed")
		}
		raw, err := io.ReadAll(io.LimitReader(res.Body, 65537))
		res.Body.Close()
		if err != nil || len(raw) > 65536 {
			t.Fatal("native token reply bound failed")
		}
		challenge = res.Header.Get("DPoP-Nonce")
		if len(challenge) > 256 {
			t.Fatal("native token nonce bound failed")
		}
		if res.StatusCode == 401 && attempt == 0 && challenge != "" {
			continue
		}
		requireStatus(t, reply{res.StatusCode, res.Header, raw}, 200)
		value := object(t, raw)
		token, ok := value["access_token"].(string)
		if !ok || value["token_type"] != "DPoP" {
			t.Fatal("native token was not key bound")
		}
		idToken, ok := value["id_token"].(string)
		if !ok {
			t.Fatal("native ID token missing")
		}
		id := f.verified(idToken)
		if id["aud"] != bootstrap.AdminClientID || id["nonce"] != nonce {
			t.Fatal("native ID token callback binding failed")
		}
		principal, err := a.provider.Verify(t.Context(), token, time.Now())
		if err != nil || principal.Subject != f.userID || principal.Thumbprint != thumb || !principal.HasScope("syn443.control") ||
			(principal.MFAUntil(bootstrap.AdminAssuranceACR, time.Now()) > 0) != strong {
			t.Fatal("native signed assurance mismatch")
		}
		return token
	}
	t.Fatal("native token nonce retry exhausted")
	return ""
}

func ephemeralBox(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal("fixture key generation failed")
	}
	t.Cleanup(func() { clear(key) })
	return key
}

func nativeBody(t *testing.T, action, requestID string, payload any) []byte {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal("native payload encoding failed")
	}
	body, err := json.Marshal(invitation.Envelope{Version: 2, Action: action, RequestID: requestID, Payload: raw})
	if err != nil {
		t.Fatal("native envelope encoding failed")
	}
	return body
}

// Public closed vocabulary only. The streamed evidence checker discards all
// response bodies, URLs, tokens and ordinary test output.
func nativeStatus(t *testing.T, stage string, r reply, want int) {
	t.Helper()
	switch stage {
	case "password_only", "draft_save", "preview_queue", "preview_read", "lookup", "revoked_lookup":
	default:
		t.Fatal("native HTTP diagnostic stage invalid")
	}
	if r.status == want {
		return
	}
	code := "http_other"
	switch r.status {
	case 200:
		code = "http_200"
	case 400:
		code = "http_400"
	case 401:
		code = "http_401"
	case 403:
		code = "http_403"
	case 404:
		code = "http_404"
	case 409:
		code = "http_409"
	case 429:
		code = "http_429"
	case 500:
		code = "http_500"
	case 503:
		code = "http_503"
	}
	t.Fatalf("SYN443_NATIVE_PUBLICATION stage=%s code=%s", stage, code)
}

func nativePost(t *testing.T, client *http.Client, origin, path, token string, key *ecdsa.PrivateKey, raw []byte, lose bool) reply {
	t.Helper()
	uri := origin + path
	req, _ := http.NewRequestWithContext(t.Context(), "POST", uri, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "DPoP "+token)
	req.Header.Set("DPoP", signFixtureProof(t, key, identity.ProofClaims{Jti: random(), Htm: "POST", Htu: uri,
		Iat: time.Now().Unix(), Ath: identity.Hash([]byte(token)), RequestHash: identity.Hash(raw)}))
	res, err := client.Do(req)
	if lose {
		if res != nil {
			res.Body.Close()
		}
		if err == nil {
			t.Fatal("committed reply was not actually lost")
		}
		return reply{}
	}
	if err != nil {
		t.Fatal("native control transport failed")
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1048577))
	if err != nil || len(body) > 1048576 {
		t.Fatal("native control reply bound failed")
	}
	return reply{res.StatusCode, res.Header, body}
}

func nativeLookup(original []byte) []byte {
	raw, _ := json.Marshal(map[string]any{"version": 1, "requestId": random(), "intent": "lookup",
		"originalBody64": base64.RawURLEncoding.EncodeToString(original)})
	return raw
}
