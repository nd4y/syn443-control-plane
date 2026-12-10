//go:build keycloak

package keycloak_test

import (
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/chatweb"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

// These fixtures construct public synthetic topology in the disposable loopback
// realm. No operator configuration, user, credential or realm flow is imported.
type otpCloneFlow struct{ id, alias, otpAlias string }
type otpCloneExecution struct {
	ID          string `json:"id"`
	Provider    string `json:"providerId"`
	Name        string `json:"displayName"`
	Requirement string `json:"requirement"`
	Flow        bool   `json:"authenticationFlow"`
	Level       int    `json:"level"`
	Config      string `json:"authenticationConfig"`
}

func (f *fixture) otpCloneExecutions(alias string) []otpCloneExecution {
	f.t.Helper()
	r := f.api("GET", "/authentication/flows/"+url.PathEscape(alias)+"/executions", nil)
	requireStatus(f.t, r, 200)
	var result []otpCloneExecution
	if json.Unmarshal(r.body, &result) != nil {
		f.t.Fatal("execution inventory")
	}
	return result
}
func (f *fixture) otpCloneUpdate(parent, selector, requirement string) string {
	f.t.Helper()
	r := f.api("GET", "/authentication/flows/"+url.PathEscape(parent)+"/executions", nil)
	requireStatus(f.t, r, 200)
	var rows []map[string]any
	if json.Unmarshal(r.body, &rows) != nil {
		f.t.Fatal("execution update inventory")
	}
	var selected map[string]any
	for _, row := range rows {
		if row["providerId"] == selector || row["displayName"] == selector {
			if selected != nil {
				f.t.Fatal("ambiguous execution")
			}
			selected = row
		}
	}
	if selected == nil {
		f.t.Fatal("expected execution absent")
	}
	selected["requirement"] = requirement
	requireStatus(f.t, f.api("PUT", "/authentication/flows/"+url.PathEscape(parent)+"/executions", selected), 204)
	return selected["id"].(string)
}
func (f *fixture) otpCloneConfigure(execution string, config map[string]string) {
	f.t.Helper()
	requireStatus(f.t, f.api("POST", "/authentication/executions/"+execution+"/config", map[string]any{"alias": "synthetic-" + random()[:12], "config": config}), 201)
}
func (f *fixture) otpCloneAdd(parent, provider, requirement string) string {
	f.t.Helper()
	requireStatus(f.t, f.api("POST", "/authentication/flows/"+url.PathEscape(parent)+"/executions/execution", map[string]string{"provider": provider}), 201)
	return f.otpCloneUpdate(parent, provider, requirement)
}
func (f *fixture) otpCloneSub(parent, alias, requirement string) {
	f.t.Helper()
	requireStatus(f.t, f.api("POST", "/authentication/flows/"+url.PathEscape(parent)+"/executions/flow", map[string]string{"alias": alias, "type": "basic-flow"}), 201)
	f.otpCloneUpdate(parent, alias, requirement)
}
func (f *fixture) otpCloneOwnedFlow(alias string) otpCloneFlow {
	f.t.Helper()
	r := f.api("GET", "/authentication/flows", nil)
	requireStatus(f.t, r, 200)
	var flows []map[string]any
	if json.Unmarshal(r.body, &flows) != nil {
		f.t.Fatal("flow inventory")
	}
	var id string
	for _, flow := range flows {
		if flow["alias"] == alias {
			if id != "" {
				f.t.Fatal("ambiguous owned flow")
			}
			id = flow["id"].(string)
		}
	}
	if id == "" {
		f.t.Fatal("owned flow missing")
	}
	f.t.Cleanup(func() { requireStatus(f.t, f.api("DELETE", "/authentication/flows/"+id, nil), 204) })
	return otpCloneFlow{id: id, alias: alias}
}
func (f *fixture) sharedOTPBaseline() otpCloneFlow {
	f.t.Helper()
	alias := "synthetic-browser-" + random()[:12]
	requireStatus(f.t, f.api("POST", "/authentication/flows", map[string]any{"alias": alias, "providerId": "basic-flow", "topLevel": true, "builtIn": false}), 201)
	result := f.otpCloneOwnedFlow(alias)
	f.otpCloneAdd(alias, "auth-cookie", "ALTERNATIVE")
	f.otpCloneAdd(alias, "auth-spnego", "DISABLED")
	f.otpCloneAdd(alias, "identity-provider-redirector", "ALTERNATIVE")
	organization := alias + "-organization"
	conditionalOrganization := alias + "-organization-condition"
	f.otpCloneSub(alias, organization, "ALTERNATIVE")
	f.otpCloneSub(organization, conditionalOrganization, "CONDITIONAL")
	f.otpCloneAdd(conditionalOrganization, "conditional-user-configured", "REQUIRED")
	f.otpCloneAdd(conditionalOrganization, "organization", "ALTERNATIVE")
	forms := alias + "-forms"
	otp := alias + "-conditional-otp"
	f.otpCloneSub(alias, forms, "ALTERNATIVE")
	f.otpCloneAdd(forms, "auth-username-password-form", "REQUIRED")
	f.otpCloneSub(forms, otp, "CONDITIONAL")
	f.otpCloneAdd(otp, "conditional-user-configured", "DISABLED")
	gate := f.otpCloneAdd(otp, "conditional-credential", "REQUIRED")
	f.otpCloneConfigure(gate, map[string]string{"credentials": "password", "included": "true"})
	f.otpCloneAdd(otp, "auth-otp-form", "REQUIRED")
	f.otpCloneAdd(alias, "webauthn-authenticator-passwordless", "ALTERNATIVE")
	result.otpAlias = otp
	return result
}
func (f *fixture) copyOTPFlow(baseline otpCloneFlow, withReference bool) otpCloneFlow {
	f.t.Helper()
	alias := "synthetic-otp-clone-" + random()[:12]
	requireStatus(f.t, f.api("POST", "/authentication/flows/"+url.PathEscape(baseline.alias)+"/copy", map[string]string{"newName": alias}), 201)
	result := f.otpCloneOwnedFlow(alias)
	var parent string
	for _, execution := range f.otpCloneExecutions(alias) {
		if execution.Flow && execution.Level == 1 {
			parent = execution.Name
		}
		if execution.Provider == "auth-otp-form" {
			result.otpAlias = parent
		}
	}
	if result.otpAlias == "" {
		f.t.Fatal("copied credential gate absent")
	}
	condition := f.otpCloneAdd(result.otpAlias, "conditional-level-of-authentication", "REQUIRED")
	f.otpCloneConfigure(condition, map[string]string{"loa-condition-level": "2", "loa-max-age": "0"})
	requireStatus(f.t, f.api("POST", "/authentication/executions/"+condition+"/raise-priority", nil), 204)
	if withReference {
		var otp string
		for _, execution := range f.otpCloneExecutions(result.otpAlias) {
			if execution.Provider == "auth-otp-form" {
				otp = execution.ID
			}
		}
		if otp == "" {
			f.t.Fatal("copied OTP absent")
		}
		f.otpCloneConfigure(otp, map[string]string{"default.reference.value": "otp", "default.reference.maxAge": "600"})
	}
	return result
}

type otpCloneShape struct {
	Provider, Requirement string
	Flow                  bool
	Level                 int
	Config                map[string]string
}

func (f *fixture) otpCloneShape(flow otpCloneFlow, removeAddition bool) []otpCloneShape {
	f.t.Helper()
	var shapes []otpCloneShape
	for _, execution := range f.otpCloneExecutions(flow.alias) {
		var config map[string]string
		if execution.Config != "" {
			r := f.api("GET", "/authentication/config/"+execution.Config, nil)
			requireStatus(f.t, r, 200)
			raw := object(f.t, r.body)["config"]
			b, _ := json.Marshal(raw)
			if json.Unmarshal(b, &config) != nil {
				f.t.Fatal("execution configuration")
			}
		}
		if execution.Provider == "conditional-level-of-authentication" && removeAddition {
			if execution.Level != 2 || execution.Requirement != "REQUIRED" || !reflect.DeepEqual(config, map[string]string{"loa-condition-level": "2", "loa-max-age": "0"}) {
				f.t.Fatal("unexpected LoA addition")
			}
			continue
		}
		if execution.Provider == "auth-otp-form" && removeAddition {
			if !reflect.DeepEqual(config, map[string]string{"default.reference.value": "otp", "default.reference.maxAge": "600"}) {
				f.t.Fatal("OTP evidence must come from its actual execution")
			}
			config = nil
		}
		shapes = append(shapes, otpCloneShape{execution.Provider, execution.Requirement, execution.Flow, execution.Level, config})
	}
	return shapes
}

func (f *fixture) installSyntheticOTP() string {
	f.t.Helper()
	secret := random()[:32]
	data, _ := json.Marshal(map[string]string{"value": secret})
	requireStatus(f.t, f.api("PUT", "/users/"+f.userID, map[string]any{"credentials": []any{map[string]any{"type": "otp", "userLabel": "Synthetic loopback only", "secretData": string(data), "credentialData": `{"subType":"totp","digits":6,"counter":0,"period":30,"algorithm":"HmacSHA1"}`}}}), 204)
	return secret
}

type otpCloneWeb struct {
	f       *fixture
	origin  string
	browser *http.Client
}

func newOTPCloneWeb(t *testing.T, f *fixture, flow otpCloneFlow) *otpCloneWeb {
	t.Helper()
	ui := httptest.NewUnstartedServer(nil)
	origin := "http://" + ui.Listener.Addr().String()
	clientID := "otp-clone-" + random()[:12]
	mapper := func(name, provider string, config map[string]string) any {
		return map[string]any{"name": name, "protocol": "openid-connect", "protocolMapper": provider, "config": config}
	}
	r := f.api("POST", "/clients", map[string]any{"clientId": clientID, "enabled": true, "protocol": "openid-connect", "publicClient": true, "standardFlowEnabled": true, "directAccessGrantsEnabled": false, "implicitFlowEnabled": false, "serviceAccountsEnabled": false, "redirectUris": []string{origin + "/callback"}, "webOrigins": []string{}, "attributes": map[string]string{"pkce.code.challenge.method": "S256", "dpop.bound.access.tokens": "true", "acr.loa.map": "{}"}, "authenticationFlowBindingOverrides": map[string]string{"browser": flow.id}, "protocolMappers": []any{mapper("control-audience", "oidc-audience-mapper", map[string]string{"included.custom.audience": "syn443-control-api", "access.token.claim": "true"}), mapper("actual-amr", "oidc-amr-mapper", map[string]string{"access.token.claim": "true", "id.token.claim": "true"})}})
	requireStatus(t, r, 201)
	location := r.headers.Get("Location")
	id := location[strings.LastIndex(location, "/")+1:]
	t.Cleanup(func() { requireStatus(t, f.api("DELETE", "/clients/"+id, nil), 204) })
	current := object(t, f.api("GET", "/clients/"+id, nil).body)
	attrs := current["attributes"].(map[string]any)
	if attrs["acr.loa.map"] != "{}" || attrs["default.acr.values"] != nil || attrs["minimum.acr.value"] != nil {
		t.Fatal("numeric assurance must not raise ordinary defaults")
	}
	r = f.api("POST", "/client-scopes", map[string]any{"name": "syn443.control", "protocol": "openid-connect", "attributes": map[string]string{"include.in.token.scope": "true"}})
	requireStatus(t, r, 201)
	location = r.headers.Get("Location")
	scope := location[strings.LastIndex(location, "/")+1:]
	t.Cleanup(func() { requireStatus(t, f.api("DELETE", "/client-scopes/"+scope, nil), 204) })
	requireStatus(t, f.api("PUT", "/clients/"+id+"/optional-client-scopes/"+scope, nil), 204)
	backend := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(backend.Close)
	startWebFrontend(t, ui, chatweb.Config{Origin: origin, APIOrigin: backend.URL, Issuer: f.issuer, ClientID: clientID, Audience: "syn443-control-api", FixtureHTTP: true, ControlConsole: true, ReauthenticationACR: "2"})
	return &otpCloneWeb{f, origin, browser()}
}
func (w *otpCloneWeb) post(path string) reply {
	w.f.t.Helper()
	req, _ := http.NewRequest("POST", w.origin+path, strings.NewReader(`{}`))
	req.Header.Set("Origin", w.origin)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Syn443-CSRF", "1")
	res, err := w.browser.Do(req)
	if err != nil {
		w.f.t.Fatal("fixture BFF transport")
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 65537))
	if err != nil || len(b) > 65536 {
		w.f.t.Fatal("fixture BFF response bound")
	}
	return reply{res.StatusCode, res.Header, b}
}
func (w *otpCloneWeb) begin(path string) reply {
	w.f.t.Helper()
	r := w.post(path)
	requireStatus(w.f.t, r, 200)
	link := object(w.f.t, r.body)["url"].(string)
	u, err := url.Parse(link)
	if err != nil || u.Scheme+"://"+u.Host != w.f.origin || u.Path != "/realms/syn443-test/protocol/openid-connect/auth" {
		w.f.t.Fatal("synthetic issuer boundary")
	}
	if path == "/reauth" && (u.Query().Get("prompt") != "login" || u.Query().Get("max_age") != "0" || u.Query().Get("acr_values") != "2") {
		w.f.t.Fatal("fresh numeric assurance not requested")
	}
	return w.f.request(w.browser, "GET", link, "", nil, false)
}
func (w *otpCloneWeb) form(page reply, id string) string {
	w.f.t.Helper()
	requireStatus(w.f.t, page, 200)
	m := regexp.MustCompile(`<form[^>]*id="` + id + `"[^>]*action="([^"]+)"`).FindSubmatch(page.body)
	if len(m) != 2 {
		w.f.t.Fatal("expected bounded authentication form absent", id)
	}
	action := html.UnescapeString(string(m[1]))
	u, err := url.Parse(action)
	if err != nil || u.Scheme+"://"+u.Host != w.f.origin || !strings.HasPrefix(u.Path, "/realms/syn443-test/login-actions/") {
		w.f.t.Fatal("synthetic form origin")
	}
	return action
}
func (w *otpCloneWeb) password(page reply) reply {
	return w.f.form(w.browser, w.form(page, "kc-form-login"), url.Values{"username": {w.f.username}, "password": {w.f.password}, "credentialId": {""}})
}
func (w *otpCloneWeb) otp(page reply, value string) reply {
	return w.f.form(w.browser, w.form(page, "kc-otp-login-form"), url.Values{"otp": {value}})
}
func (w *otpCloneWeb) callback(page reply, status int) {
	if page.status != http.StatusFound && page.status != http.StatusSeeOther {
		w.f.t.Fatalf("Keycloak did not redirect: HTTP status %d, expected %d or %d", page.status, http.StatusFound, http.StatusSeeOther)
	}
	link := page.headers.Get("Location")
	u, err := url.Parse(link)
	if err != nil || u.Scheme+"://"+u.Host != w.origin || u.Path != "/callback" || u.Query().Get("code") == "" {
		w.f.t.Fatal("BFF callback boundary")
	}
	requireStatus(w.f.t, w.f.request(w.browser, "GET", link, "", nil, false), status)
}
func (w *otpCloneWeb) fresh(want bool) {
	w.f.t.Helper()
	r := w.post("/session")
	requireStatus(w.f.t, r, 200)
	session := object(w.f.t, r.body)
	if session["authenticated"] != true || session["reauthenticationFresh"] != want {
		w.f.t.Fatal("unexpected verified MFA result")
	}
}
func (w *otpCloneWeb) seedLowSSO() {
	w.f.t.Helper()
	// This second synthetic client models an existing lower-assurance SSO.
	// Its actual password exchange cannot grant the control capability or MFA.
	flow := w.f.assuranceFlow()
	clientID := "low-sso-" + random()[:12]
	r := w.f.api("POST", "/clients", map[string]any{"clientId": clientID, "enabled": true, "protocol": "openid-connect", "publicClient": true, "standardFlowEnabled": true, "directAccessGrantsEnabled": false, "redirectUris": []string{w.origin + "/callback"}, "attributes": map[string]string{"pkce.code.challenge.method": "S256"}, "authenticationFlowBindingOverrides": map[string]string{"browser": flow}})
	requireStatus(w.f.t, r, 201)
	location := r.headers.Get("Location")
	id := location[strings.LastIndex(location, "/")+1:]
	w.f.t.Cleanup(func() { requireStatus(w.f.t, w.f.api("DELETE", "/clients/"+id, nil), 204) })
	verifier := random()
	q := url.Values{"client_id": {clientID}, "response_type": {"code"}, "redirect_uri": {w.origin + "/callback"}, "scope": {"openid"}, "state": {random()}, "code_challenge": {identity.Hash([]byte(verifier))}, "code_challenge_method": {"S256"}}
	page := w.f.request(w.browser, "GET", w.f.issuer+"/protocol/openid-connect/auth?"+q.Encode(), "", nil, false)
	page = w.password(page)
	if page.status != 302 && page.status != 303 {
		w.f.t.Fatal("low SSO fixture required another factor")
	}
}

func TestControlWebCredentialGatedOTPLoAClonePreservesOrdinarySSO(t *testing.T) {
	owner := setup(t)
	baseline := owner.sharedOTPBaseline()
	candidate := owner.copyOTPFlow(baseline, true)
	withoutReference := owner.copyOTPFlow(baseline, false)
	t.Run("clone_changes_only_otp_assurance_configuration", func(t *testing.T) {
		f := *owner
		f.t = t
		original := f.otpCloneShape(baseline, false)
		if !reflect.DeepEqual(original, f.otpCloneShape(candidate, true)) {
			t.Fatal("clone changed baseline password/passwordless/SSO topology")
		}
		passkey := 0
		for _, node := range original {
			if node.Provider == "webauthn-authenticator-passwordless" && node.Requirement == "ALTERNATIVE" && node.Level == 0 {
				passkey++
			}
		}
		if passkey != 1 {
			t.Fatal("ordinary passwordless alternative absent")
		}
	})
	t.Run("baseline_password_requires_otp_but_is_not_fresh", func(t *testing.T) {
		f := setup(t)
		secret := f.installSyntheticOTP()
		w := newOTPCloneWeb(t, f, baseline)
		page := w.password(w.begin("/login"))
		w.form(page, "kc-otp-login-form")
		page = w.otp(page, fixtureOTP(secret))
		w.callback(page, http.StatusSeeOther)
		w.fresh(false)
	})
	t.Run("fresh_stepup_requires_actual_otp_and_preserves_low_sso", func(t *testing.T) {
		f := setup(t)
		secret := f.installSyntheticOTP()
		w := newOTPCloneWeb(t, f, candidate)
		w.form(w.password(w.begin("/login")), "kc-otp-login-form")
		w.browser = browser()
		w.seedLowSSO()
		w.callback(w.begin("/login"), http.StatusSeeOther)
		w.fresh(false)
		page := w.password(w.begin("/reauth"))
		w.form(page, "kc-otp-login-form")
		page = f.form(w.browser, w.form(page, "kc-otp-login-form"), nil)
		w.form(page, "kc-otp-login-form")
		w.fresh(false)
		page = w.otp(page, "not-an-otp")
		w.form(page, "kc-otp-login-form")
		w.fresh(false)
		page = w.otp(page, fixtureOTP(secret))
		w.callback(page, http.StatusSeeOther)
		w.fresh(true)
		// max-age0 retains no level2 authority for another ordinary SSO login.
		w.callback(w.begin("/login"), http.StatusSeeOther)
		w.fresh(false)
	})
	t.Run("loa_without_otp_execution_reference_remains_unfresh", func(t *testing.T) {
		f := setup(t)
		secret := f.installSyntheticOTP()
		w := newOTPCloneWeb(t, f, withoutReference)
		w.seedLowSSO()
		w.callback(w.begin("/login"), http.StatusSeeOther)
		w.fresh(false)
		page := w.password(w.begin("/reauth"))
		w.form(page, "kc-otp-login-form")
		w.callback(w.otp(page, fixtureOTP(secret)), http.StatusUnauthorized)
		w.fresh(false)
	})
}
