// Package chatweb hosts the support UI and a bounded OAuth BFF. Browser code never
// receives access/refresh tokens or a DPoP private key. Chat contents live in SQL
// behind the separately authenticated API; this process keeps only short sessions.
package chatweb

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nd4y/syn443-control-plane/contracts"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportarchive"
)

//go:embed assets/*
var assets embed.FS
var invalid = errors.New("chat_web_invalid")
var tokenUnavailable = errors.New("chat_web_token_unavailable")
var consoleAsset = regexp.MustCompile("^[A-Z0-9]{8}$")

// ControlAssetsReady reports whether the console entry points were bundled before embedding.
func ControlAssetsReady() bool {
	for _, name := range []string{"console.js", "console.css"} {
		if _, err := fs.Stat(assets, "assets/control/ui/"+name); err != nil {
			return false
		}
	}
	return true
}

func staticAsset(path string, console bool) (string, string) {
	switch path {
	case "/":
		return "index.html", "text/html; charset=utf-8"
	case "/app.js", "/layer-merge.js":
		return path[1:], "text/javascript; charset=utf-8"
	case "/style.css":
		return "style.css", "text/css; charset=utf-8"
	case "/support-controller.js", "/support-video.js":
		if !console {
			return path[1:], "text/javascript; charset=utf-8"
		}
	}
	if !console {
		return "", ""
	}
	switch path {
	case "/ui/console.js":
		return path[1:], "text/javascript; charset=utf-8"
	case "/ui/console.css":
		return path[1:], "text/css; charset=utf-8"
	}
	name, ok := strings.CutPrefix(path, "/ui/asset-")
	hash, ext, found := strings.Cut(name, ".")
	if ok && found && consoleAsset.MatchString(hash) {
		switch ext {
		case "woff2":
			return path[1:], "font/woff2"
		case "svg":
			return path[1:], "image/svg+xml"
		}
	}
	return "", ""
}

var consoleDeviceID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

type Config struct {
	Listen              string `json:"listen"`
	Origin              string `json:"origin"`
	APIOrigin           string `json:"apiOrigin"`
	ChatAPIOrigin       string `json:"chatApiOrigin,omitempty"`
	Issuer              string `json:"issuer"`
	ClientID            string `json:"clientId"`
	Audience            string `json:"audience"`
	Certificate         string `json:"certificate"`
	CertificateKey      string `json:"certificateKey"`
	ReadinessServerName string `json:"readinessServerName,omitempty"`
	FixtureHTTP         bool   `json:"fixtureHttp"`
	ControlConsole      bool   `json:"controlConsole,omitempty"`
	ReauthenticationACR string `json:"reauthenticationAcr,omitempty"`

	ControlSupportStatus                bool   `json:"controlSupportStatus,omitempty"`
	ControlSupportReconnect             bool   `json:"controlSupportReconnect,omitempty"`
	ControlSupportArchive               bool   `json:"controlSupportArchive,omitempty"`
	ControlSupportRouteDiagnostic       bool   `json:"controlSupportRouteDiagnostic,omitempty"`
	ControlSupportRouteDiagnosticResult bool   `json:"controlSupportRouteDiagnosticResult,omitempty"`
	ControlArchiveDownloadOrigin        string `json:"controlArchiveDownloadOrigin,omitempty"`
}
type verifier interface {
	Verify(context.Context, string, time.Time) (identity.Principal, error)
}
type pending struct {
	verifier, cookie, device string
	parentSession, owner     string
	key                      *ecdsa.PrivateKey
	expires                  time.Time
}
type session struct {
	gate                   chan struct{}
	key                    *ecdsa.PrivateKey
	principal              identity.Principal
	access, refresh, nonce string
	chatNonce              string
	chatContext            string // Immutable browser correlation value, independent of the cookie and tokens.
	accessUntil, expires   time.Time
	ctx                    context.Context
	cancel                 context.CancelFunc
}
type Server struct {
	config        Config
	verifier      verifier
	client        *http.Client
	mu            sync.Mutex
	pending       map[string]pending
	sessions      map[string]*session
	clock         func() time.Time
	slots         chan struct{}
	sourceImports chan struct{}
}

func validURL(raw string, origin, fixture bool) bool {
	u, e := url.Parse(raw)
	return e == nil && len(raw) <= 2048 && u.Host != "" && u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.RawPath == "" && !strings.HasSuffix(raw, "/") && (!origin || u.Path == "") &&
		(u.Scheme == "https" || fixture && u.Scheme == "http" && u.Hostname() == "127.0.0.1" && u.Port() != "")
}
func New(ctx context.Context, c Config, transport http.RoundTripper) (*Server, error) {
	if (c.ControlSupportStatus || c.ControlSupportReconnect || c.ControlSupportArchive || c.ControlSupportRouteDiagnostic || c.ControlSupportRouteDiagnosticResult) && !c.ControlConsole ||
		(c.ControlSupportRouteDiagnostic || c.ControlSupportRouteDiagnosticResult) && c.ReauthenticationACR == "" {
		return nil, invalid
	}
	if c.ReauthenticationACR != "" && (!c.ControlConsole || !reauthenticationACR.MatchString(c.ReauthenticationACR)) {
		return nil, invalid
	}
	if !validURL(c.Origin, true, c.FixtureHTTP) || !validURL(c.APIOrigin, true, c.FixtureHTTP) || c.ChatAPIOrigin != "" && !validURL(c.ChatAPIOrigin, true, c.FixtureHTTP) || !validURL(c.Issuer, false, c.FixtureHTTP) || c.ClientID == "" || len(c.ClientID) > 128 || c.Audience == "" || len(c.Audience) > 128 {
		return nil, invalid
	}
	if c.ControlArchiveDownloadOrigin != "" &&
		(!c.ControlConsole || c.ReauthenticationACR == "" || !validURL(c.ControlArchiveDownloadOrigin, true, c.FixtureHTTP)) {
		return nil, invalid
	}
	p, e := identity.NewProvider(ctx, c.Issuer, c.Audience, c.ClientID, transport, c.FixtureHTTP)
	if e != nil {
		return nil, e
	}
	return newServer(c, p, transport), nil
}
func newServer(c Config, p verifier, transport http.RoundTripper) *Server {
	if transport == nil {
		transport = &http.Transport{Proxy: nil, ResponseHeaderTimeout: 5 * time.Second, MaxIdleConns: 4, IdleConnTimeout: 30 * time.Second}
	}
	return &Server{config: c, verifier: p, client: &http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, pending: map[string]pending{}, sessions: map[string]*session{}, clock: time.Now, slots: make(chan struct{}, 4), sourceImports: make(chan struct{}, 1)}
}
func random() string {
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		panic("random_unavailable")
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
func (s *Server) secureCookies() bool {
	// A loopback issuer or API fixture does not change the browser origin.
	return !s.config.FixtureHTTP || !strings.HasPrefix(s.config.Origin, "http://127.0.0.1:")
}
func (s *Server) cookieName(login bool) string {
	name := "syn443-admin"
	if s.config.ControlConsole {
		name = "syn443-control"
	}
	if login {
		name += "-login"
	}
	if s.secureCookies() {
		name = "__Host-" + name
	}
	return name
}
func (s *Server) cookie(w http.ResponseWriter, login bool, value string, age int) {
	http.SetCookie(w, &http.Cookie{Name: s.cookieName(login), Value: value, Path: "/", MaxAge: age, Secure: s.secureCookies(), HttpOnly: true, SameSite: http.SameSiteLaxMode})
}
func (s *Server) prune(now time.Time) {
	for id, p := range s.pending {
		if !now.Before(p.expires) {
			delete(s.pending, id)
		}
	}
	for id, v := range s.sessions {
		if !now.Before(v.expires) || v.ctx.Err() != nil {
			v.cancel()
			delete(s.sessions, id)
		}
	}
}
func (s *Server) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, v := range s.sessions {
		v.cancel()
	}
	s.sessions = map[string]*session{}
	s.pending = map[string]pending{}
}
func reply(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}
func fail(w http.ResponseWriter, status int) { http.Error(w, "chat_web_unavailable", status) }
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	csp := "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
	if s.config.ControlConsole {
		csp += "; font-src 'self'; img-src 'self'"
	}
	w.Header().Set("Content-Security-Policy", csp)
	w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	if r.URL.RawPath != "" || r.URL.Fragment != "" || (r.URL.RawQuery != "" && r.URL.Path != "/callback") {
		fail(w, 400)
		return
	}
	if name, kind := staticAsset(r.URL.Path, s.config.ControlConsole); r.Method == "GET" && name != "" {
		prefix := "assets/"
		if s.config.ControlConsole {
			prefix += "control/"
		}
		b, e := assets.ReadFile(prefix + name)
		if e != nil {
			fail(w, 404)
			return
		}
		w.Header().Set("Content-Type", kind)
		_, _ = w.Write(b)
		return
	}
	if r.URL.Path == "/callback" && r.Method == "GET" {
		s.callback(w, r)
		return
	}
	if r.Method != "POST" || r.Header.Get("Origin") != s.config.Origin || r.Header.Get("X-Syn443-CSRF") != "1" || r.Header.Get("Content-Type") != "application/json" {
		fail(w, 403)
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		fail(w, 503)
		return
	}
	if r.URL.Path == "/login" {
		s.login(w, r)
		return
	}
	cookie, e := r.Cookie(s.cookieName(false))
	if e != nil {
		fail(w, 401)
		return
	}
	s.mu.Lock()
	s.prune(s.clock())
	v := s.sessions[cookie.Value]
	if r.URL.Path == "/logout" {
		if v != nil {
			v.cancel()
			delete(s.sessions, cookie.Value)
		}
		s.mu.Unlock()
		s.cookie(w, false, "", -1)
		reply(w, map[string]bool{"ok": true})
		return
	}
	s.mu.Unlock()
	if v == nil {
		fail(w, 401)
		return
	}
	if r.URL.Path == "/session" {
		s.sessionStatus(w, r, cookie.Value, v)
		return
	}
	if r.URL.Path == "/reauth" {
		s.reauthenticate(w, r, cookie.Value, v)
		return
	}
	action := strings.TrimPrefix(r.URL.Path, "/chat/")
	allowed := map[string]bool{"self": true, "inbox": true, "incident/lookup": true, "messages": true, "send": true, "read": true, "uploads/begin": true, "uploads/part": true, "uploads/status": true, "uploads/complete": true, "uploads/cancel": true, "download": true}
	sourceImport := s.config.ControlConsole && r.URL.Path == "/control/source/import"
	groupImpact := s.config.ControlConsole && r.URL.Path == "/control/group-network-impact"
	cohorts := s.config.ControlConsole && r.URL.Path == "/control/rollout-preview"
	bounds := s.config.ControlConsole && r.URL.Path == "/control/route-bounds"
	profileCheck := s.config.ControlConsole && (r.URL.Path == "/control/route-check-profile" || r.URL.Path == routeProfileConditionsPath)
	replay := s.config.ControlConsole && r.URL.Path == "/control/route-replay"
	explain := s.config.ControlConsole && r.URL.Path == "/control/route-explanation"
	archiveDownload := s.supportArchiveDownloadEnabled() && r.URL.Path == archiveDownloadConsolePath
	routeResult := s.routeDiagnosticResultEnabled() && r.URL.Path == routeResultConsolePath
	control := s.config.ControlConsole && (r.URL.Path == "/control/action" || sourceImport || bounds || profileCheck || replay || explain || cohorts || groupImpact || archiveDownload || routeResult)
	if !control && (s.config.ControlConsole && s.config.ChatAPIOrigin == "" || !strings.HasPrefix(r.URL.Path, "/chat/") || !allowed[action]) {
		fail(w, 404)
		return
	}
	// A new login can replace the host cookie under a tab with an open draft.
	// Reject every stale chat action before reading the payload or starting a relay.
	if !control {
		values := r.Header.Values("X-Syn443-Chat-Context")
		if len(values) != 1 || v.chatContext == "" || values[0] != v.chatContext {
			fail(w, http.StatusUnauthorized)
			return
		}
	}
	if routeResult {
		s.relayRetainedRouteResult(w, r, cookie.Value, v)
		return
	}
	limit := int64(32768)
	if action == "uploads/part" {
		limit = 352 * 1024
	}
	if control {
		limit = consoleActionLimit
	}
	if cohorts {
		limit = 1024
	}
	if bounds {
		limit = routeBoundsLimit
	}
	if replay {
		limit = routeReplayLimit
	}
	if profileCheck {
		limit = routeProfileLimit
	}
	if explain {
		limit = routeExplanationLimit
	}
	if archiveDownload {
		if r.URL.ForceQuery || len(r.Header.Values("Origin")) != 1 || len(r.Header.Values("X-Syn443-CSRF")) != 1 ||
			len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 ||
			len(r.Header.Values("Range")) != 0 || len(r.TransferEncoding) != 0 {
			fail(w, http.StatusBadRequest)
			return
		}
		limit = supportarchive.MaxDocumentBytes
	}
	if sourceImport {
		limit = consoleImportLimit
		select {
		case s.sourceImports <- struct{}{}:
			defer func() { <-s.sourceImports }()
		default:
			fail(w, 503)
			return
		}
	}
	if r.ContentLength > limit {
		fail(w, 413)
		return
	}
	raw, e := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if profileCheck && r.URL.Path == routeProfileConditionsPath {
		defer clear(raw)
	}
	if e != nil || int64(len(raw)) > limit {
		fail(w, 413)
		return
	}
	if explain || groupImpact {
		defer clear(raw)
	}
	if archiveDownload {
		defer clear(raw)
		if _, err := supportarchive.DecodeDownloadRequest(raw); err != nil || int64(len(raw)) != r.ContentLength {
			fail(w, http.StatusBadRequest)
			return
		}
	}
	planned := false
	if control && !bounds && !profileCheck && !replay && !explain && !cohorts && !groupImpact && !archiveDownload &&
		!validConsoleAction(raw, sourceImport, consoleActionCapabilities{status: s.config.ControlSupportStatus, reconnect: s.config.ControlSupportReconnect, archive: s.config.ControlSupportArchive, routeDiagnostic: s.config.ControlSupportRouteDiagnostic}) {
		planned = r.URL.Path == "/control/action" && plannedConsoleAction(raw)
		if !planned {
			fail(w, 400)
			return
		}
	}
	select {
	case v.gate <- struct{}{}:
		defer func() { <-v.gate }()
	default:
		fail(w, 503)
		return
	}
	// Bound the call by the remaining session lifetime even when the request
	// body took most of it. Convert the injected clock to a relative timeout.
	ctx, cancel := context.WithTimeout(r.Context(), min(20*time.Second, v.expires.Sub(s.clock())))
	defer cancel()
	stop := context.AfterFunc(v.ctx, cancel)
	defer stop()
	// Logout or a replacement login can win while reading either body.
	// Never hold the session map lock across transport or response writes.
	admit := func(requireAccess bool) bool {
		s.mu.Lock()
		now := s.clock()
		s.prune(now)
		active := s.sessions[cookie.Value] == v && (!requireAccess || now.Before(v.accessUntil))
		s.mu.Unlock()
		if !active {
			fail(w, http.StatusUnauthorized)
			return false
		}
		if ctx.Err() != nil {
			fail(w, http.StatusServiceUnavailable)
			return false
		}
		return true
	}
	if !admit(false) {
		return
	}
	if !s.clock().Add(30 * time.Second).Before(v.accessUntil) {
		if planned || v.refresh == "" {
			fail(w, http.StatusUnauthorized)
			return
		}
		err := s.token(ctx, v, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {v.refresh}, "client_id": {s.config.ClientID}})
		if !admit(false) {
			return
		}
		if err != nil {
			if errors.Is(err, tokenUnavailable) {
				fail(w, http.StatusServiceUnavailable)
			} else {
				fail(w, http.StatusUnauthorized)
			}
			return
		}
	}
	if !admit(true) {
		return
	}
	uri := s.config.APIOrigin + "/v1/admin/chat/" + action
	nonce := &v.nonce
	if s.config.ChatAPIOrigin != "" && s.config.ChatAPIOrigin != s.config.APIOrigin {
		uri = s.config.ChatAPIOrigin + "/v1/admin/chat/" + action
		nonce = &v.chatNonce
	}
	if control {
		if !v.principal.HasScope("syn443.control") {
			fail(w, 403)
			return
		}
		if planned {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"code": "not_implemented"})
			return
		}
		if archiveDownload {
			s.downloadRetainedArchive(ctx, w, cookie.Value, v, raw)
			return
		}
		if groupImpact {
			reviewGroupNetworkImpact(ctx, w, raw)
			return
		}
		if cohorts {
			previewDeviceRollouts(w, raw)
			return
		}
		if replay {
			previewRouteReplay(ctx, w, raw)
			return
		}
		if explain {
			explainDraftRoute(w, raw)
			return
		}
		if bounds {
			previewRouteBounds(w, raw)
			return
		}
		if profileCheck {
			if r.URL.Path == routeProfileConditionsPath {
				previewRouteConditions(w, raw)
			} else {
				validateRouteProfile(w, raw)
			}
			return
		}
		uri = s.config.APIOrigin + "/v1/control/action"
		nonce = &v.nonce
	}
	responseLimit := int64(524288)
	forwardReview := false
	if control && r.URL.Path == "/control/action" {
		var kind struct {
			Action string `json:"action"`
		}
		if json.Unmarshal(raw, &kind) == nil {
			switch kind.Action {
			case "source.get":
				// Up to 5,000 bounded profile IDs plus the existing source metadata.
				responseLimit = 704 * 1024
			case "configuration.request.get":
				forwardReview = true
			}
		}
	}
	for attempt := 0; attempt < 2; attempt++ {
		proof, e := sign(v.key, "POST", uri, v.access, *nonce, raw, s.clock())
		if e != nil {
			fail(w, 503)
			return
		}
		req, e := http.NewRequestWithContext(ctx, "POST", uri, bytes.NewReader(raw))
		if e != nil {
			fail(w, 503)
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "DPoP "+v.access)
		req.Header.Set("DPoP", proof)
		if forwardReview {
			req.Header.Set(contracts.ConfigurationReviewHeader, "1")
		}
		if !admit(true) {
			return
		}
		res, e := s.client.Do(req)
		if e != nil {
			if admit(true) {
				fail(w, 503)
			}
			return
		}
		data, e := io.ReadAll(io.LimitReader(res.Body, responseLimit+1))
		res.Body.Close()
		if !admit(true) {
			return
		}
		if e != nil || int64(len(data)) > responseLimit {
			fail(w, 502)
			return
		}
		if res.StatusCode == 401 && attempt == 0 && safeNonce(res.Header.Get("DPoP-Nonce")) {
			*nonce = res.Header.Get("DPoP-Nonce")
			continue
		}
		if res.StatusCode != 200 {
			if control && res.StatusCode == 403 && reauthenticationChallenge(data) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(403)
				reply(w, map[string]string{"code": "catalog_reauthentication_required"})
				return
			}
			if res.StatusCode == 429 {
				w.Header().Set("Retry-After", "60")
			}
			status := res.StatusCode
			if status < 400 || status > 599 {
				status = 502
			}
			fail(w, status)
			return
		}
		media, _, mediaErr := mime.ParseMediaType(res.Header.Get("Content-Type"))
		if mediaErr != nil || media != "application/json" || !json.Valid(data) {
			fail(w, 502)
			return
		}
		if !admit(true) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if !control && action == "download" {
			// This is a JSON chunk, not the supplied file. Never use the
			// upstream disposition or a message field as a response header.
			w.Header().Set("Content-Disposition", `attachment; filename="chunk.json"`)
		}
		_, _ = w.Write(data)
		return
	}
	fail(w, 401)
}
func safeNonce(s string) bool {
	return len(s) > 0 && len(s) <= 256 && strings.IndexFunc(s, func(c rune) bool { return c < 33 || c > 126 }) < 0
}
func sign(key *ecdsa.PrivateKey, method, uri, token, nonce string, body []byte, now time.Time) (string, error) {
	if key == nil {
		return "", invalid
	}
	public := identity.PublicJWK(&key.PublicKey)
	if public == (identity.JWK{}) {
		return "", invalid
	}
	header, _ := json.Marshal(map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": public})
	claims := identity.ProofClaims{Jti: random(), Htm: method, Htu: uri, Iat: now.Unix(), Nonce: nonce}
	if token != "" {
		claims.Ath = identity.Hash([]byte(token))
	}
	if body != nil {
		claims.RequestHash = identity.Hash(body)
	}
	payload, _ := json.Marshal(claims)
	b64 := base64.RawURLEncoding
	input := b64.EncodeToString(header) + "." + b64.EncodeToString(payload)
	hash := sha256.Sum256([]byte(input))
	r, s, e := ecdsa.Sign(rand.Reader, key, hash[:])
	if e != nil {
		return "", e
	}
	sig := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	return input + "." + b64.EncodeToString(sig), nil
}
func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	s.beginLogin(w, r, "", "")
}

func (s *Server) beginLogin(w http.ResponseWriter, r *http.Request, parent, owner string) {
	var device string
	if s.config.ControlConsole {
		const limit = 512
		var input struct {
			Device json.RawMessage `json:"device"`
		}
		raw, e := io.ReadAll(io.LimitReader(r.Body, limit+1))
		if e != nil || len(raw) > limit || identity.Decode(raw, &input, true) != nil {
			fail(w, 400)
			return
		}
		if len(input.Device) > 0 && (json.Unmarshal(input.Device, &device) != nil || !consoleDeviceID.MatchString(device)) {
			fail(w, 400)
			return
		}
	}
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		fail(w, 503)
		return
	}
	thumb, e := identity.PublicJWK(&key.PublicKey).Thumbprint()
	if e != nil {
		fail(w, 503)
		return
	}
	p := pending{verifier: random(), cookie: random(), device: device, parentSession: parent, owner: owner, key: key, expires: s.clock().Add(5 * time.Minute)}
	state := random()
	s.mu.Lock()
	s.prune(s.clock())
	if parent != "" && !s.liveParentLocked(parent) {
		s.mu.Unlock()
		fail(w, 401)
		return
	}
	if len(s.pending) >= 32 || len(s.sessions) >= 32 {
		s.mu.Unlock()
		fail(w, 503)
		return
	}
	s.pending[state] = p
	s.mu.Unlock()
	// Access-token identity is verified by the pinned API audience, issuer, client
	// and DPoP key. We request OAuth authorization, never use an unverified ID token.
	q := url.Values{"client_id": {s.config.ClientID}, "response_type": {"code"}, "redirect_uri": {s.config.Origin + "/callback"}, "state": {state}, "code_challenge": {identity.Hash([]byte(p.verifier))}, "code_challenge_method": {"S256"}, "dpop_jkt": {thumb}}
	if s.config.ControlConsole {
		q.Set("scope", "openid syn443.control")
	}
	if parent != "" {
		q.Set("prompt", "login")
		q.Set("max_age", "0")
		q.Set("acr_values", s.config.ReauthenticationACR)
	}
	s.cookie(w, true, p.cookie, 300)
	reply(w, map[string]string{"url": s.config.Issuer + "/protocol/openid-connect/auth?" + q.Encode()})
}

const consoleLoginRecovery = `<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light"><title>SYN443 - Вход не завершён</title><link rel="stylesheet" href="/style.css"></head>
<body><main><section class="wide"><h1>Вход не завершён</h1><p>Откройте панель и начните вход через Keycloak заново.</p>
<p><a href="/">Вернуться ко входу</a></p></section></main></body></html>`

func (s *Server) callbackFailure(w http.ResponseWriter, r *http.Request, status int) {
	if s.config.ControlConsole {
		for _, accept := range r.Header.Values("Accept") {
			for media := range strings.SplitSeq(accept, ",") {
				kind, params, e := mime.ParseMediaType(media)
				if e != nil || kind != "text/html" {
					continue
				}
				if value, hasQuality := params["q"]; hasQuality {
					q, e := strconv.ParseFloat(value, 64)
					if e != nil || !(q > 0 && q <= 1) {
						continue
					}
				}
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(status)
				_, _ = io.WriteString(w, consoleLoginRecovery)
				return
			}
		}
	}
	fail(w, status)
}

func (s *Server) callback(w http.ResponseWriter, r *http.Request) {
	if len(r.URL.RawQuery) > 8192 {
		s.callbackFailure(w, r, 400)
		return
	}
	q, e := url.ParseQuery(r.URL.RawQuery)
	if e != nil {
		s.callbackFailure(w, r, 400)
		return
	}
	for k, v := range q {
		if len(v) != 1 || (k != "code" && k != "state" && k != "iss" && k != "session_state") {
			s.callbackFailure(w, r, 400)
			return
		}
	}
	if q.Get("iss") != s.config.Issuer || len(q.Get("code")) < 1 || len(q.Get("code")) > 4096 {
		s.callbackFailure(w, r, 400)
		return
	}
	cookie, e := r.Cookie(s.cookieName(true))
	if e != nil {
		s.callbackFailure(w, r, 401)
		return
	}
	s.mu.Lock()
	s.prune(s.clock())
	p, ok := s.pending[q.Get("state")]
	if !ok || p.cookie != cookie.Value {
		s.mu.Unlock()
		s.callbackFailure(w, r, 401)
		return
	}
	delete(s.pending, q.Get("state"))
	if p.parentSession != "" {
		parentCookie, e := r.Cookie(s.cookieName(false))
		if e != nil || parentCookie.Value != p.parentSession || !s.liveParentLocked(p.parentSession) {
			s.mu.Unlock()
			s.callbackFailure(w, r, 401)
			return
		}
	}
	s.mu.Unlock()
	s.cookie(w, true, "", -1)
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	v := &session{gate: make(chan struct{}, 1), key: p.key, chatContext: random(), expires: s.clock().Add(time.Hour)}
	if s.token(ctx, v, url.Values{"grant_type": {"authorization_code"}, "code": {q.Get("code")}, "code_verifier": {p.verifier}, "client_id": {s.config.ClientID}, "redirect_uri": {s.config.Origin + "/callback"}}) != nil {
		s.callbackFailure(w, r, 401)
		return
	}
	if p.parentSession != "" && (principalOwner(v.principal) != p.owner || v.principal.MFAUntil(s.config.ReauthenticationACR, s.clock()) <= s.clock().Unix()) {
		s.callbackFailure(w, r, 401)
		return
	}
	id := random()
	v.ctx, v.cancel = context.WithTimeout(context.Background(), min(time.Hour, v.expires.Sub(s.clock())))
	s.mu.Lock()
	s.prune(s.clock())
	if ctx.Err() != nil || v.ctx.Err() != nil || !s.clock().Before(p.expires) ||
		p.parentSession != "" && !s.liveParentLocked(p.parentSession) || !s.clock().Before(v.accessUntil) {
		s.mu.Unlock()
		v.cancel()
		s.callbackFailure(w, r, 401)
		return
	}
	if len(s.sessions) >= 32 {
		s.mu.Unlock()
		v.cancel()
		s.callbackFailure(w, r, 503)
		return
	}
	if old, e := r.Cookie(s.cookieName(false)); e == nil {
		if oldSession := s.sessions[old.Value]; oldSession != nil {
			oldSession.cancel()
			delete(s.sessions, old.Value)
		}
	}
	s.sessions[id] = v
	// Drop idle credentials at the absolute deadline, even without another
	// browser request. Other termination paths remove the session under mu.
	context.AfterFunc(v.ctx, func() {
		if v.ctx.Err() == context.DeadlineExceeded {
			s.mu.Lock()
			if s.sessions[id] == v {
				delete(s.sessions, id)
			}
			s.mu.Unlock()
		}
	})
	s.mu.Unlock()
	s.cookie(w, false, id, 3600)
	location := "/"
	if p.device != "" {
		location += "#device=" + p.device
	}
	http.Redirect(w, r, location, http.StatusSeeOther)
}
func (s *Server) token(ctx context.Context, v *session, form url.Values) error {
	endpoint := s.config.Issuer + "/protocol/openid-connect/token"
	// Initial code exchange precedes session installation. Refresh and nonce
	// retries must also respect the original absolute session deadline.
	active := func() bool {
		return ctx.Err() == nil && (v.ctx == nil || v.ctx.Err() == nil && s.clock().Before(v.expires))
	}
	nonce := ""
	for attempt := 0; attempt < 2; attempt++ {
		proof, e := sign(v.key, "POST", endpoint, "", nonce, nil, s.clock())
		if e != nil {
			return e
		}
		req, e := http.NewRequestWithContext(ctx, "POST", endpoint, strings.NewReader(form.Encode()))
		if e != nil {
			return e
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("DPoP", proof)
		if !active() {
			return invalid
		}
		// Charge transport, body reads and verification to this attempt's
		// expires_in budget, including when the issuer first requested a nonce.
		requestedAt := s.clock()
		res, e := s.client.Do(req)
		if e != nil {
			return tokenUnavailable
		}
		raw, e := io.ReadAll(io.LimitReader(res.Body, 65537))
		res.Body.Close()
		if e != nil || res.StatusCode >= 500 || res.StatusCode == http.StatusTooManyRequests {
			return tokenUnavailable
		}
		if len(raw) > 65536 || !active() {
			return invalid
		}
		if attempt == 0 && (res.StatusCode == 400 || res.StatusCode == 401) && safeNonce(res.Header.Get("DPoP-Nonce")) {
			nonce = res.Header.Get("DPoP-Nonce")
			continue
		}
		var token struct {
			Access  string `json:"access_token"`
			Refresh string `json:"refresh_token"`
			Type    string `json:"token_type"`
			Expires int64  `json:"expires_in"`
		}
		if res.StatusCode != 200 || identity.Decode(raw, &token, false) != nil || token.Type != "DPoP" || token.Expires < 1 || token.Expires > 600 || len(token.Access) > 16384 || len(token.Refresh) > 16384 {
			return invalid
		}
		p, e := s.verifier.Verify(ctx, token.Access, s.clock())
		if e != nil || p.Expires <= 0 {
			return invalid
		}
		thumb, thumbErr := identity.PublicJWK(&v.key.PublicKey).Thumbprint()
		if thumbErr != nil || p.Thumbprint != thumb || s.config.ControlConsole && !p.HasScope("syn443.control") || (v.principal.Subject != "" && (p.Issuer != v.principal.Issuer || p.Subject != v.principal.Subject || p.Thumbprint != v.principal.Thumbprint)) {
			return invalid
		}
		until := requestedAt.Add(time.Duration(token.Expires) * time.Second)
		if signed := time.Unix(p.Expires, 0); signed.Before(until) {
			until = signed
		}
		// Serialize refresh with logout and session replacement. The callback
		// checks the deadline again when installing the new browser session.
		s.mu.Lock()
		defer s.mu.Unlock()
		if !active() || !s.clock().Before(until) {
			return invalid
		}
		v.access = token.Access
		v.refresh = token.Refresh
		v.principal = p
		v.accessUntil = until
		return nil
	}
	return invalid
}
