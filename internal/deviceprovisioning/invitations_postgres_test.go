//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

func (f *fixture) bridge(t *testing.T) (*Invitations, enrollment.Grant, *enrollment.Store) {
	t.Helper()
	g := f.grantConfig(t)
	store, e := enrollment.NewStore(fixtureSigner, bytes.Repeat([]byte{62}, 32))
	if e != nil {
		t.Fatal(e)
	}
	api, e := enrollment.NewStore(fixtureDevice, bytes.Repeat([]byte{62}, 32))
	if e != nil {
		t.Fatal(e)
	}
	return &Invitations{Identity: store, Invitations: f.signer, Verification: f.verification(), Grants: map[string]enrollment.Grant{f.owner: g}}, g, api
}
func (f *fixture) approved(t *testing.T) invitation.ClaimState {
	t.Helper()
	state, _ := f.claim(t, f.issue(t))
	f.approve(t, state)
	return state
}

func (f *fixture) approve(t *testing.T, state invitation.ClaimState) {
	t.Helper()
	thumb, _ := identity.PublicJWK(&f.phone.PublicKey).Thumbprint()
	if _, e := f.adminCall(t, "invite.approve", invitation.Approval{ID: state.ID, Version: state.Version, Thumbprint: thumb, PairCode: state.PairCode}); e != nil {
		t.Fatal(e)
	}
}
func (f *fixture) invitationAPI(t *testing.T, store *enrollment.Store) *enrollment.API {
	t.Helper()
	return f.invitationAPIWithVerifier(t, store, f.v)
}

func (f *fixture) invitationAPIWithVerifier(t *testing.T, store *enrollment.Store, verifier enrollment.Verifier) *enrollment.API {
	t.Helper()
	roots := map[string]*ecdsa.PublicKey{"fixture-root": &f.key.PublicKey}
	api, e := enrollment.NewAPI(store, verifier, "https://api.example.invalid", roots, false)
	if e != nil {
		t.Fatal(e)
	}
	api.Clock = func() time.Time { return f.now }
	api.Invitations = &invitation.DeviceService{Store: f.device, Identity: store, Origin: "https://api.example.invalid", ServiceID: "service-a"}
	return api
}

func (f *fixture) deviceCall(t *testing.T, store *enrollment.Store, path string, state invitation.ClaimState, id string) ([]byte, int) {
	t.Helper()
	api := f.invitationAPI(t, store)
	body, _ := json.Marshal(invitation.DeviceRequest{ID: state.ID, RequestID: id})
	proof := signed(t, f.phone, "https://api.example.invalid"+path, "", state.Nonce, body, f.now)
	request := httptest.NewRequest("POST", "https://api.example.invalid"+path, bytes.NewReader(body))
	request.RemoteAddr = "127.0.0.1:12345"
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("DPoP", proof)
	response := httptest.NewRecorder()
	api.ServeHTTP(response, request)
	return response.Body.Bytes(), response.Code
}

// Close the actual TLS connection after the real API has committed, before
// sending its first response. Retry the same body with a new DPoP proof.
func (f *fixture) retryAfterDroppedInvitationReply(t *testing.T, api *enrollment.API, path, nonce string, body []byte) []byte {
	t.Helper()
	committed := make(chan *httptest.ResponseRecorder, 1)
	var dropped atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if !dropped.CompareAndSwap(false, true) {
			api.ServeHTTP(w, request)
			return
		}
		reply := httptest.NewRecorder()
		api.ServeHTTP(reply, request)
		committed <- reply
		panic(http.ErrAbortHandler)
	}))
	defer server.Close()
	client := server.Client()
	client.Timeout = 12 * time.Second
	send := func() (*http.Response, error) {
		t.Helper()
		request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal("invitation TLS fixture request", err)
		}
		request.Close = true
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("DPoP", signed(t, f.phone, api.Origin+path, "", nonce, body, f.now))
		return client.Do(request)
	}
	response, err := send()
	if response != nil {
		response.Body.Close()
	}
	if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal("expected TLS connection to close before the first HTTP response")
	}
	var first *httptest.ResponseRecorder
	select {
	case first = <-committed:
	default:
		t.Fatal("connection closed before the real handler finished")
	}
	if first.Code != http.StatusOK {
		t.Fatal("first request did not commit before its response was dropped", first.Code)
	}
	response, err = send()
	if err != nil {
		t.Fatal("invitation retry transport failed")
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 8193))
	if err != nil || response.StatusCode != http.StatusOK || len(data) > 8192 || !bytes.Equal(data, first.Body.Bytes()) {
		t.Fatal("retry changed the committed invitation response", response.StatusCode)
	}
	return data
}

// Include the whole synthetic account, grants, binding, publication and session
// rows, but keep their contents in PostgreSQL. Fresh DPoP replay markers and
// the trusted clock are intentionally outside the comparison.
func invitationAuthoritySnapshot(t *testing.T, wantDevices, wantSessions int) string {
	t.Helper()
	return expectedInvitationAuthority(t, wantDevices, wantSessions, "")
}

// DeviceService runs the owner expiration routine before dispatch. Predict
// just that transition in the before-image. The actual snapshot after the
// request always includes every stored column without normalization.
func expectedInvitationAuthority(t *testing.T, wantDevices, wantSessions int, retireID string) string {
	t.Helper()
	var devices, sessions int
	var digest string
	err := fixtureOwner.QueryRowContext(t.Context(), `SELECT
 (SELECT count(*) FROM identity_devices), (SELECT count(*) FROM identity_sessions),
 encode(sha256(convert_to(jsonb_build_array(
  (SELECT jsonb_agg(to_jsonb(a) ORDER BY a.owner) FROM identity_accounts a),
  (SELECT jsonb_agg(to_jsonb(c) ORDER BY c.actor,c.action,c.target_kind,c.target_id) FROM catalog_acl c),
  (SELECT jsonb_agg(to_jsonb(c) ORDER BY c.owner) FROM chat_admins c),
  (SELECT jsonb_agg(CASE WHEN i.id=$1 THEN to_jsonb(i) ||
     jsonb_build_object('revoked',true,'retired',true,'version',i.version+1)
    ELSE to_jsonb(i) END ORDER BY i.id) FROM managed_invitations i),
  (SELECT jsonb_agg(to_jsonb(d) ORDER BY d.id) FROM identity_devices d),
  (SELECT jsonb_agg(to_jsonb(s) ORDER BY s.id) FROM identity_sessions s)
 )::text,'UTF8')),'hex')`, retireID).Scan(&devices, &sessions, &digest)
	if err != nil || devices != wantDevices || sessions != wantSessions || digest == "" {
		t.Fatal("unexpected invitation device or session count", devices, sessions, err)
	}
	return digest
}

func TestSQLInvitationToPublisherToNormalSessionAndCancellation(t *testing.T) {
	f := newFixture(t)
	bridge, g, api := f.bridge(t)
	ctx := context.Background()
	deviceAPI := f.invitationAPI(t, api)
	origin, claim := f.decodeClaim(t, f.issue(t))
	if origin != deviceAPI.Origin {
		t.Fatal("signed invitation and server origin differ")
	}
	checkClaim := func(key *ecdsa.PrivateKey, payload []byte, wantStatus int, wantBody []byte, count int, retireID string) string {
		t.Helper()
		expected := expectedInvitationAuthority(t, count, count, retireID)
		url := origin + "/v1/invitations/claim"
		request := httptest.NewRequest(http.MethodPost, url, bytes.NewReader(payload))
		request.RemoteAddr = "127.0.0.1:12345"
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("DPoP", signed(t, key, url, "", "", payload, f.now))
		proof, err := identity.VerifyProof(request.Header.Get("DPoP"), identity.ProofContext{
			Method: http.MethodPost, URI: url, BodyHash: identity.Hash(payload), Now: f.now,
		})
		thumb, keyErr := identity.PublicJWK(&key.PublicKey).Thumbprint()
		if err != nil || keyErr != nil || proof.Thumbprint != thumb || proof.Claims.Iat != f.now.Unix() {
			t.Fatal("expected a fresh proof for the exact invitation claim")
		}
		response := httptest.NewRecorder()
		deviceAPI.ServeHTTP(response, request)
		headers := response.Header()
		if response.Code != wantStatus || !bytes.Equal(bytes.TrimSpace(response.Body.Bytes()), bytes.TrimSpace(wantBody)) ||
			headers.Get("Content-Type") != "application/json" || headers.Get("Cache-Control") != "no-store" ||
			headers.Get("Set-Cookie") != "" || headers.Get("Authorization") != "" || headers.Get("Location") != "" {
			t.Fatal("unexpected invitation claim response or credentials", response.Code)
		}
		if invitationAuthoritySnapshot(t, count, count) != expected {
			t.Fatal("unexpected change to invitations, account rights, device bindings or sessions")
		}
		return headers.Get("Date")
	}
	claimWithoutChange := func(key *ecdsa.PrivateKey, payload []byte, wantStatus int, wantBody []byte, count int) {
		t.Helper()
		checkClaim(key, payload, wantStatus, wantBody, count, "")
	}
	var original invitation.Claim
	if err := identity.Decode(claim, &original, true); err != nil {
		t.Fatal("decode the synthetic claim", err)
	}
	// Sign the extra field with the correct key before anyone reserves the
	// invitation. A prior claim or a mismatched proof cannot explain this denial.
	forged, err := json.Marshal(struct {
		invitation.Claim
		Role string `json:"role"`
	}{original, "admin"})
	if err != nil {
		t.Fatal("encode the forged role", err)
	}
	claimWithoutChange(f.phone, forged, http.StatusForbidden, []byte(`{"code":"access_denied"}`), 0)
	claimReply := f.retryAfterDroppedInvitationReply(t, deviceAPI, "/v1/invitations/claim", "", claim)
	var state invitation.ClaimState
	if json.Unmarshal(claimReply, &state) != nil || state.State != "pending_approval" || state.Version != 2 {
		t.Fatal("lost claim response changed the invitation reservation")
	}
	f.approve(t, state)
	id, _ := random()
	if _, code := f.deviceCall(t, api, "/v1/invitations/complete", state, id); code != 202 {
		t.Fatal("session before device publication", code)
	}
	if e := bridge.Prepare(ctx, f.now); e != nil {
		t.Fatal(e)
	}
	// A prepared identity is still unapproved and cannot authenticate.
	if _, code := f.deviceCall(t, api, "/v1/invitations/complete", state, id); code != 202 {
		t.Fatal("prepared device treated as signed", code)
	}
	if e := bridge.Prepare(ctx, f.now); e != nil {
		t.Fatal(e)
	}
	var devices, sessions int
	if e := fixtureOwner.QueryRow(`SELECT count(*) FROM identity_devices`).Scan(&devices); e != nil || devices != 1 {
		t.Fatal("nonidempotent device creation", e)
	}
	if e := fixtureOwner.QueryRow(`SELECT count(*) FROM identity_sessions`).Scan(&sessions); e != nil || sessions != 0 {
		t.Fatal("preapproval session", e)
	}
	p := enrollment.Publisher{Store: bridge.Identity, Verifier: f.v, Grants: bridge.Grants, Key: f.key, KeyID: "fixture-root", Origin: "https://api.example.invalid", InvitationApproval: bridge}
	if e := p.RunOnce(ctx, f.now); e != nil {
		t.Fatal(e)
	}
	finish, _ := json.Marshal(invitation.DeviceRequest{ID: state.ID, RequestID: id})
	body := f.retryAfterDroppedInvitationReply(t, deviceAPI, "/v1/invitations/complete", state.Nonce, finish)
	if e := fixtureOwner.QueryRow(`SELECT count(*) FROM identity_sessions`).Scan(&sessions); e != nil || sessions != 1 {
		t.Fatal("completion retry created more than one session", e)
	}
	var completed invitation.Completion
	if json.Unmarshal(body, &completed) != nil {
		t.Fatal("completion schema")
	}
	value := completed.Session
	if len(completed.OwnerTag) != 43 || value.DeviceID == "" || len(value.AccessToken) != 43 {
		t.Fatal("normal session not returned")
	}
	again, code := f.deviceCall(t, api, "/v1/invitations/complete", state, id)
	if code != 200 || !bytes.Equal(again, body) {
		t.Fatal("lost completion reply changed session", code)
	}
	binding, e := api.Lookup(ctx, value.AccessToken, false)
	thumbprint, err := original.Key.Thumbprint()
	if e != nil || err != nil || !binding.Active || binding.Jkt != thumbprint || binding.Device != value.DeviceID || binding.Owner != enrollment.Owner(g.Issuer, g.Subject) {
		t.Fatal("session did not converge on ordinary API", e)
	}
	statusID, _ := random()
	status, code := f.deviceCall(t, api, "/v1/invitations/status", state, statusID)
	var final invitation.ClaimState
	if code != 200 || identity.Decode(status, &final, true) != nil || final.State != "completed" ||
		final.ID != state.ID || final.DeviceID != binding.Device || final.OwnerTag != completed.OwnerTag {
		t.Fatal("completion readback", code)
	}
	// Reusing a consumed code with a new, internally consistent key and proof
	// must fail even though the account still has room for another device.
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("create independent claimant key", err)
	}
	other := original
	other.Key = identity.PublicJWK(&otherKey.PublicKey)
	freshClaimID, err := random()
	if err != nil {
		t.Fatal("create independent claim request", err)
	}
	// Isolate the key change before trying a new operation ID as well.
	for _, requestID := range []string{original.RequestID, freshClaimID} {
		other.RequestID = requestID
		reused, err := json.Marshal(other)
		if err != nil {
			t.Fatal("encode independent claim", err)
		}
		claimWithoutChange(otherKey, reused, http.StatusConflict, []byte(`{"code":"idempotency_conflict"}`), 1)
	}
	claimWithoutChange(f.phone, forged, http.StatusForbidden, []byte(`{"code":"access_denied"}`), 1)
	// The original claimant can still recover the completed status only.
	claimWithoutChange(f.phone, claim, http.StatusOK, status, 1)

	// A second invitation expires while the first session is still live.
	// Its first claimant has a free device slot and a separate, unbound key.
	short, err := f.adminCall(t, "invite.issue", invitation.IssueRequest{
		Owner: f.owner, GrantHash: f.grant, Expires: f.now.Add(time.Minute).Unix(),
		ServiceID: "service-a", BootstrapRevision: 1,
	})
	if err != nil {
		t.Fatal("issue short-lived invitation", err)
	}
	issued := short.(invitation.Issued)
	claimant := *f
	claimant.phone = otherKey
	expiringOrigin, firstClaim := claimant.decodeClaim(t, issued)
	if expiringOrigin != origin || issued.ID == state.ID || issued.Expires <= f.now.Unix() || issued.Expires >= binding.AccessUntil {
		t.Fatal("expected a distinct invitation expiring before the active session")
	}
	var unused bool
	err = fixtureOwner.QueryRowContext(t.Context(), `SELECT NOT retired AND NOT revoked AND
 version=$2 AND expires=$3 AND claim_jkt IS NULL AND device IS NULL AND final_session IS NULL
 FROM managed_invitations WHERE id=$1`, issued.ID, issued.Version, issued.Expires).Scan(&unused)
	if err != nil || !unused {
		t.Fatal("expected the unused invitation before its first claim", err)
	}
	f.now = time.Unix(issued.Expires, 0).UTC()
	denied := []byte(`{"code":"access_denied"}`)
	if date := checkClaim(otherKey, firstClaim, http.StatusForbidden, denied, 1, issued.ID); date != f.now.Format(http.TimeFormat) {
		t.Fatal("first claim was not handled at the exact expiry boundary")
	}
	// A fresh proof for the same expired code cannot retire it twice.
	claimWithoutChange(otherKey, firstClaim, http.StatusForbidden, denied, 1)
	if live, err := api.Lookup(ctx, value.AccessToken, false); err != nil || live != binding {
		t.Fatal("the original session or its owner changed after claim retries", err)
	}
	otherID, _ := random()
	if _, code = f.deviceCall(t, api, "/v1/invitations/complete", state, otherID); code != 409 {
		t.Fatal("one invitation issued two sessions", code)
	}
	if _, code = f.deviceCall(t, api, "/v1/invitations/abandon", state, otherID); code != 200 {
		t.Fatal("cancel captured identity", code)
	}
	binding, e = api.Lookup(ctx, value.AccessToken, false)
	if e != nil || binding.Active {
		t.Fatal("cancelled device still active", e)
	}
	if _, code = f.deviceCall(t, api, "/v1/invitations/complete", state, id); code != 403 {
		t.Fatal("revocation resurrected cached session", code)
	}
	if _, code = f.deviceCall(t, api, "/v1/invitations/abandon", state, otherID); code != 200 {
		t.Fatal("lost cancellation reply", code)
	}
}

type unavailableInvitationVerifier struct {
	client *http.Client
	url    string
}

func (v unavailableInvitationVerifier) Verify(ctx context.Context, _ string, _ time.Time) (identity.Principal, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, v.url, nil)
	if err != nil {
		return identity.Principal{}, err
	}
	reply, err := v.client.Do(request)
	if err != nil {
		return identity.Principal{}, err
	}
	defer reply.Body.Close()
	if reply.StatusCode != http.StatusServiceUnavailable {
		return identity.Principal{}, errors.New("expected IdP fixture to be unavailable")
	}
	return identity.Principal{}, enrollment.ErrUnavailable
}

func TestSQLApprovedInvitationRetrievesBoundPolicyWhileIdPResponds503(t *testing.T) {
	checkApprovedInvitationDuringIdPOutage(t, false)
}

func TestSQLApprovedInvitationRetrievesBoundPolicyAfterColdStartWithIdP503(t *testing.T) {
	checkApprovedInvitationDuringIdPOutage(t, true)
}

func TestSQLApprovedInvitationPublishesAndRetrievesBoundPolicyWhenIdPFailsAfterApproval(t *testing.T) {
	ctx := t.Context()
	idp := newConfigurationAdminOIDCFixture(t)
	f := newFixtureForIssuer(t, idp.deviceIssuer)
	bridge, grant, store := f.bridge(t)
	const controlClient = "syn443-control-mobile"
	const controlAudience = "syn443-control-api"
	config := enrollment.Config{Issuer: idp.deviceIssuer, Audience: "syn443-api", ClientID: "syn443-android"}
	transport := idp.server.Client().Transport
	warm := func(issuer, audience, client string) *identity.Provider {
		t.Helper()
		provider, err := identity.NewProvider(ctx, issuer, audience, client, transport, false)
		if err != nil {
			t.Fatal("load the pinned issuer and keys before approval", err)
		}
		return provider
	}
	// The control API and the already running worker each perform discovery
	// and load their own keys. The worker also has a separate device verifier.
	f.admin.Verifier = warm(config.Issuer, controlAudience, controlClient)
	bridge.Verification.AdminVerifier = warm(config.Issuer, controlAudience, controlClient)
	publisher := enrollment.Publisher{
		Store: bridge.Identity, Verifier: warm(config.Issuer, config.Audience, config.ClientID),
		Grants: bridge.Grants, Key: f.key, KeyID: "fixture-root",
		Origin: "https://api.example.invalid", InvitationApproval: bridge,
	}
	foreign := bridge.Verification
	foreign.AdminVerifier = warm(idp.adminIssuer, controlAudience, controlClient)

	adminThumb, err := identity.PublicJWK(&f.key.PublicKey).Thumbprint()
	if err != nil {
		t.Fatal(err)
	}
	access := idp.token(t, config.Issuer, controlClient, f.v.p.Subject, adminThumb, f.now)
	issued, err := f.adminCallWithToken(t, access, "invite.issue", invitation.IssueRequest{
		Owner: f.owner, GrantHash: f.grant, Expires: f.now.Unix() + 600,
		ServiceID: "service-a", BootstrapRevision: 1,
	})
	if err != nil {
		t.Fatal("issue invitation with the authenticated admin", err)
	}
	state, _ := f.claim(t, issued.(invitation.Issued))
	phoneThumb, err := identity.PublicJWK(&f.phone.PublicKey).Thumbprint()
	if err != nil {
		t.Fatal(err)
	}
	phoneToken := idp.signedToken(t, config.Issuer, config.Audience, config.ClientID, grant.Subject, phoneThumb, "openid", f.now)
	if principal, err := publisher.Verifier.Verify(ctx, phoneToken, f.now); err != nil ||
		principal.Thumbprint != phoneThumb || enrollment.Owner(principal.Issuer, principal.Subject) != f.owner {
		t.Fatal("expected a valid device JWT before the outage", err)
	}
	if _, err = f.adminCallWithToken(t, access, "invite.approve", invitation.Approval{
		ID: state.ID, Version: state.Version, Thumbprint: phoneThumb, PairCode: state.PairCode,
	}); err != nil {
		t.Fatal("approve the original phone key", err)
	}
	idp.unavailable.Store(true)
	var pending bool
	if err = fixtureOwner.QueryRowContext(ctx, `SELECT approval_receipt IS NOT NULL AND device IS NULL
		FROM managed_invitations WHERE id=$1`, state.ID).Scan(&pending); err != nil || !pending {
		t.Fatal("expected an approved invitation before device creation", err)
	}
	before := invitationAuthoritySnapshot(t, 0, 0)
	// Restart only the enrollment API. Its first real discovery reaches the
	// unavailable issuer before either publication step has run.
	device, chat, err := config.APIProviders(ctx, transport, true)
	if err != nil || device == nil || chat != nil || idp.unavailableRequests.Load() != 1 {
		t.Fatal("cold enrollment API did not encounter the issuer outage", err)
	}
	api := f.invitationAPIWithVerifier(t, store, device)
	// This other realm shares the signing key and kid. It must not validate
	// the receipts or change the pending invitation during the outage.
	if _, err = f.signer.Ready(ctx, state.ID, foreign, f.now); !errors.Is(err, invitation.ErrDenied) ||
		invitationAuthoritySnapshot(t, 0, 0) != before {
		t.Fatal("foreign issuer accepted the approval or changed its authority", err)
	}
	if err = bridge.Prepare(ctx, f.now); err != nil {
		t.Fatal("prepare the authenticated invitation during the outage", err)
	}
	invitationAuthoritySnapshot(t, 1, 0)
	if err = publisher.RunOnce(ctx, f.now); err != nil {
		t.Fatal("publish the approved configuration during the outage", err)
	}
	published := invitationAuthoritySnapshot(t, 1, 0)
	value := f.checkPublishedInvitationDuringIdPOutage(t, api, state, published, phoneToken, &idp.unavailableRequests, true)
	if value.Operation != "configure" || value.EngineConfigB64 != grant.Template.EngineConfigB64 ||
		value.ContentHash != grant.Template.ContentHash {
		t.Fatal("the bound policy did not deliver the assigned configuration")
	}
}

func checkApprovedInvitationDuringIdPOutage(t *testing.T, coldStart bool) {
	t.Helper()
	f := newFixture(t)
	bridge, _, store := f.bridge(t)
	state := f.approved(t)
	if err := bridge.Prepare(t.Context(), f.now); err != nil {
		t.Fatal(err)
	}
	publisher := enrollment.Publisher{Store: bridge.Identity, Verifier: f.v, Grants: bridge.Grants, Key: f.key,
		KeyID: "fixture-root", Origin: "https://api.example.invalid", InvitationApproval: bridge}
	if err := publisher.RunOnce(t.Context(), f.now); err != nil {
		t.Fatal(err)
	}
	// Only an already approved, published device survives the outage.
	before := invitationAuthoritySnapshot(t, 1, 0)
	const realm = "/realms/device"
	const discovery = realm + "/.well-known/openid-configuration"
	var lookups atomic.Int32
	identityProvider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.Method != http.MethodGet || r.RequestURI != discovery {
			t.Error("unexpected issuer request")
			http.NotFound(w, r)
			return
		}
		lookups.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer identityProvider.Close()
	idpClient := identityProvider.Client()
	idpClient.Timeout = 5 * time.Second
	var verifier enrollment.Verifier
	if coldStart {
		// The real API verifier starts without cached keys. Discovery fails
		// before the first API request and Verify must honor its backoff.
		config := enrollment.Config{Issuer: identityProvider.URL + realm, Audience: "syn443-api", ClientID: "syn443-android"}
		provider, chat, err := config.APIProviders(t.Context(), idpClient.Transport, true)
		if err != nil || provider == nil || chat != nil || lookups.Load() != 1 {
			t.Fatal("invitation verifier did not start after discovery returned 503", err, lookups.Load())
		}
		verifier = provider
	} else {
		// Exercise a 503 during ordinary enrollment on an already running API.
		verifier = unavailableInvitationVerifier{client: idpClient, url: identityProvider.URL + discovery}
	}
	api := f.invitationAPIWithVerifier(t, store, verifier)
	f.checkPublishedInvitationDuringIdPOutage(t, api, state, before, token, &lookups, coldStart)
}

func (f *fixture) checkPublishedInvitationDuringIdPOutage(t *testing.T, api *enrollment.API, state invitation.ClaimState,
	before, oidcToken string, lookups *atomic.Int32, coldStart bool) policy.Payload {
	t.Helper()
	server := httptest.NewTLSServer(api)
	defer server.Close()
	client := server.Client()
	client.Timeout = 12 * time.Second
	call := func(method, path, access, nonce string, input []byte) (int, string, []byte) {
		t.Helper()
		request, err := http.NewRequestWithContext(t.Context(), method, server.URL+path, bytes.NewReader(input))
		if err != nil {
			t.Fatal(err)
		}
		if len(input) > 0 {
			request.Header.Set("Content-Type", "application/json")
		}
		if access != "" {
			request.Header.Set("Authorization", "DPoP "+access)
		}
		request.Header.Set("DPoP", signedMethod(t, f.phone, method, api.Origin+path, access, nonce, input, f.now))
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("enrollment API did not remain available")
		}
		defer response.Body.Close()
		body, err := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
		if err != nil || len(body) > 1<<20 {
			t.Fatal("could not read a bounded enrollment response")
		}
		return response.StatusCode, response.Header.Get("Content-Type"), body
	}
	if !coldStart && lookups.Load() != 0 {
		t.Fatal("issuer requested before ordinary enrollment")
	}
	if got, _, _ := call(http.MethodPost, "/v1/devices/enroll", oidcToken, "", []byte(`{}`)); got != http.StatusUnauthorized || lookups.Load() != 1 {
		t.Fatal("ordinary enrollment did not exercise the unavailable IdP", got, lookups.Load())
	}
	if invitationAuthoritySnapshot(t, 1, 0) != before {
		t.Fatal("failed OIDC enrollment changed the approved invitation or device")
	}
	id, _ := random()
	finish, _ := json.Marshal(invitation.DeviceRequest{ID: state.ID, RequestID: id})
	code, _, body := call(http.MethodPost, "/v1/invitations/complete", "", state.Nonce, finish)
	var completed invitation.Completion
	if code != http.StatusOK || json.Unmarshal(body, &completed) != nil || completed.Session.DeviceID == "" {
		t.Fatal("approved invitation did not complete during the IdP outage", code)
	}
	session := completed.Session
	code, format, signedPolicy := call(http.MethodGet, "/v1/device/policy", session.AccessToken, session.Nonce, nil)
	if code != http.StatusOK || format != "application/jose" || lookups.Load() != 1 {
		t.Fatal("signed policy did not remain available independently of the IdP", code, lookups.Load())
	}
	thumb, _ := identity.PublicJWK(&f.phone.PublicKey).Thumbprint()
	roots := map[string]*ecdsa.PublicKey{"fixture-root": &f.key.PublicKey}
	value, err := policy.VerifyBound(string(signedPolicy), roots, session.DeviceID, thumb, f.now.Add(3*time.Second))
	if err != nil || value.Revision != 1 {
		t.Fatal("the returned policy did not verify for the original device key")
	}
	invitationAuthoritySnapshot(t, 1, 1)
	return value
}

func TestSQLPublisherRechecksRevocationAndFailureBackoff(t *testing.T) {
	f := newFixture(t)
	bridge, _, _ := f.bridge(t)
	ctx := context.Background()
	state := f.approved(t)
	// A missing grant is recorded without blocking the next scheduler cycle.
	saved := bridge.Grants
	bridge.Grants = nil
	if e := bridge.Prepare(ctx, f.now); e != nil {
		t.Fatal(e)
	}
	pending, e := f.signer.Pending(ctx, f.now)
	if e != nil || len(pending) != 0 {
		t.Fatal("failed item starved queue", e)
	}
	bridge.Grants = saved
	if e = bridge.Prepare(ctx, f.now.Add(31*time.Second)); e != nil {
		t.Fatal(e)
	}
	publication, e := f.signer.Ready(ctx, state.ID, f.verification(), f.now)
	if e != nil || publication.Device == "" {
		t.Fatal("prepared invitation receipt", e)
	}
	input := enrollment.ApprovalInput{Device: publication.Device, Owner: publication.Owner, Thumbprint: publication.Thumbprint, GrantHash: publication.GrantHash, InvitationID: publication.ID, Request: publication.Enrollment}
	fence, e := bridge.Verify(ctx, input, f.now)
	if e != nil || fence == nil {
		t.Fatal(e)
	}
	changed := input
	changed.Request = []byte(`{}`)
	if _, e = bridge.Verify(ctx, changed, f.now); e == nil {
		t.Fatal("modified enrollment reached signer")
	}
	if _, e = f.adminCall(t, "invite.revoke", invitation.Mutation{ID: state.ID, Version: publication.Version}); e != nil {
		t.Fatal(e)
	}
	tx, e := fixtureSigner.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	if e = fence.Lock(ctx, tx, f.now); !errors.Is(e, invitation.ErrConflict) {
		t.Fatal("late revoke reached publication", e)
	}
}
func TestSQLPublisherUnconfiguredAndDeviceHTTPBounds(t *testing.T) {
	ctx := context.Background()
	if e := (&Invitations{}).Prepare(ctx, time.Now()); !errors.Is(e, invitation.ErrUnavailable) {
		t.Fatal(e)
	}
	if _, e := (&Invitations{}).Verify(ctx, enrollment.ApprovalInput{}, time.Now()); !errors.Is(e, identity.ErrInvalid) {
		t.Fatal(e)
	}
	f := newFixture(t)
	_, _, store := f.bridge(t)
	state := f.approved(t)
	api, e := enrollment.NewAPI(store, f.v, "https://api.example.invalid", map[string]*ecdsa.PublicKey{"fixture": &f.key.PublicKey}, false)
	if e != nil {
		t.Fatal(e)
	}
	api.Clock = func() time.Time { return f.now }
	api.Invitations = &invitation.DeviceService{Store: f.device, Identity: store, Origin: "https://api.example.invalid", ServiceID: "service-a"}
	// Initial time is public, bounded and service-bound; no code/key/token is sent.
	for _, item := range []struct {
		method, body, origin string
		expected             int
	}{{"GET", "", "", 200}, {"GET", "x", "", 401}, {"GET", "", "https://evil.example.invalid", 401}, {"POST", "", "", 404}} {
		r := httptest.NewRequest(item.method, "https://api.example.invalid/v1/invitations/time", strings.NewReader(item.body))
		r.RemoteAddr = "127.0.0.1:12345"
		if item.origin != "" {
			r.Header.Set("Origin", item.origin)
		}
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		if w.Code != item.expected {
			t.Fatal("time service boundary", w.Code)
		}
		if w.Code == 200 && (!bytes.Contains(w.Body.Bytes(), []byte(`"serviceId":"service-a"`)) || w.Header().Get("Date") == "" || bytes.Contains(w.Body.Bytes(), []byte("Token"))) {
			t.Fatal("public time leaked authority")
		}
	}
	for _, item := range []struct{ method, path, body, origin, auth string }{
		{"POST", "/v1/invitations/status", `{}`, "https://evil.example.invalid", ""},
		{"POST", "/v1/invitations/status", strings.Repeat("x", 8193), "", ""},
		{"POST", "/v1/invitations/status", `{}`, "", "DPoP unwanted"},
		{"GET", "/v1/invitations/status", ``, "", ""},
		{"POST", "/v1/invitations/status?code=untrusted", `{}`, "", ""},
	} {
		r := httptest.NewRequest(item.method, "https://api.example.invalid"+item.path, strings.NewReader(item.body))
		r.RemoteAddr = "127.0.0.1:12345"
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("DPoP", "invalid")
		if item.origin != "" {
			r.Header.Set("Origin", item.origin)
		}
		if item.auth != "" {
			r.Header.Set("Authorization", item.auth)
		}
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		if w.Code < 400 {
			t.Fatal("invalid invitation HTTP accepted", w.Code)
		}
	}
	_ = state
}

func TestSQLUnsupportedCapabilitiesAndQuotaFailWithoutPartialDevice(t *testing.T) {
	f := newFixture(t)
	bridge, g, _ := f.bridge(t)
	ctx := context.Background()
	g.Template.RequiredCapabilities = append(g.Template.RequiredCapabilities, "netbird.direct")
	if e := enrollment.Authorize(ctx, fixtureOwner, g, f.now); e != nil {
		t.Fatal(e)
	}
	f.grant = g.Hash()
	bridge.Grants[f.owner] = g
	state := f.approved(t)
	if e := bridge.Prepare(ctx, f.now); e != nil {
		t.Fatal(e)
	}
	var code string
	var count int
	if e := fixtureOwner.QueryRow(`SELECT publication_error FROM managed_invitations WHERE id=$1`, state.ID).Scan(&code); e != nil || code != "unsupported_capabilities" {
		t.Fatal("unsupported capabilities not isolated", e)
	}
	if e := fixtureOwner.QueryRow(`SELECT count(*) FROM identity_devices`).Scan(&count); e != nil || count != 0 {
		t.Fatal("unsupported device inserted", e)
	}
	publication, e := f.signer.Ready(ctx, state.ID, f.verification(), f.now)
	if e != nil {
		t.Fatal(e)
	}
	// Exercise the final quota guard, independently of the earlier reservation.
	for n := 0; n < 2; n++ {
		device, _ := random()
		jkt, _ := random()
		if _, e = fixtureOwner.Exec(`INSERT INTO identity_devices(id,owner,jkt,request_body,receipt) VALUES($1,$2,$3,$4,$5)`, device, f.owner, jkt, []byte(`{}`), []byte("synthetic-receipt")); e != nil {
			t.Fatal(e)
		}
	}
	if e = bridge.createDevice(ctx, publication, g, f.now); !errors.Is(e, invitation.ErrDenied) {
		t.Fatal("final quota ignored", e)
	}
	if e = fixtureOwner.QueryRow(`SELECT count(*) FROM identity_devices`).Scan(&count); e != nil || count != 2 {
		t.Fatal("failed transaction leaked device", e)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if e = bridge.Prepare(cancelled, f.now); e == nil {
		t.Fatal("cancelled worker acknowledged work")
	}
}

func TestSQLExistingKeyCannotBeReassignedByInvitation(t *testing.T) {
	f := newFixture(t)
	bridge, g, _ := f.bridge(t)
	ctx := context.Background()
	state := f.approved(t)
	p, e := f.signer.Ready(ctx, state.ID, f.verification(), f.now)
	if e != nil {
		t.Fatal(e)
	}
	device, _ := random()
	if _, e = fixtureOwner.Exec(`INSERT INTO identity_devices(id,owner,jkt,request_body,receipt) VALUES($1,$2,$3,$4,$5)`, device, f.owner, p.Thumbprint, []byte(`{}`), []byte("synthetic-existing-identity")); e != nil {
		t.Fatal(e)
	}
	if e = bridge.createDevice(ctx, p, g, f.now); !errors.Is(e, invitation.ErrDenied) {
		t.Fatal("invitation reassigned an existing key", e)
	}
	var stored string
	if e = fixtureOwner.QueryRow(`SELECT id FROM identity_devices WHERE jkt=$1`, p.Thumbprint).Scan(&stored); e != nil || stored != device {
		t.Fatal("preexisting key changed", e)
	}
	p.Owner = identity.Hash([]byte("foreign-owner"))
	if e = bridge.createDevice(ctx, p, g, f.now); !errors.Is(e, invitation.ErrDenied) {
		t.Fatal("foreign owner accepted", e)
	}
}
