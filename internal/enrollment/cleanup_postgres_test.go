//go:build postgres

package enrollment

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestFreshIdentityCanRevokeLostOutcomeWithoutOldPrivateKey(t *testing.T) {
	f := newFixture(t, 1)
	old := key(t)
	session, _, _ := f.register(t, old)
	oldThumb, _ := identity.PublicJWK(&old.PublicKey).Thumbprint()
	fresh := key(t)
	token := f.token(fresh)
	body, _ := json.Marshal(Cleanup{random(), []string{oldThumb}})
	path := "/v1/identity/devices/revoke"
	r := f.call(t, fresh, "POST", path, token, "", body)
	expect(t, r, 401)
	nonce := r.Header().Get("DPoP-Nonce")
	if nonce == "" {
		t.Fatal("fresh identity nonce")
	}
	proof := signed(t, fresh, "POST", f.origin+path, token, nonce, body, f.now)
	expect(t, f.rawCall("POST", path, token, proof, body), 204)
	expect(t, f.call(t, fresh, "POST", path, token, nonce, body), 204)
	expect(t, f.rawCall("POST", path, token, proof, body), 401)
	expect(t, f.call(t, old, "GET", "/v1/device/policy", session.AccessToken, session.Nonce, nil), 403)
	var request Cleanup
	json.Unmarshal(body, &request)
	request.Thumbprints = []string{random()}
	changed, _ := json.Marshal(request)
	expect(t, f.call(t, fresh, "POST", path, token, nonce, changed), 409)
	newSession, _, _ := f.register(t, fresh)
	if newSession.DeviceID == session.DeviceID {
		t.Fatal("revoked registration revived")
	}
}

func TestFreshEnrollmentRejectsRevokedAndForeignDeviceIDs(t *testing.T) {
	f := newFixture(t, 1)
	primary := f.grant
	owner := Owner(primary.Issuer, primary.Subject)
	oldKey := key(t)
	old, _, _ := f.register(t, oldKey)
	oldThumb, _ := identity.PublicJWK(&oldKey.PublicKey).Thumbprint()

	f.grant.Subject = "other-synthetic-user"
	if err := Authorize(context.Background(), fixtureOwner, f.grant, f.now); err != nil {
		t.Fatal(err)
	}
	otherOwner := Owner(f.grant.Issuer, f.grant.Subject)
	otherKey := key(t)
	other, _, _ := f.register(t, otherKey)
	otherThumb, _ := identity.PublicJWK(&otherKey.PublicKey).Thumbprint()
	f.grant = primary

	// The previous private key is no longer available. Revoke via a fresh
	// authenticated identity and keep its live challenge for enrollment.
	fresh := key(t)
	token := f.token(fresh)
	jwk := identity.PublicJWK(&fresh.PublicKey)
	thumb, _ := jwk.Thumbprint()
	revoke, _ := json.Marshal(Cleanup{random(), []string{oldThumb}})
	const cleanup = "/v1/identity/devices/revoke"
	challenge := f.call(t, fresh, "POST", cleanup, token, "", revoke)
	expect(t, challenge, 401)
	nonce := challenge.Header().Get("DPoP-Nonce")
	if nonce == "" {
		t.Fatal("missing identity challenge")
	}
	expect(t, f.call(t, fresh, "POST", cleanup, token, nonce, revoke), 204)

	requireBinding := func(session Session, account, fingerprint string, active bool) {
		t.Helper()
		var bound bool
		err := fixtureOwner.QueryRow(`SELECT EXISTS (
			SELECT 1 FROM identity_devices d JOIN identity_sessions s ON s.device=d.id
			WHERE d.id=$1 AND d.owner=$2 AND d.jkt=$3 AND d.active=$4 AND s.active=$4
			AND s.access_hash=$5 AND s.refresh_hash=$6)`, session.DeviceID, account, fingerprint, active,
			identity.Hash([]byte(session.AccessToken)), identity.Hash([]byte(session.RefreshToken))).Scan(&bound)
		if err != nil || !bound {
			t.Fatal("unexpected device or session binding", err)
		}
	}
	checkState := func(issued int) {
		t.Helper()
		requireBinding(old, owner, oldThumb, false)
		requireBinding(other, otherOwner, otherThumb, true)
		var devices, sessions, receipts int
		err := fixtureOwner.QueryRow(`SELECT (SELECT count(*) FROM identity_devices),
			(SELECT count(*) FROM identity_sessions),
			(SELECT count(*) FROM identity_requests WHERE kind='enroll' AND jkt=$1)`, thumb).
			Scan(&devices, &sessions, &receipts)
		if err != nil || devices != 2+issued || sessions != 2+issued || receipts != issued {
			t.Fatal("unexpected enrollment, session or receipt count", err)
		}
	}
	checkState(0)
	const path = "/v1/devices/enroll"
	request := Request{random(), jwk, []string{"engine-config.v1", "tun.lease.v1", "policy.keybound.v2"}}
	for _, id := range []string{old.DeviceID, other.DeviceID} {
		body, err := json.Marshal(struct {
			Request
			DeviceID string `json:"deviceId"`
		}{request, id})
		if err != nil {
			t.Fatal(err)
		}
		// Sign the full body including the unsolicited ID. An invalid signature
		// or stale challenge would not exercise the closed request schema.
		proof := signed(t, fresh, "POST", f.origin+path, token, nonce, body, f.now)
		verified, err := identity.VerifyProof(proof, identity.ProofContext{
			Method: "POST", URI: f.origin + path, Token: token, Nonce: nonce, BodyHash: identity.Hash(body), Now: f.now,
		})
		if err != nil || verified.Thumbprint != thumb {
			t.Fatal("unexpected enrollment proof")
		}
		response := f.rawCall("POST", path, token, proof, body)
		var refusal struct {
			Code string `json:"code"`
		}
		if response.Code != 401 || response.Header().Get("DPoP-Nonce") != "" ||
			identity.Decode(response.Body.Bytes(), &refusal, true) != nil || refusal.Code != "identity_invalid" {
			t.Fatal("unsolicited device ID did not receive the closed rejection")
		}
		checkState(0)
	}

	// The same request ID, key and challenge must work without the deviceId
	// field. A lost-reply retry must not mint a second device or session.
	clean, _ := json.Marshal(request)
	var issued Session
	for attempt := 0; attempt < 2; attempt++ {
		response := f.call(t, fresh, "POST", path, token, nonce, clean)
		var session Session
		if response.Code != 200 || identity.Decode(response.Body.Bytes(), &session, true) != nil ||
			!idPattern.MatchString(session.DeviceID) || session.DeviceID == old.DeviceID || session.DeviceID == other.DeviceID {
			t.Fatal("fresh enrollment did not return a new device")
		}
		if attempt == 0 {
			issued = session
		} else if session != issued {
			t.Fatal("enrollment retry changed the session")
		}
		checkState(1)
		requireBinding(session, owner, thumb, true)
	}
	expect(t, f.call(t, fresh, "GET", "/v1/device/policy", issued.AccessToken, issued.Nonce, nil), 202)
	expect(t, f.call(t, otherKey, "GET", "/v1/device/policy", other.AccessToken, other.Nonce, nil), 202)
}

func TestOwnerCleanupCannotRevokeAnotherUserAndWorksAfterAssignmentDenial(t *testing.T) {
	f := newFixture(t, 2)
	ownKey := key(t)
	own, _, _ := f.register(t, ownKey)
	ownThumb, _ := identity.PublicJWK(&ownKey.PublicKey).Thumbprint()
	previous := f.grant
	f.grant.Subject = "other-synthetic-user"
	if e := Authorize(context.Background(), fixtureOwner, f.grant, f.now); e != nil {
		t.Fatal(e)
	}
	foreignKey := key(t)
	foreign, _, _ := f.register(t, foreignKey)
	foreignThumb, _ := identity.PublicJWK(&foreignKey.PublicKey).Thumbprint()
	f.grant = previous
	if _, e := fixtureOwner.Exec(`UPDATE identity_accounts SET enabled=false WHERE owner=$1`, Owner(f.grant.Issuer, f.grant.Subject)); e != nil {
		t.Fatal(e)
	}
	fresh := key(t)
	token := f.token(fresh)
	body, _ := json.Marshal(Cleanup{random(), []string{ownThumb, foreignThumb, random()}})
	path := "/v1/identity/devices/revoke"
	r := f.call(t, fresh, "POST", path, token, "", body)
	expect(t, r, 401)
	nonce := r.Header().Get("DPoP-Nonce")
	expect(t, f.call(t, fresh, "POST", path, token, nonce, body), 204)
	expect(t, f.call(t, foreignKey, "GET", "/v1/device/policy", foreign.AccessToken, foreign.Nonce, nil), 202)
	expect(t, f.call(t, ownKey, "GET", "/v1/device/policy", own.AccessToken, own.Nonce, nil), 403)
	expect(t, f.call(t, foreignKey, "POST", path, token, nonce, body), 403)
	expect(t, f.call(t, fresh, "POST", path, own.AccessToken, nonce, body), 401)
	// It is a cleanup-only credential: a disabled account still cannot enroll or receive config.
	enroll, _ := json.Marshal(Request{random(), identity.PublicJWK(&fresh.PublicKey), []string{"engine-config.v1", "tun.lease.v1", "policy.keybound.v2"}})
	expect(t, f.call(t, fresh, "POST", "/v1/devices/enroll", token, nonce, enroll), 403)
}
func TestCleanupShapeAndChallengeAdmission(t *testing.T) {
	f := newFixture(t, 1)
	fresh := key(t)
	token := f.token(fresh)
	path := "/v1/identity/devices/revoke"
	for _, request := range []Cleanup{{"short", []string{random()}}, {random(), nil}, {random(), []string{"short"}}} {
		body, _ := json.Marshal(request)
		expect(t, f.call(t, fresh, "POST", path, token, "", body), 401)
	}
	duplicate := random()
	body, _ := json.Marshal(Cleanup{random(), []string{duplicate, duplicate}})
	expect(t, f.call(t, fresh, "POST", path, token, "", body), 401)
	tooMany := make([]string, 17)
	for i := range tooMany {
		tooMany[i] = random()
	}
	body, _ = json.Marshal(Cleanup{random(), tooMany})
	expect(t, f.call(t, fresh, "POST", path, token, "", body), 401)
	for i := 0; i < 32; i++ {
		k := key(t)
		bearer := f.token(k)
		body, _ = json.Marshal(Cleanup{random(), []string{random()}})
		expect(t, f.call(t, k, "POST", path, bearer, "", body), 401)
	}
	body, _ = json.Marshal(Cleanup{random(), []string{random()}})
	expect(t, f.call(t, fresh, "POST", path, token, "", body), 503)
	f.now = f.now.Add(181 * time.Second)
	f.api.Clock = func() time.Time { return f.now }
	expect(t, f.call(t, fresh, "POST", path, token, "", body), 401)
	var count int
	fixtureOwner.QueryRow(`SELECT count(*) FROM identity_challenges`).Scan(&count)
	if count != 1 {
		t.Fatal("expired challenges retained or admission unbounded")
	}
}
