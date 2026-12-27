//go:build postgres

package enrollment

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func pinPriorBinding(t *testing.T, f *fixture, k *ecdsa.PrivateKey, device string, seconds int64) string {
	t.Helper()
	f.api.Clock = func() time.Time { return f.now }
	token := f.token(k)
	f.v.mu.Lock()
	p := f.v.principals[token]
	p.Scope = "syn443.enroll"
	p.Expires = f.now.Unix() + 300
	f.v.principals[token] = p
	f.v.mu.Unlock()
	f.store.PreviousDevice = &PreviousDevice{
		Issuer: p.Issuer, Subject: p.Subject, Thumbprint: p.Thumbprint,
		DeviceID: device, Until: f.now.Unix() + seconds,
	}
	return token
}

func TestPreviousBindingRequiresApprovedDeviceEvenBeforeEnrollmentReplay(t *testing.T) {
	for _, scenario := range []string{"pending", "revoked", "wrong-id", "expired", "wrong-scope", "expired-token", "wrong-subject", "wrong-key"} {
		t.Run(scenario, func(t *testing.T) {
			f := newFixture(t, 2)
			k := key(t)
			session, raw, _ := f.register(t, k)
			if scenario != "pending" {
				if err := f.publisher().RunOnce(context.Background(), f.now); err != nil {
					t.Fatal(err)
				}
			}
			token := pinPriorBinding(t, f, k, session.DeviceID, 60)
			old := f.store.PreviousDevice
			switch scenario {
			case "revoked":
				body, _ := json.Marshal(map[string]string{"requestId": random()})
				expect(t, f.call(t, k, "POST", "/v1/device/revoke", session.AccessToken, session.Nonce, body), 204)
			case "wrong-id":
				old.DeviceID = random()
			case "expired":
				f.now = time.Unix(old.Until, 0)
			case "wrong-scope", "expired-token":
				f.v.mu.Lock()
				p := f.v.principals[token]
				if scenario == "wrong-scope" {
					p.Scope = "syn443.control"
				} else {
					p.Expires = f.now.Unix()
				}
				f.v.principals[token] = p
				f.v.mu.Unlock()
			case "wrong-subject":
				old.Subject = "another-fixture-user"
			case "wrong-key":
				old.Thumbprint = random()
			}
			// A valid nonce and cached encrypted reply already exist.
			var nonce string
			if err := fixtureOwner.QueryRow(`SELECT nonce FROM identity_challenges`).Scan(&nonce); err != nil {
				t.Fatal(err)
			}
			expect(t, f.call(t, k, "POST", "/v1/devices/enroll", token, nonce, raw), 403)
			expect(t, f.call(t, k, "GET", "/v1/devices/capabilities", token, nonce, nil), 403)
			var count int
			if err := fixtureOwner.QueryRow(`SELECT count(*) FROM identity_sessions`).Scan(&count); err != nil || count != 1 {
				t.Fatal("denied authentication changed session count", err)
			}
		})
	}
}

func TestPreviousBindingMissingRowCannotRegisterOrTransferKey(t *testing.T) {
	f := newFixture(t, 1)
	k := key(t)
	oldToken := pinPriorBinding(t, f, k, random(), 60)
	raw, _ := json.Marshal(Request{random(), identity.PublicJWK(&k.PublicKey), []string{"engine-config.v1", "tun.lease.v1", "policy.keybound.v2"}})
	expect(t, f.call(t, k, "POST", "/v1/devices/enroll", oldToken, "", raw), 403)
	f.grant.Issuer = "https://id.example.invalid/realms/current"
	if err := Authorize(context.Background(), fixtureOwner, f.grant, f.now); err != nil {
		t.Fatal(err)
	}
	expect(t, f.call(t, k, "POST", "/v1/devices/enroll", f.token(k), "", raw), 403)
	var count int
	if err := fixtureOwner.QueryRow(`SELECT (SELECT count(*) FROM identity_challenges)+(SELECT count(*) FROM identity_devices)`).Scan(&count); err != nil || count != 0 {
		t.Fatal("missing row created registration or challenge", err)
	}
	// The same subject in the primary realm can use its own new key.
	fresh, _, _ := f.register(t, key(t))
	if fresh.DeviceID == f.store.PreviousDevice.DeviceID || fresh.RefreshUntilMs != f.grant.Until*1000 {
		t.Fatal("primary realm inherited a previous binding or deadline")
	}
}

func TestPreviousBindingBlocksAccountCleanupAndSiblingEnrollment(t *testing.T) {
	f := newFixture(t, 2)
	k, siblingKey := key(t), key(t)
	session, _, _ := f.register(t, k)
	sibling, raw, _ := f.register(t, siblingKey)
	if err := f.publisher().RunOnce(context.Background(), f.now); err != nil {
		t.Fatal(err)
	}
	token := pinPriorBinding(t, f, k, session.DeviceID, 60)
	thumb, _ := identity.PublicJWK(&siblingKey.PublicKey).Thumbprint()
	body, _ := json.Marshal(Cleanup{RequestID: random(), Thumbprints: []string{thumb}})
	expect(t, f.call(t, k, "POST", "/v1/identity/devices/revoke", token, "", body), 403)
	expect(t, f.call(t, k, "POST", "/v1/devices/enroll", token, "", raw), 403)
	var active bool
	if err := fixtureOwner.QueryRow(`SELECT d.active AND s.active FROM identity_devices d JOIN identity_sessions s ON d.id=s.device WHERE d.id=$1`, sibling.DeviceID).Scan(&active); err != nil || !active {
		t.Fatal("sibling binding was modified", err)
	}
}

func TestPreviousBindingReauthenticationBoundsOldAndFreshReceipts(t *testing.T) {
	c := newCapabilityFixture(t)
	f, k := c.f, c.key
	token := pinPriorBinding(t, f, k, c.session.DeviceID, 90)
	until := f.store.PreviousDevice.Until
	path := "/v1/devices/enroll"
	r := f.call(t, k, "POST", path, token, "", c.original)
	expect(t, r, 401)
	nonce := r.Header().Get("DPoP-Nonce")
	cached := refreshBoundarySession(t, f.call(t, k, "POST", path, token, nonce, c.original))
	if cached.AccessToken != c.session.AccessToken || cached.RefreshToken != c.session.RefreshToken ||
		cached.AccessUntilMs != until*1000 || cached.RefreshUntilMs != until*1000 {
		t.Fatal("pre-transition receipt escaped its binding or lifetime")
	}
	var request Request
	if err := json.Unmarshal(c.original, &request); err != nil {
		t.Fatal(err)
	}
	request.RequestID = random()
	raw, _ := json.Marshal(request)
	next := refreshBoundarySession(t, f.call(t, k, "POST", path, token, nonce, raw))
	if next.DeviceID != c.session.DeviceID || next.AccessToken == cached.AccessToken ||
		next.AccessUntilMs != until*1000 || next.RefreshUntilMs != until*1000 {
		t.Fatal("fresh login changed identity or exceeded window")
	}
	if replay := refreshBoundarySession(t, f.call(t, k, "POST", path, token, nonce, raw)); replay != next {
		t.Fatal("idempotent login rotated a second time")
	}
	var expiry int64
	if err := fixtureOwner.QueryRow(`SELECT expires FROM identity_requests WHERE request_id=$1`, request.RequestID).Scan(&expiry); err != nil || expiry != until {
		t.Fatal("enrollment receipt survived the transition", err)
	}
	f.now = time.Unix(until, 0)
	expect(t, f.call(t, k, "POST", path, token, nonce, raw), 403)
	expect(t, f.call(t, k, "GET", "/v1/device/policy", next.AccessToken, next.Nonce, nil), 403)
}

func TestPreviousBindingPreservesAndBoundsExistingFamily(t *testing.T) {
	for _, seconds := range []int64{90, 14400} {
		c := newCapabilityFixture(t)
		f, k := c.f, c.key
		pinPriorBinding(t, f, k, c.session.DeviceID, seconds)
		until := min(c.session.RefreshUntilMs, f.store.PreviousDevice.Until*1000)
		expect(t, f.call(t, k, "GET", "/v1/device/policy", c.session.AccessToken, c.session.Nonce, nil), 200)
		id, raw := refreshBoundaryRequest(t)
		next := refreshBoundarySession(t, f.call(t, k, "POST", refreshBoundaryPath, c.session.RefreshToken, c.session.Nonce, raw))
		if next.DeviceID != c.session.DeviceID || next.Generation != 1 || next.AccessUntilMs != min(until, f.now.Add(10*time.Minute).UnixMilli()) || next.RefreshUntilMs != until {
			t.Fatal("existing family did not retain the earlier deadline")
		}
		requireRefreshBoundaryStored(t, f, next, 2, 1)
		var expiry int64
		if err := fixtureOwner.QueryRow(`SELECT expires FROM identity_requests WHERE request_id=$1`, id).Scan(&expiry); err != nil || expiry != min(until/1000, f.now.Unix()+180) {
			t.Fatal("invalid refresh receipt expiry", err)
		}
		f.now = time.UnixMilli(until)
		expect(t, f.call(t, k, "POST", refreshBoundaryPath, next.RefreshToken, next.Nonce, raw), 403)
	}
}

func TestPreviousBindingCapsCapabilityWorkAtTransition(t *testing.T) {
	c := newCapabilityFixture(t)
	f, k := c.f, c.key
	token := pinPriorBinding(t, f, k, c.session.DeviceID, 60)
	path := "/v1/devices/capabilities"
	raw := capabilityBody(t, "previous device", c.snapshot(t), "overlay.credentials.v1")
	r := f.call(t, k, "GET", path, token, "", nil)
	expect(t, r, 401)
	nonce := r.Header().Get("DPoP-Nonce")
	expect(t, f.call(t, k, "POST", path, token, nonce, raw), 200)
	if capabilityQueuedWork(t, c).deadline != f.store.PreviousDevice.Until*1000 {
		t.Fatal("capability approval could outlive transition")
	}
	f.now = time.Unix(f.store.PreviousDevice.Until, 0)
	expect(t, f.call(t, k, "POST", path, token, nonce, raw), 403)
}
