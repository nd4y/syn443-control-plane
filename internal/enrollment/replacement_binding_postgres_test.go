//go:build postgres

package enrollment

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

type replacementFixture struct {
	capabilityFixture
	pin           *PreviousDevice
	former, login string
}

func newReplacementFixture(t *testing.T) replacementFixture {
	t.Helper()
	f := newFixture(t, 1)
	k := key(t)
	session, original, _ := f.register(t, k)
	publisher := f.publisher()
	if err := publisher.RunOnce(context.Background(), f.now); err != nil {
		t.Fatal(err)
	}
	former := pinPriorBinding(t, f, k, session.DeviceID, f.grant.Until-f.now.Unix())
	pin := f.store.PreviousDevice
	pin.PrimaryIssuer = "https://id.example.invalid/realms/current"
	pin.PrimarySubject = "synthetic-replacement"
	f.worker.PreviousDevice = pin
	login := random()
	f.v.mu.Lock()
	p := f.v.principals[former]
	p.Issuer, p.Subject = pin.PrimaryIssuer, pin.PrimarySubject
	f.v.principals[login] = p
	f.v.mu.Unlock()
	return replacementFixture{capabilityFixture{f, k, session, original, publisher}, pin, former, login}
}

func (c replacementFixture) primaryGrant() Grant {
	g := c.f.grant
	g.Issuer, g.Subject = c.pin.PrimaryIssuer, c.pin.PrimarySubject
	return g
}

func (c replacementFixture) addWebRole(t *testing.T, subject string) string {
	t.Helper()
	web := Owner(c.pin.PrimaryIssuer, subject)
	if _, err := fixtureOwner.Exec(`INSERT INTO identity_accounts(owner,issuer,subject,enabled,device_limit,valid_until,grant_hash)
		VALUES($1,$2,$3,true,0,$4,$5)`, web, c.pin.PrimaryIssuer, subject, c.pin.Until, random()); err != nil {
		t.Fatal(err)
	}
	if _, err := fixtureOwner.Exec(`INSERT INTO chat_admins(owner,enabled) VALUES($1,true)`, web); err != nil {
		t.Fatal(err)
	}
	return web
}

func (c replacementFixture) newBody(t *testing.T) []byte {
	t.Helper()
	var request Request
	if err := json.Unmarshal(c.original, &request); err != nil {
		t.Fatal(err)
	}
	request.RequestID = random()
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestReplacementBindingOnlyResumesApprovedDevice(t *testing.T) {
	c := newReplacementFixture(t)
	owner := Owner(c.pin.Issuer, c.pin.Subject)
	// A separate web operator in the primary realm remains untouched.
	web := c.addWebRole(t, "unrelated-web-operator")
	path := "/v1/devices/enroll"
	raw := c.newBody(t)
	r := c.f.call(t, c.key, "POST", path, c.login, "", raw)
	expect(t, r, 401)
	nonce := r.Header().Get("DPoP-Nonce")
	// A former body's reply must not cross the login boundary.
	expect(t, c.f.call(t, c.key, "POST", path, c.login, nonce, c.original), 409)
	next := refreshBoundarySession(t, c.f.call(t, c.key, "POST", path, c.login, nonce, raw))
	if next.DeviceID != c.pin.DeviceID || next.AccessToken == c.session.AccessToken || next.RefreshUntilMs != c.pin.Until*1000 {
		t.Fatal("replacement did not preserve the approved device and deadline")
	}
	if got := refreshBoundarySession(t, c.f.call(t, c.key, "POST", path, c.login, nonce, raw)); got != next {
		t.Fatal("replacement replay created a second session")
	}
	expect(t, c.f.call(t, c.key, "POST", path, c.former, nonce, raw), 403)
	if err := c.publisher.publish(context.Background(), c.pin.DeviceID, c.f.now); err != nil {
		t.Fatal("existing grant did not renew policy", err)
	}
	published := c.f.call(t, c.key, "GET", "/v1/device/policy", next.AccessToken, next.Nonce, nil)
	expect(t, published, 200)
	payload, err := policy.VerifyBound(published.Body.String(), c.f.api.Roots, c.pin.DeviceID, c.pin.Thumbprint, c.f.now)
	if err != nil || payload.Revision != 2 || payload.OfflineUntilMs > c.pin.Until*1000 {
		t.Fatal("renewed policy was not signed for the original key and bounded window", err)
	}
	var unchanged bool
	if err := fixtureOwner.QueryRow(`SELECT
		(SELECT count(*) FROM identity_devices)=1 AND (SELECT count(*) FROM identity_accounts)=2
		AND EXISTS(SELECT 1 FROM identity_devices WHERE id=$1 AND owner=$2 AND jkt=$3 AND request_body=$4
			AND approved AND active AND revision=2 AND publication_grant_hash=$5)
		AND EXISTS(SELECT 1 FROM identity_accounts WHERE owner=$2 AND device_limit=1 AND grant_hash=$5)
		AND EXISTS(SELECT 1 FROM identity_accounts WHERE owner=$6 AND device_limit=0)
		AND EXISTS(SELECT 1 FROM chat_admins WHERE owner=$6 AND enabled)
		AND NOT EXISTS(SELECT 1 FROM chat_admins WHERE owner=$2)`,
		c.pin.DeviceID, owner, c.pin.Thumbprint, c.original, c.f.grant.Hash(), web).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("registration, publication grant or administrator authority changed", err)
	}
}

func TestReplacementBindingDeniesOverlapBeforeNonceAndSessionReceipt(t *testing.T) {
	for _, scenario := range []string{"old-login", "different-subject", "different-key", "expired-token", "wrong-scope",
		"deadline", "wrong-device", "revoked", "limit", "competing-grant", "web-operator", "chat-admin", "disabled-role"} {
		t.Run(scenario, func(t *testing.T) {
			c := newReplacementFixture(t)
			f, k, login, raw := c.f, c.key, c.login, c.original
			var err error
			switch scenario {
			case "old-login":
				login = c.former
			case "different-subject", "different-key", "expired-token", "wrong-scope":
				f.v.mu.Lock()
				p := f.v.principals[login]
				switch scenario {
				case "different-subject":
					p.Subject = "different-user"
				case "different-key":
					k = key(t)
					jwk := identity.PublicJWK(&k.PublicKey)
					p.Thumbprint, _ = jwk.Thumbprint()
					raw, _ = json.Marshal(Request{random(), jwk, []string{"engine-config.v1", "tun.lease.v1", "policy.keybound.v2"}})
				case "expired-token":
					p.Expires = f.now.Unix()
				case "wrong-scope":
					p.Scope = "syn443.control"
				}
				f.v.principals[login] = p
				f.v.mu.Unlock()
			case "deadline":
				c.pin.Until = f.now.Unix()
			case "wrong-device":
				c.pin.DeviceID = random()
			case "revoked":
				_, err = fixtureOwner.Exec(`UPDATE identity_devices SET active=false WHERE id=$1`, c.pin.DeviceID)
			case "limit":
				_, err = fixtureOwner.Exec(`UPDATE identity_accounts SET device_limit=2`)
			case "competing-grant":
				err = Authorize(context.Background(), fixtureOwner, c.primaryGrant(), f.now)
			case "web-operator":
				c.addWebRole(t, c.pin.PrimarySubject)
			case "chat-admin", "disabled-role":
				_, err = fixtureOwner.Exec(`INSERT INTO chat_admins(owner,enabled) VALUES($1,$2)`, Owner(c.pin.Issuer, c.pin.Subject), scenario == "chat-admin")
			}
			if err != nil {
				t.Fatal(err)
			}
			var nonce string
			if err = fixtureOwner.QueryRow(`SELECT nonce FROM identity_challenges`).Scan(&nonce); err != nil {
				t.Fatal(err)
			}
			for _, challenge := range []string{"", nonce} {
				r := f.call(t, k, "POST", "/v1/devices/enroll", login, challenge, raw)
				expect(t, r, 403)
				if r.Header().Get("DPoP-Nonce") != "" {
					t.Fatal("denied identity obtained a challenge")
				}
				expect(t, f.call(t, k, "GET", "/v1/devices/capabilities", login, challenge, nil), 403)
			}
			var intact bool
			if err = fixtureOwner.QueryRow(`SELECT (SELECT count(*) FROM identity_sessions)=1 AND
				(SELECT count(*) FROM identity_devices)=1 AND (SELECT count(*) FROM identity_requests)=1
				AND (SELECT count(*) FROM identity_challenges WHERE nonce=$1)=1`, nonce).Scan(&intact); err != nil || !intact {
				t.Fatal("denial changed binding, session or challenge", err)
			}
			switch scenario {
			case "limit", "competing-grant", "web-operator", "chat-admin", "disabled-role":
				expect(t, f.call(t, c.key, "GET", "/v1/device/policy", c.session.AccessToken, c.session.Nonce, nil), 403)
			}
		})
	}
}

func TestReplacementBindingRejectsPrimaryGrantCleanupAndInvitation(t *testing.T) {
	c := newReplacementFixture(t)
	config := Config{Issuer: c.pin.PrimaryIssuer, PreviousDevice: c.pin}
	primary := c.primaryGrant()
	owner := Owner(primary.Issuer, primary.Subject)
	if !config.MatchesDeviceGrant(c.f.grant) || config.MatchesDeviceGrant(primary) ||
		c.pin.allowedPublication(primary, owner, random(), random(), true, c.f.now) {
		t.Fatal("replacement login obtained independent primary device authority")
	}
	if _, _, err := c.f.store.InvitedSession(context.Background(), nil, owner, random(), random(), random(), random(), c.f.now); !errors.Is(err, ErrDenied) {
		t.Fatal("reserved owner allowed invitation", err)
	}
	cleanup, _ := json.Marshal(Cleanup{RequestID: random(), Thumbprints: []string{c.pin.Thumbprint}})
	expect(t, c.f.call(t, c.key, "POST", "/v1/identity/devices/revoke", c.login, "", cleanup), 403)
	// Unrelated users still enroll under the primary issuer and their own grant.
	primary.Subject = "another-primary-user"
	if !config.MatchesDeviceGrant(primary) {
		t.Fatal("unrelated grant rejected")
	}
	if err := Authorize(context.Background(), fixtureOwner, primary, c.f.now); err != nil {
		t.Fatal(err)
	}
	c.f.grant = primary
	other, _, _ := c.f.register(t, key(t))
	if other.DeviceID == c.pin.DeviceID {
		t.Fatal("unrelated user was mapped to the pinned device")
	}
}

func TestReplacementBindingCapabilityApprovalRechecksIdentityAndGrant(t *testing.T) {
	for _, scenario := range []string{"valid", "old-login", "different-subject", "wrong-scope", "competing-grant", "web-operator", "limit"} {
		t.Run(scenario, func(t *testing.T) {
			c := newReplacementFixture(t)
			f, k := c.f, c.key
			path := "/v1/devices/capabilities"
			raw := capabilityBody(t, "replacement login", c.snapshot(t), "overlay.credentials.v1")
			f.v.mu.Lock()
			p := f.v.principals[c.login]
			p.Expires = f.now.Unix() + 60
			f.v.principals[c.login] = p
			f.v.mu.Unlock()
			r := f.call(t, k, "GET", path, c.login, "", nil)
			expect(t, r, 401)
			expect(t, f.call(t, k, "POST", path, c.login, r.Header().Get("DPoP-Nonce"), raw), 200)
			w := capabilityQueuedWork(t, c.capabilityFixture)
			if w.owner != Owner(c.pin.Issuer, c.pin.Subject) || w.grant != f.grant.Hash() || w.deadline != p.Expires*1000 {
				t.Fatal("queued work lost its identity, grant or token deadline")
			}
			switch scenario {
			case "old-login":
				p.Issuer, p.Subject = c.pin.Issuer, c.pin.Subject
			case "different-subject":
				p.Subject = "other-account"
			case "wrong-scope":
				p.Scope = "syn443.control"
			case "competing-grant":
				if err := Authorize(context.Background(), fixtureOwner, c.primaryGrant(), f.now); err != nil {
					t.Fatal(err)
				}
			case "web-operator":
				c.addWebRole(t, c.pin.PrimarySubject)
			case "limit":
				if _, err := fixtureOwner.Exec(`UPDATE identity_accounts SET device_limit=2`); err != nil {
					t.Fatal(err)
				}
			}
			f.v.mu.Lock()
			f.v.principals[c.login] = p
			f.v.mu.Unlock()
			err := c.publisher.ApproveCapabilitiesOnce(context.Background(), f.now)
			if scenario == "valid" {
				if err != nil || c.snapshot(t).Version != 1 {
					t.Fatal("verified replacement capability not approved", err)
				}
				return
			}
			if !errors.Is(err, ErrDenied) {
				t.Fatal("invalid transition authorized at publication", err)
			}
			c.assertNoHead(t)
			if scenario == "competing-grant" || scenario == "web-operator" || scenario == "limit" {
				if err := c.publisher.publish(context.Background(), c.pin.DeviceID, f.now); !errors.Is(err, ErrDenied) {
					t.Fatal("policy publication did not repeat the account checks", err)
				}
			}
		})
	}
}
