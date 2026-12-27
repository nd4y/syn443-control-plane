//go:build postgres

package enrollment

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/telemetry"
)

// Start with an approved synthetic OIDC device. Only the fixture owner can
// change the grant. Login, publication and refresh use the restricted roles.
func permanentBindingFixture(t *testing.T) replacementFixture {
	t.Helper()
	c := newReplacementFixture(t)
	c.pin.Permanent = true
	c.pin.Until = PermanentDeviceUntil
	f := c.f
	previous := f.grant.Hash()
	f.grant.Until = PermanentDeviceUntil
	r, err := fixtureOwner.Exec(`UPDATE identity_accounts SET valid_until=$1,grant_hash=$2
		WHERE owner=$3 AND enabled AND device_limit=1 AND grant_hash=$4`,
		f.grant.Until, f.grant.Hash(), Owner(c.pin.Issuer, c.pin.Subject), previous)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := r.RowsAffected(); err != nil || n != 1 {
		t.Fatal("expected one existing device grant", err)
	}
	c.publisher = f.publisher()
	return c
}

func permanentLogin(t *testing.T, c replacementFixture) Session {
	t.Helper()
	f := c.f
	f.v.mu.Lock()
	p := f.v.principals[c.login]
	p.Expires = f.now.Unix() + 300
	token := random()
	f.v.principals[token] = p
	f.v.mu.Unlock()
	path := "/v1/devices/enroll"
	body := c.newBody(t)
	r := f.call(t, c.key, "POST", path, token, "", body)
	expect(t, r, 401)
	next := refreshBoundarySession(t, f.call(t, c.key, "POST", path, token, r.Header().Get("DPoP-Nonce"), body))
	if next.DeviceID != c.pin.DeviceID || next.AccessUntilMs != f.now.Add(10*time.Minute).UnixMilli() ||
		next.RefreshUntilMs != f.now.Add(24*time.Hour).UnixMilli() || next.Generation != 0 {
		t.Fatal("permanent device grant must preserve the identity and finite session deadlines")
	}
	return next
}

func TestPermanentBindingKeepsShortSessionsAndHonorsRevocation(t *testing.T) {
	c := permanentBindingFixture(t)
	f := c.f
	web := c.addWebRole(t, "independent-web-operator")
	s := permanentLogin(t, c)
	expect(t, f.call(t, c.key, "POST", "/v1/devices/enroll", c.former, "", c.newBody(t)), 403)
	f.now = f.now.Add(time.Hour)
	_, body := refreshBoundaryRequest(t)
	rotated := refreshBoundarySession(t, f.call(t, c.key, "POST", refreshBoundaryPath, s.RefreshToken, s.Nonce, body))
	requireRefreshBoundaryRotation(t, s, rotated, f.now.Add(10*time.Minute).UnixMilli())
	f.now = time.UnixMilli(s.RefreshUntilMs)
	_, body = refreshBoundaryRequest(t)
	expect(t, f.call(t, c.key, "POST", refreshBoundaryPath, rotated.RefreshToken, rotated.Nonce, body), 403)

	// A later login, past the old seven-day ceiling, still needs a fresh
	// primary token and the same approved key. Offline leases remain finite.
	f.now = f.now.Add(7 * 24 * time.Hour)
	next := permanentLogin(t, c)
	if err := c.publisher.publish(context.Background(), next.DeviceID, f.now); err != nil {
		t.Fatal(err)
	}
	resp := f.call(t, c.key, "GET", "/v1/device/policy", next.AccessToken, next.Nonce, nil)
	expect(t, resp, 200)
	payload, err := policy.VerifyBound(resp.Body.String(), f.api.Roots, next.DeviceID, c.pin.Thumbprint, f.now)
	if err != nil || payload.Revision != 2 || payload.RefreshAfterMs != f.now.Add(5*time.Minute).UnixMilli() ||
		payload.OfflineUntilMs != f.now.Add(time.Hour).UnixMilli() {
		t.Fatal("unexpected permanent binding policy lease", err)
	}
	_, revoke := refreshBoundaryRequest(t)
	expect(t, f.call(t, c.key, "POST", "/v1/device/revoke", next.AccessToken, next.Nonce, revoke), 204)
	expect(t, f.call(t, c.key, "POST", refreshBoundaryPath, next.RefreshToken, next.Nonce, body), 403)
	f.v.mu.Lock()
	primary := f.v.principals[c.login]
	primary.Expires = f.now.Unix() + 300
	f.v.principals[c.login] = primary
	f.v.mu.Unlock()
	expect(t, f.call(t, c.key, "POST", "/v1/devices/enroll", c.login, "", c.newBody(t)), 403)
	expect(t, f.call(t, c.key, "GET", "/v1/devices/capabilities", c.login, "", nil), 403)
	if err := c.publisher.publish(context.Background(), next.DeviceID, f.now); !errors.Is(err, ErrDenied) {
		t.Fatal("revoked binding published", err)
	}
	var intact bool
	if err := fixtureOwner.QueryRow(`SELECT
		(SELECT count(*) FROM identity_devices)=1 AND
		EXISTS (SELECT 1 FROM identity_devices WHERE id=$1 AND jkt=$2 AND owner=$3 AND NOT active)
		AND NOT EXISTS (SELECT 1 FROM identity_sessions WHERE device=$1 AND active)
		AND EXISTS (SELECT 1 FROM identity_accounts a JOIN chat_admins c USING(owner)
		    WHERE a.owner=$4 AND a.enabled AND a.device_limit=0 AND c.enabled)`,
		next.DeviceID, c.pin.Thumbprint, Owner(c.pin.Issuer, c.pin.Subject), web).Scan(&intact); err != nil || !intact {
		t.Fatal("revoke changed the binding, revived a session or affected the web role", err)
	}
}

func TestPermanentBindingRejectsLostOrMismatchedPin(t *testing.T) {
	for _, scenario := range []string{"missing", "foreign-owner", "no-replacement", "flag-off", "wrong-key", "wrong-device", "disabled", "mismatched-term", "issuer-row"} {
		t.Run(scenario, func(t *testing.T) {
			c := permanentBindingFixture(t)
			f := c.f
			session := permanentLogin(t, c)
			var err error
			switch scenario {
			case "missing":
				f.store.PreviousDevice = nil
			case "foreign-owner":
				c.pin.Subject = "another-account"
			case "no-replacement":
				c.pin.PrimaryIssuer, c.pin.PrimarySubject = "", ""
			case "flag-off":
				c.pin.Permanent = false
			case "wrong-key":
				c.pin.Thumbprint = random()
			case "wrong-device":
				c.pin.DeviceID = random()
			case "disabled":
				_, err = fixtureOwner.Exec(`UPDATE identity_accounts SET enabled=false`)
			case "mismatched-term":
				_, err = fixtureOwner.Exec(`UPDATE identity_accounts SET valid_until=$1`, f.now.Add(time.Hour).Unix())
			case "issuer-row":
				_, err = fixtureOwner.Exec(`UPDATE identity_accounts SET issuer=$1`, c.pin.PrimaryIssuer)
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, token := range []string{c.former, c.login} {
				expect(t, f.call(t, c.key, "POST", "/v1/devices/enroll", token, "", c.newBody(t)), 403)
				expect(t, f.call(t, c.key, "GET", "/v1/devices/capabilities", token, "", nil), 403)
			}
			_, body := refreshBoundaryRequest(t)
			expect(t, f.call(t, c.key, "POST", refreshBoundaryPath, session.RefreshToken, session.Nonce, body), 403)
			if scenario == "missing" {
				cleanup, _ := json.Marshal(Cleanup{RequestID: random(), Thumbprints: []string{c.pin.Thumbprint}})
				expect(t, f.call(t, c.key, "POST", "/v1/identity/devices/revoke", c.former, "", cleanup), 403)
				ctx := context.Background()
				tx, err := f.store.DB.BeginTx(ctx, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback()
				if _, _, err = f.store.InvitedSession(ctx, tx, Owner(c.pin.Issuer, c.pin.Subject), c.pin.Thumbprint, c.pin.DeviceID, random(), random(), f.now); !errors.Is(err, ErrDenied) {
					t.Fatal("unconfigured permanent binding reached invitation flow", err)
				}
			}
		})
	}
}

func TestPermanentBindingTelemetryStillRequiresAnActiveSession(t *testing.T) {
	c := permanentBindingFixture(t)
	f := c.f
	s := permanentLogin(t, c)
	embedded, err := OpenTelemetryStore(t.Context(), Config{Database: fixtureAPIDSN, EncryptionKey: base64.StdEncoding.EncodeToString(f.encryption), PreviousDevice: c.pin})
	if err != nil {
		t.Fatal(err)
	}
	defer embedded.DB.Close()
	standalone, err := OpenStandaloneIngest(t.Context(), fixtureIngestDSN, f.origin, false)
	if err != nil {
		t.Fatal(err)
	}
	defer standalone.Close()
	send := func(store *Store, status int) {
		t.Helper()
		f.api.TelemetryStore = store
		raw, err := json.Marshal(telemetry.Batch{SchemaVersion: 1, Session: random(), Build: 51, AlgorithmRevision: 1,
			Events: []telemetry.Event{{ID: random(), AtMS: f.now.UnixMilli(), ElapsedMS: 100, NetworkEpoch: 1, Kind: "vpn", Code: "online", Mode: "wifi"}}})
		if err != nil {
			t.Fatal(err)
		}
		expect(t, f.call(t, c.key, "POST", telemetryPath, s.AccessToken, s.Nonce, raw), status)
	}
	send(embedded, 200)
	send(standalone.store, 200)
	f.now = time.UnixMilli(s.AccessUntilMs)
	send(embedded, 403)
	send(standalone.store, 403)
	s = permanentLogin(t, c)
	send(standalone.store, 200)
	_, revoke := refreshBoundaryRequest(t)
	expect(t, f.call(t, c.key, "POST", "/v1/device/revoke", s.AccessToken, s.Nonce, revoke), 204)
	send(embedded, 403)
	send(standalone.store, 403)
}
