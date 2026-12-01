//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

const runtimeReconnectOfferPath = "/v1/device/support-reconnect/offer"
const runtimeReconnectResultPath = "/v1/device/support-reconnect/result"

type reconnectRuntimeDeviceFixture struct {
	*statusRuntimeDeviceFixture
	config  reconnectConfigFixture
	command supportstatus.ReconnectCommand
	claims  supportstatus.ReconnectPermitClaims
	compact string
}

func newReconnectRuntimeDeviceFixture(t *testing.T, mode string) *reconnectRuntimeDeviceFixture {
	t.Helper()
	config := newReconnectConfigFixture(t)
	base := config.f
	for _, schema := range []string{SupportReconnectDeviceSchema, SupportReconnectDeviceRoles} {
		if _, err := fixtureOwner.Exec(schema); err != nil {
			t.Fatal("disposable restricted reconnect device migration", err)
		}
	}
	body, status := base.n.f.deviceCall(t, base.n.deviceStore, "/v1/invitations/complete", base.n.claim, identity.Hash([]byte("synthetic reconnect current session")))
	var completion invitation.Completion
	if status != http.StatusOK || json.Unmarshal(body, &completion) != nil || completion.Session.DeviceID != base.n.target.Device {
		t.Fatal("approved synthetic reconnect session unavailable", status)
	}
	api := base.n.f.invitationAPI(t, base.n.deviceStore)
	f := &reconnectRuntimeDeviceFixture{statusRuntimeDeviceFixture: &statusRuntimeDeviceFixture{statusRuntimeAdmissionFixture: base, api: api, session: completion.Session}, config: config}
	if err := api.InstallSupportReconnect(config.head); err != nil {
		t.Fatal(err)
	}
	configKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.config.publisher.Key = configKey
	f.config.publisher.Roots = map[string]*ecdsa.PublicKey{f.config.publisher.KeyID: &configKey.PublicKey}
	view := f.config.request(t)
	now := f.config.afterAdmission(view)
	if mode != "unapproved" {
		if err = f.config.publisher.runSupportReconnectApproval(t.Context(), now, f.config.head); err != nil {
			t.Fatal("real restricted CONFIG approval", err)
		}
	}
	var raw, approval []byte
	var actor string
	var incarnation, until int64
	if err = fixtureOwner.QueryRow(`SELECT c.command,c.requested_by,c.request_grant_incarnation,a.admission_until_ms FROM managed_support_reconnect_commands c
  JOIN managed_support_reconnect_admissions a ON a.command_id=c.id WHERE c.id=$1`, view.CommandID).Scan(&raw, &actor, &incarnation, &until); err != nil {
		t.Fatal(err)
	}
	f.command, err = supportstatus.DecodeReconnectCommand(raw)
	if err != nil {
		t.Fatal(err)
	}
	operator := supportstatus.ReconnectOperatorBinding{RequesterHash: actor, GrantIncarnation: incarnation, UntilMs: until}
	if mode == "unapproved" {
		forged, err := policy.IssueSupportReconnectApproval(f.command, operator, f.config.publisher.KeyID, configKey, now)
		if err != nil {
			t.Fatal(err)
		}
		approval = []byte(forged)
	} else if err = fixtureOwner.QueryRow(`SELECT approval FROM managed_support_reconnect_approvals WHERE command_id=$1`, view.CommandID).Scan(&approval); err != nil {
		t.Fatal(err)
	}
	live := supportstatus.ReconnectBinding{TargetDevice: f.command.TargetDevice, KeyThumbprint: f.command.KeyThumbprint, AuthorizationBinding: f.command.AuthorizationBinding,
		SecurityEpoch: f.command.SecurityEpoch, RevocationFloor: f.command.RevocationFloor, UntilMs: until}
	issueAt := now.Add(time.Second)
	f.compact, err = policy.IssueSupportReconnectPermit(f.command, string(approval), f.config.publisher.Roots, "fixture-root", base.n.f.key, live, operator, issueAt)
	if err != nil {
		t.Fatal("independent POLICY signature fixture", err)
	}
	f.claims, err = policy.VerifySupportReconnectPermit(f.compact, f.command, live, api.Roots, issueAt)
	if err != nil {
		t.Fatal(err)
	}
	// Only the independently signed first-permit persistence is owner-seeded.
	// Actual restricted Control, CONFIG, device HTTP/session/SQL paths run here;
	// the separate POLICY producer is deliberately not claimed by this fixture.
	if mode == "wrong-approval" {
		approval = []byte("synthetic different first approval")
	}
	if _, err = fixtureOwner.Exec(`INSERT INTO managed_support_reconnect_permits(command_id,approval,approval_hash,permit,permit_hash,issued_at_ms,expires_at_ms)
  VALUES($1,$2,$3,$4,$5,$6,$7)`, f.command.CommandID, approval, identity.Hash(approval), []byte(f.compact), identity.Hash([]byte(f.compact)), f.claims.IssuedAtMs, f.claims.ExpiresAtMs); err != nil {
		t.Fatal(err)
	}
	f.n.f.now = issueAt.Add(time.Second)
	return f
}
func (f *reconnectRuntimeDeviceFixture) result(t *testing.T, disposition supportstatus.ReconnectDisposition) []byte {
	t.Helper()
	hash, err := supportstatus.ReconnectRequestHash(f.command)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(supportstatus.ReconnectResult{SchemaVersion: 1, Action: supportstatus.ReconnectAction, CommandID: f.command.CommandID,
		RequestHash: hash, PermitHash: identity.Hash([]byte(f.compact)), Disposition: disposition})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func (f *reconnectRuntimeDeviceFixture) counts(t *testing.T, wantState string, results, deliver, accept, retry int) {
	t.Helper()
	var state string
	var r, d, a, e int
	if err := fixtureOwner.QueryRow(`SELECT c.state,(SELECT count(*) FROM managed_support_reconnect_results WHERE command_id=c.id),
  (SELECT count(*) FROM catalog_audit WHERE request_id=c.id AND action='support.reconnect.deliver'),
  (SELECT count(*) FROM catalog_audit WHERE request_id=c.id AND action='support.reconnect.result.accept'),
  (SELECT count(*) FROM catalog_audit WHERE request_id=c.id AND action='support.reconnect.result.retry')
  FROM managed_support_reconnect_commands c WHERE c.id=$1`, f.command.CommandID).Scan(&state, &r, &d, &a, &e); err != nil || state != wantState || r != results || d != deliver || a != accept || e != retry {
		t.Fatal("unexpected durable reconnect effect/audit", err)
	}
}

func TestSupportReconnectDeviceSQLDeliversOnlyApprovedFirstPermit(t *testing.T) {
	for _, mode := range []string{"valid", "unapproved", "wrong-approval"} {
		t.Run(mode, func(t *testing.T) {
			f := newReconnectRuntimeDeviceFixture(t, mode)
			reply := f.post(t, runtimeReconnectOfferPath, []byte("{}"), f.n.f.phone)
			if mode != "valid" {
				if reply.Code != http.StatusNoContent || reply.Body.Len() != 0 {
					t.Fatal("unapproved first lineage reached device", reply.Code)
				}
				f.counts(t, "requested", 0, 0, 0, 0)
				return
			}
			var offer struct {
				Command supportstatus.ReconnectCommand `json:"command"`
				Permit  string                         `json:"permit"`
			}
			if reply.Code != http.StatusOK || identity.Decode(reply.Body.Bytes(), &offer, true) != nil || offer.Command != f.command || offer.Permit != f.compact {
				t.Fatal("actual device offer differs from immutable first permit", reply.Code)
			}
			if strings.Contains(reply.Body.String(), "requestedBy") || strings.Contains(reply.Body.String(), "approval") || strings.Contains(reply.Body.String(), "receipt") {
				t.Fatal("operator proof leaked through device projection")
			}
			f.counts(t, "requested", 0, 1, 0, 0)
			if err := f.api.InstallSupportReconnect(f.config.head); err == nil {
				t.Fatal("running backend replaced implicitly")
			}
		})
	}
}
func TestSupportReconnectDeviceSQLSettlesBothDispositionsAndExactLiveRetry(t *testing.T) {
	for _, disposition := range []supportstatus.ReconnectDisposition{supportstatus.ReconnectAcknowledged, supportstatus.ReconnectDismissed} {
		t.Run(string(disposition), func(t *testing.T) {
			f := newReconnectRuntimeDeviceFixture(t, "valid")
			raw := f.result(t, disposition)
			first := f.post(t, runtimeReconnectResultPath, raw, f.n.f.phone)
			receipt, err := supportstatus.DecodeReconnectReceipt(first.Body.Bytes())
			if first.Code != http.StatusOK || err != nil || receipt.State != string(disposition) {
				t.Fatal("live disposition did not produce closed receipt", first.Code, err)
			}
			f.n.f.now = time.UnixMilli(receipt.AcceptedAtMs).Add(10 * time.Millisecond)
			again := f.post(t, runtimeReconnectResultPath, raw, f.n.f.phone)
			if again.Code != http.StatusOK || !bytes.Equal(first.Body.Bytes(), again.Body.Bytes()) {
				t.Fatal("exact live retry changed first receipt", again.Code)
			}
			for _, changed := range [][]byte{append([]byte(" "), raw...), f.result(t, supportstatus.ReconnectDisposition(map[supportstatus.ReconnectDisposition]string{supportstatus.ReconnectAcknowledged: "dismissed", supportstatus.ReconnectDismissed: "acknowledged"}[disposition]))} {
				if reply := f.post(t, runtimeReconnectResultPath, changed, f.n.f.phone); reply.Code != http.StatusConflict {
					t.Fatal("different exact result did not conflict", reply.Code)
				}
			}
			var saved, storedReceipt []byte
			var accepted int64
			if err = fixtureOwner.QueryRow(`SELECT result,receipt,accepted_at_ms FROM managed_support_reconnect_results WHERE command_id=$1`, f.command.CommandID).Scan(&saved, &storedReceipt, &accepted); err != nil || !bytes.Equal(saved, raw) || !bytes.Equal(storedReceipt, first.Body.Bytes()) || accepted != receipt.AcceptedAtMs {
				t.Fatal("first exact result or receipt not durable", err)
			}
			if reply := f.post(t, runtimeReconnectOfferPath, []byte("{}"), f.n.f.phone); reply.Code != http.StatusNoContent || reply.Body.Len() != 0 {
				t.Fatal("completed suggestion reoffered", reply.Code)
			}
			f.n.f.now = time.UnixMilli(f.claims.ExpiresAtMs)
			if reply := f.post(t, runtimeReconnectResultPath, raw, f.n.f.phone); reply.Code != http.StatusForbidden {
				t.Fatal("historical disposition replay bypassed expiry", reply.Code)
			}
			f.counts(t, "completed", 1, 0, 1, 1)
		})
	}
}
func TestSupportReconnectDeviceSQLRejectsRotatedAuthorityAndForeignRoles(t *testing.T) {
	for _, change := range []string{"regrant", "epoch", "device", "session", "foreign-key", "foreign-policy-root"} {
		t.Run(change, func(t *testing.T) {
			f := newReconnectRuntimeDeviceFixture(t, "valid")
			switch change {
			case "regrant":
				if _, err := fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1 AND action='support.reconnect.suggest' AND target_id=$2`, f.n.actor.ID, f.command.TargetDevice); err != nil {
					t.Fatal(err)
				}
				f.grant(t, supportstatus.ReconnectRequestGrant, f.command.TargetDevice, f.n.f.now.Add(time.Hour))
			case "epoch":
				f.head.Store(8)
			case "device":
				if result, err := fixtureOwner.Exec(`UPDATE identity_devices SET active=false WHERE id=$1 AND active AND approved`, f.command.TargetDevice); err != nil {
					t.Fatal(err)
				} else if rows, err := result.RowsAffected(); err != nil || rows != 1 {
					t.Fatal("synthetic device revocation did not apply", err)
				}
			case "session":
				if _, err := fixtureOwner.Exec(`UPDATE identity_sessions SET active=false WHERE device=$1`, f.command.TargetDevice); err != nil {
					t.Fatal(err)
				}
			case "foreign-key":
				other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				if reply := f.post(t, runtimeReconnectResultPath, f.result(t, supportstatus.ReconnectAcknowledged), other); reply.Code != http.StatusUnauthorized && reply.Code != http.StatusForbidden {
					t.Fatal("foreign DPoP key accepted", reply.Code)
				}
				f.counts(t, "requested", 0, 0, 0, 0)
				return
			case "foreign-policy-root":
				f.api.Roots["fixture-root"] = &f.config.publisher.Key.PublicKey
			}
			reply := f.post(t, runtimeReconnectResultPath, f.result(t, supportstatus.ReconnectAcknowledged), f.n.f.phone)
			if reply.Code != http.StatusForbidden && reply.Code != http.StatusUnauthorized {
				t.Fatal("changed authority admitted result", reply.Code)
			}
			f.counts(t, "requested", 0, 0, 0, 0)
		})
	}
	f := newReconnectRuntimeDeviceFixture(t, "valid")
	var sessionID string
	if err := fixtureOwner.QueryRow(`SELECT id FROM identity_sessions WHERE access_hash=$1`, identity.Hash([]byte(f.session.AccessToken))).Scan(&sessionID); err != nil {
		t.Fatal(err)
	}
	for _, altered := range []struct{ device, key, session string }{
		{"synthetic-foreign-device", f.command.KeyThumbprint, sessionID},
		{f.command.TargetDevice, identity.Hash([]byte("synthetic other key")), sessionID},
		{f.command.TargetDevice, f.command.KeyThumbprint, "synthetic-foreign-session"},
	} {
		if _, err := fixtureDevice.Exec(`SELECT public.managed_support_reconnect_device_candidate($1,$2,$3,$4,7,$5)`,
			altered.device, altered.key, f.n.target.GrantHash, altered.session, f.n.f.now.UnixMilli()); err == nil {
			t.Fatal("restricted device function accepted rebound current session scope")
		}
	}
	for _, db := range []*sql.DB{fixtureOwner, fixtureControl, fixtureSigner, fixtureSourceWorker} {
		if _, err := db.Exec(`SELECT public.managed_support_reconnect_device_candidate($1,$2,$3,$4,7,$5)`, f.command.TargetDevice, f.command.KeyThumbprint, f.n.target.GrantHash, sessionID, f.n.f.now.UnixMilli()); err == nil {
			t.Fatal("foreign role invoked restricted device scope")
		}
	}
	for _, db := range []*sql.DB{fixtureControl, fixtureDevice, fixtureSigner, fixtureSourceWorker} {
		if _, err := db.Exec(`SELECT permit FROM managed_support_reconnect_permits`); err == nil {
			t.Fatal("device feature granted raw first permit access")
		}
		if _, err := db.Exec(`SELECT public.managed_support_reconnect_device_scope('synthetic-device','synthetic-key','synthetic-grant','synthetic-session',7,1)`); err == nil {
			t.Fatal("private helper became callable")
		}
	}
}
func TestSupportReconnectDeviceSQLAuditFailureAndExpiryRollBack(t *testing.T) {
	for _, mode := range []string{"fail", "expire", "final-epoch"} {
		t.Run(mode, func(t *testing.T) {
			f := newReconnectRuntimeDeviceFixture(t, "valid")
			effect := "RAISE EXCEPTION 'synthetic device audit failure';"
			expected := http.StatusServiceUnavailable
			if mode == "expire" {
				effect = "PERFORM pg_sleep(0.7);"
				expected = http.StatusForbidden
				f.n.f.now = time.UnixMilli(f.claims.ExpiresAtMs).Add(-400 * time.Millisecond)
			}
			var headCalls atomic.Int32
			if mode == "final-epoch" {
				effect, expected = "NULL;", http.StatusForbidden
				api := f.n.f.invitationAPI(t, f.n.deviceStore)
				if err := api.InstallSupportReconnect(func(context.Context) (int64, error) {
					if headCalls.Add(1) > 1 {
						return 8, nil
					}
					return 7, nil
				}); err != nil {
					t.Fatal(err)
				}
				f.api = api
			}
			statement := `CREATE FUNCTION reconnect_device_audit_fixture() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN
   IF NEW.action IN ('support.reconnect.deliver','support.reconnect.result.accept') THEN ` + effect + ` END IF;RETURN NEW;END$$;
   CREATE TRIGGER reconnect_device_audit_fixture BEFORE INSERT ON catalog_audit FOR EACH ROW EXECUTE FUNCTION reconnect_device_audit_fixture()`
			if _, err := fixtureOwner.Exec(statement); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS reconnect_device_audit_fixture ON catalog_audit;DROP FUNCTION IF EXISTS reconnect_device_audit_fixture()`); err != nil {
					t.Error(err)
				}
			})
			for _, request := range []struct {
				path string
				body []byte
			}{{runtimeReconnectOfferPath, []byte("{}")}, {runtimeReconnectResultPath, f.result(t, supportstatus.ReconnectAcknowledged)}} {
				headCalls.Store(0)
				if reply := f.post(t, request.path, request.body, f.n.f.phone); reply.Code != expected {
					t.Fatal("required audit/expiry did not roll back", request.path, reply.Code)
				}
			}
			if mode == "expire" {
				f.n.f.now = f.n.f.now.Add(-time.Second)
				if reply := f.post(t, runtimeReconnectResultPath, f.result(t, supportstatus.ReconnectAcknowledged), f.n.f.phone); reply.Code != http.StatusServiceUnavailable {
					t.Fatal("server used a rolled-back wall second for a reconnect write", reply.Code)
				}
			}
			f.counts(t, "requested", 0, 0, 0, 0)
		})
	}
}
func TestSupportReconnectDeviceSQLConcurrentExactResponsesHaveOneReceipt(t *testing.T) {
	f := newReconnectRuntimeDeviceFixture(t, "valid")
	raw := f.result(t, supportstatus.ReconnectAcknowledged)
	done := make(chan *httptest.ResponseRecorder, 2)
	for range 2 {
		go func() { done <- f.post(t, runtimeReconnectResultPath, raw, f.n.f.phone) }()
	}
	var first []byte
	for range 2 {
		select {
		case reply := <-done:
			if reply.Code != http.StatusOK || first != nil && !bytes.Equal(first, reply.Body.Bytes()) {
				t.Fatal("concurrent exact responses diverged", reply.Code)
			}
			first = append([]byte(nil), reply.Body.Bytes()...)
		case <-time.After(3 * time.Second):
			t.Fatal("concurrent current-device response deadlock")
		}
	}
	f.counts(t, "completed", 1, 0, 1, 1)
}
func TestSupportReconnectDeviceSQLCommitEpochChangeWithholdsProjection(t *testing.T) {
	for _, kind := range []string{"offer", "result"} {
		t.Run(kind, func(t *testing.T) {
			f := newReconnectRuntimeDeviceFixture(t, "valid")
			if _, err := fixtureOwner.Exec(`CREATE FUNCTION reconnect_device_commit_fixture() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN
   IF NEW.action IN ('support.reconnect.deliver','support.reconnect.result.accept') THEN PERFORM pg_advisory_xact_lock(hashtextextended('synthetic/reconnect/device-commit',0));END IF;RETURN NEW;END$$;
   CREATE CONSTRAINT TRIGGER reconnect_device_commit_fixture AFTER INSERT ON catalog_audit DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION reconnect_device_commit_fixture()`); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS reconnect_device_commit_fixture ON catalog_audit;DROP FUNCTION IF EXISTS reconnect_device_commit_fixture()`); err != nil {
					t.Error(err)
				}
			})
			hold, err := fixtureOwner.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer hold.Rollback()
			key := "synthetic/reconnect/device-commit"
			if _, err = hold.Exec(`SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, key); err != nil {
				t.Fatal(err)
			}
			path, raw, want := runtimeReconnectOfferPath, []byte("{}"), http.StatusForbidden
			if kind == "result" {
				path, raw, want = runtimeReconnectResultPath, f.result(t, supportstatus.ReconnectAcknowledged), http.StatusServiceUnavailable
			}
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { done <- f.post(t, path, raw, f.n.f.phone) }()
			reconnectCapWaiters(t, key, 1)
			f.head.Store(8)
			if err = hold.Rollback(); err != nil {
				t.Fatal(err)
			}
			select {
			case reply := <-done:
				if reply.Code != want || strings.Contains(reply.Body.String(), f.command.CommandID) || strings.Contains(reply.Body.String(), "acknowledged") {
					t.Fatal("postcommit epoch change leaked success", reply.Code)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("commit fixture did not release")
			}
			if kind == "result" {
				f.counts(t, "completed", 1, 0, 1, 0)
			} else {
				f.counts(t, "requested", 0, 1, 0, 0)
			}
		})
	}
}
