//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusstore"
)

const runtimeStatusOfferPath = "/v1/device/support-status/offer"
const runtimeStatusResultPath = "/v1/device/support-status/result"

type statusRuntimeDeviceFixture struct {
	*statusRuntimeAdmissionFixture
	api     *enrollment.API
	session enrollment.Session
}

func newStatusRuntimeDeviceFixture(t *testing.T) *statusRuntimeDeviceFixture {
	t.Helper()
	f := newStatusRuntimeAdmissionFixture(t)
	body, status := f.n.f.deviceCall(t, f.n.deviceStore, "/v1/invitations/complete", f.n.claim,
		identity.Hash([]byte("synthetic status device session")))
	var completion invitation.Completion
	if status != http.StatusOK || json.Unmarshal(body, &completion) != nil || completion.Session.DeviceID != f.n.target.Device {
		t.Fatal("approved synthetic handset session unavailable", status)
	}
	api := f.n.f.invitationAPI(t, f.n.deviceStore)
	if err := api.InstallSupportStatus(func(context.Context) (int64, error) { return f.head.Load(), nil }); err != nil {
		t.Fatal(err)
	}
	return &statusRuntimeDeviceFixture{statusRuntimeAdmissionFixture: f, api: api, session: completion.Session}
}

func (f *statusRuntimeDeviceFixture) post(t *testing.T, path string, raw []byte, key *ecdsa.PrivateKey) *httptest.ResponseRecorder {
	t.Helper()
	target := f.api.Origin + path
	req := httptest.NewRequest(http.MethodPost, target, bytes.NewReader(raw))
	req.RemoteAddr = "127.0.0.1:14252"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "DPoP "+f.session.AccessToken)
	req.Header.Set("DPoP", signed(t, key, target, f.session.AccessToken, f.session.Nonce, raw, f.n.f.now))
	reply := httptest.NewRecorder()
	f.api.ServeHTTP(reply, req)
	return reply
}

// Run the actual restricted Control, CONFIG and POLICY paths before delivery.
func (f *statusRuntimeDeviceFixture) issue(t *testing.T) (supportstatus.Command, supportstatus.PermitClaims, string) {
	t.Helper()
	view := requestStatusForConfigWorker(t, f.statusRuntimeAdmissionFixture)
	worker, now := configStatusWorkerForFixture(t, f.statusRuntimeAdmissionFixture)
	configKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	worker.publisher.Key = configKey
	worker.publisher.Roots[worker.publisher.KeyID] = &configKey.PublicKey
	if err := worker.RunSupportStatusApprovalOnce(t.Context(), now); err != nil {
		t.Fatal(err)
	}
	issueAt := now.Add(time.Second)
	issuer, err := NewSupportStatusPolicyIssuer(worker.publisher.Store, worker.supportStatusEpoch, supportstatusstore.Issuer{
		ConfigRoots: worker.publisher.Roots, PolicyRoots: f.api.Roots, PolicyKeyID: "fixture-root", PolicyKey: f.n.f.key,
	})
	if err != nil {
		t.Fatal(err)
	}
	if issued, err := issuer.RunOnce(t.Context(), issueAt); err != nil || !issued {
		t.Fatal("separate POLICY worker did not issue the command", err)
	}
	var raw, permit []byte
	if err := fixtureOwner.QueryRow(`SELECT c.command,s.permit FROM managed_support_status_commands c
	 JOIN managed_support_status_permits s ON s.command_id=c.id WHERE c.id=$1`, view.CommandID).Scan(&raw, &permit); err != nil {
		t.Fatal(err)
	}
	command, err := supportstatus.DecodeCommand(raw)
	if err != nil {
		t.Fatal(err)
	}
	compact := string(permit)
	f.n.f.now = issueAt.Add(time.Second)
	claims, err := policy.VerifySupportStatusPermit(compact, command, f.api.Roots, f.n.f.now)
	if err != nil {
		t.Fatal(err)
	}
	return command, claims, compact
}

func runtimeStatusResult(t *testing.T, command supportstatus.Command, compact string, now time.Time) []byte {
	t.Helper()
	hash, err := supportstatus.RequestHash(command)
	if err != nil {
		t.Fatal(err)
	}
	result := supportstatus.Result{
		SchemaVersion: 1, Action: supportstatus.Action, CommandID: command.CommandID, RequestHash: hash,
		PermitHash: identity.Hash([]byte(compact)), CapturedAfterMs: now.Add(-500 * time.Millisecond).UnixMilli(),
		CapturedBeforeMs: now.UnixMilli(), Snapshot: supportstatus.Snapshot{Build: 77, Phase: "off", EngineKnown: true, Network: "wifi"},
	}
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestSupportStatusDeviceRuntimeVerifiedOfferAndExactHistoricalRetry(t *testing.T) {
	f := newStatusRuntimeDeviceFixture(t)
	phone := f.n.f.phone
	if reply := f.post(t, runtimeStatusOfferPath, []byte("{}"), phone); reply.Code != http.StatusNoContent || reply.Body.Len() != 0 {
		t.Fatal("no pending permit must yield an empty response", reply.Code)
	}
	command, claims, compact := f.issue(t)
	reply := f.post(t, runtimeStatusOfferPath, []byte("{}"), phone)
	var offer struct {
		Command supportstatus.Command `json:"command"`
		Permit  string                `json:"permit"`
	}
	if reply.Code != http.StatusOK || identity.Decode(reply.Body.Bytes(), &offer, true) != nil ||
		offer.Command != command || offer.Permit != compact {
		t.Fatal("the authorized phone did not receive the first verified POLICY bytes", reply.Code)
	}
	if wrong := f.post(t, runtimeStatusOfferPath, []byte("{}"), f.n.f.key); wrong.Code != http.StatusForbidden {
		t.Fatal("unbound phone proof reached the real DB backend", wrong.Code)
	}
	raw := runtimeStatusResult(t, command, compact, f.n.f.now)
	first := f.post(t, runtimeStatusResultPath, raw, phone)
	if first.Code != http.StatusOK {
		t.Fatal("first verified runtime result was not accepted", first.Code)
	}
	firstReceipt, err := supportstatus.DecodeReceipt(first.Body.Bytes())
	if err != nil || firstReceipt.State != "completed" || firstReceipt.CommandID != command.CommandID ||
		firstReceipt.AcceptedAtMs < f.n.f.now.UnixMilli() {
		t.Fatal("first verified runtime result did not return a bound completion receipt", err)
	}
	// The operator API uses whole seconds while result acceptance records milliseconds.
	readAt := time.UnixMilli(firstReceipt.AcceptedAtMs).Truncate(time.Second).Add(time.Second)
	if readAt.UnixMilli() >= claims.ExpiresAtMs {
		t.Fatal("the first operator read must remain within the original permit")
	}
	f.n.f.now = readAt
	operator, err := NewSupportStatusOperator(f.control.Store, func(context.Context) (int64, error) { return f.head.Load(), nil })
	if err != nil {
		t.Fatal(err)
	}
	f.control.SupportStatus = operator
	f.grant(t, supportstatus.ReadResultGrant, command.TargetDevice, f.n.f.now.Add(time.Hour))
	resultBody, _ := f.call(t, supportstatus.ReadResultGrant, identity.Hash([]byte("synthetic runtime status result read")),
		f.address(command.TargetDevice, command.CommandID), http.StatusOK)
	var projected supportstatus.AdminResult
	if identity.Decode(resultBody, &projected, true) != nil || projected.CommandID != command.CommandID ||
		projected.Snapshot.Phase != "off" || projected.Snapshot.Network != "wifi" {
		t.Fatal("operator did not read the committed coarse snapshot")
	}
	f.n.f.now = time.UnixMilli(claims.ExpiresAtMs).Add(time.Second)
	retry := f.post(t, runtimeStatusResultPath, raw, phone)
	if retry.Code != http.StatusOK || !bytes.Equal(first.Body.Bytes(), retry.Body.Bytes()) {
		t.Fatal("historical exact retry did not preserve the first receipt", retry.Code)
	}
	reencoded := append([]byte(" "), raw...)
	if conflict := f.post(t, runtimeStatusResultPath, reencoded, phone); conflict.Code != http.StatusConflict {
		t.Fatal("runtime result accepted different exact request bytes", conflict.Code)
	}
	if retry := f.post(t, runtimeStatusOfferPath, []byte("{}"), phone); retry.Code != http.StatusNoContent {
		t.Fatal("completed status was offered again", retry.Code)
	}
	var delivered, accepted, repeated int
	if err := fixtureOwner.QueryRow(`SELECT count(*) FILTER (WHERE action='support.status.deliver'),count(*) FILTER (WHERE action='support.status.result.accept'),
	 count(*) FILTER (WHERE action='support.status.result.retry') FROM catalog_audit WHERE request_id=$1`, command.CommandID).
		Scan(&delivered, &accepted, &repeated); err != nil || delivered != 1 || accepted != 1 || repeated != 1 {
		t.Fatal("runtime offer/accept/retry audit did not correlate to exactly one effect each", err)
	}
}

func TestSupportStatusDeviceRuntimeAuditRollbackAndExternalEpoch(t *testing.T) {
	f := newStatusRuntimeDeviceFixture(t)
	command, _, compact := f.issue(t)
	raw := runtimeStatusResult(t, command, compact, f.n.f.now)
	if _, err := fixtureOwner.Exec(`
	 CREATE FUNCTION support_status_device_fixture_audit_guard() RETURNS trigger LANGUAGE plpgsql AS $$
	  BEGIN IF NEW.action IN ('support.status.deliver','support.status.result.accept') THEN
	   RAISE EXCEPTION 'synthetic audit failure'; END IF; RETURN NEW; END; $$;
	 CREATE TRIGGER support_status_device_fixture_audit_guard BEFORE INSERT ON catalog_audit
	  FOR EACH ROW EXECUTE FUNCTION support_status_device_fixture_audit_guard()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS support_status_device_fixture_audit_guard ON catalog_audit;
		 DROP FUNCTION IF EXISTS support_status_device_fixture_audit_guard()`); err != nil {
			t.Error(err)
		}
	})
	if reply := f.post(t, runtimeStatusOfferPath, []byte("{}"), f.n.f.phone); reply.Code != http.StatusServiceUnavailable {
		t.Fatal("a device offer escaped mandatory audit rollback", reply.Code)
	}
	if reply := f.post(t, runtimeStatusResultPath, raw, f.n.f.phone); reply.Code != http.StatusServiceUnavailable {
		t.Fatal("second transaction or missing audit escaped the rollback", reply.Code)
	}
	var state string
	var count int
	err := fixtureOwner.QueryRow(`SELECT c.state,(SELECT count(*) FROM managed_support_status_results r WHERE r.command_id=c.id)
	 FROM managed_support_status_commands c WHERE c.id=$1`, command.CommandID).Scan(&state, &count)
	if err != nil || state != "requested" || count != 0 {
		t.Fatal("audit failure committed result state or bytes", err)
	}
	f.head.Store(8)
	for _, req := range []struct {
		path string
		body []byte
	}{{runtimeStatusOfferPath, []byte("{}")}, {runtimeStatusResultPath, raw}} {
		if reply := f.post(t, req.path, req.body, f.n.f.phone); reply.Code != http.StatusForbidden {
			t.Fatal("older restored authority remained visible after external epoch advances", reply.Code)
		}
	}
}

func TestSupportStatusDeviceRuntimeRejectsCaptureThatExpiresDuringAudit(t *testing.T) {
	f := newStatusRuntimeDeviceFixture(t)
	command, _, compact := f.issue(t)
	raw := runtimeStatusResult(t, command, compact, f.n.f.now)
	f.n.f.now = f.n.f.now.Add(118 * time.Second)
	if _, err := fixtureOwner.Exec(`
	 CREATE FUNCTION support_status_device_fixture_audit_wait() RETURNS trigger LANGUAGE plpgsql AS $$
	  BEGIN IF NEW.action='support.status.result.accept' THEN PERFORM pg_sleep(1.7); END IF; RETURN NEW; END; $$;
	 CREATE TRIGGER support_status_device_fixture_audit_wait BEFORE INSERT ON catalog_audit
	  FOR EACH ROW EXECUTE FUNCTION support_status_device_fixture_audit_wait()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS support_status_device_fixture_audit_wait ON catalog_audit;
		 DROP FUNCTION IF EXISTS support_status_device_fixture_audit_wait()`); err != nil {
			t.Error(err)
		}
	})
	started := time.Now()
	reply := f.post(t, runtimeStatusResultPath, raw, f.n.f.phone)
	if reply.Code != http.StatusForbidden || time.Since(started) < time.Second {
		t.Fatal("first result was not rejected after the proven audit wait", reply.Code)
	}
	var state string
	var stored int
	err := fixtureOwner.QueryRow(`SELECT c.state,(SELECT count(*) FROM managed_support_status_results r WHERE r.command_id=c.id)
	 FROM managed_support_status_commands c WHERE c.id=$1`, command.CommandID).Scan(&state, &stored)
	if err != nil || state != "requested" || stored != 0 {
		t.Fatal("the expired capture left durable effects", err)
	}
}
