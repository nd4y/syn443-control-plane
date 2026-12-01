//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusstore"
)

type supportOperatorTestBackend struct {
	control              *ConfigurationControl
	command              supportstatus.Command
	requested, completed supportstatus.Receipt
	result               supportstatus.Result
	calls                []SupportStatusOperatorScope
	originals            []invitation.Receipt
	effect               func(context.Context, *sql.Tx, SupportStatusOperatorScope) error
	revalidate           func(context.Context, *sql.Tx, SupportStatusOperatorScope, time.Time) error
}

func (b *supportOperatorTestBackend) Request(ctx context.Context, tx *sql.Tx, scope SupportStatusOperatorScope,
	sealed []byte) (supportstatus.Command, supportstatus.Receipt, error) {
	b.calls = append(b.calls, scope)
	raw, err := b.control.Store.Open(sealed, supportStatusAdmissionAAD(scope.CommandID))
	if err != nil {
		return supportstatus.Command{}, supportstatus.Receipt{}, err
	}
	defer clear(raw)
	var original invitation.Receipt
	if err := identity.DecodeConfiguration(raw, &original); err != nil {
		return supportstatus.Command{}, supportstatus.Receipt{}, err
	}
	if len(b.originals) != 0 && !bytes.Equal(original.Body, b.originals[0].Body) {
		return supportstatus.Command{}, supportstatus.Receipt{}, enrollment.ErrConflict
	}
	b.originals = append(b.originals, original)
	return b.command, b.requested, nil
}

func (b *supportOperatorTestBackend) Metadata(ctx context.Context, tx *sql.Tx, scope SupportStatusOperatorScope) (supportstatus.Command, supportstatus.Receipt, error) {
	b.calls = append(b.calls, scope)
	if b.effect != nil {
		if err := b.effect(ctx, tx, scope); err != nil {
			return supportstatus.Command{}, supportstatus.Receipt{}, err
		}
	}
	return b.command, b.completed, nil
}

func (b *supportOperatorTestBackend) Cancel(ctx context.Context, tx *sql.Tx, scope SupportStatusOperatorScope) (supportstatus.Command, supportstatus.Receipt, error) {
	b.calls = append(b.calls, scope)
	canceled := b.requested
	canceled.State = "canceled"
	return b.command, canceled, nil
}

func (b *supportOperatorTestBackend) Result(ctx context.Context, tx *sql.Tx, scope SupportStatusOperatorScope) (supportstatus.Command, supportstatus.Receipt, supportstatus.Result, error) {
	b.calls = append(b.calls, scope)
	return b.command, b.completed, b.result, nil
}

func (b *supportOperatorTestBackend) RevalidateOriginal(ctx context.Context, tx *sql.Tx, scope SupportStatusOperatorScope, at time.Time) error {
	if b.revalidate == nil {
		return nil
	}
	return b.revalidate(ctx, tx, scope, at)
}

type supportOperatorTestFixture struct {
	n        networkFixture
	control  *ConfigurationControl
	api      *catalog.API
	backend  *supportOperatorTestBackend
	createID string
}

func newSupportOperatorTestFixture(t *testing.T) supportOperatorTestFixture {
	t.Helper()
	n, control, _, _ := layerPublisherFixture(t)
	api, err := catalog.NewAPI(n.api, n.f.v, control.Origin, control.AssuranceACR, false)
	if err != nil {
		t.Fatal(err)
	}
	api.Clock = func() time.Time { return n.f.now }
	api.Configurations = control.ControlAction
	requestID := identity.Hash([]byte("synthetic-status-operator-request"))
	id, err := supportstatusstore.CommandID(n.actor.ID, requestID)
	if err != nil {
		t.Fatal(err)
	}
	command := supportstatus.Command{
		SchemaVersion: 1, Action: supportstatus.Action, CommandID: id, TargetDevice: n.target.Device,
		KeyThumbprint: n.target.Thumbprint, AuthorizationBinding: identity.Hash([]byte(n.target.Thumbprint + "\x00" + n.target.GrantHash)),
		SecurityEpoch: 2, RevocationFloor: 3, RequestedAtMs: n.f.now.Add(-2 * time.Minute).UnixMilli(),
		ExpiresAtMs: n.f.now.Add(3 * time.Minute).UnixMilli(),
	}
	requestHash, err := supportstatus.RequestHash(command)
	if err != nil {
		t.Fatal(err)
	}
	requested := supportstatus.Receipt{SchemaVersion: 1, CommandID: id, RequestHash: requestHash, State: "requested"}
	result := supportstatus.Result{
		SchemaVersion: 1, Action: supportstatus.Action, CommandID: id, RequestHash: requestHash,
		PermitHash:      identity.Hash([]byte("synthetic non-projected permit digest")),
		CapturedAfterMs: n.f.now.Add(-59 * time.Second).UnixMilli(), CapturedBeforeMs: n.f.now.Add(-58 * time.Second).UnixMilli(),
		Snapshot: supportstatus.Snapshot{Build: 77, Phase: "off", EngineKnown: true, Network: "wifi"},
	}
	hash, err := supportstatus.ResultHash(result)
	if err != nil {
		t.Fatal(err)
	}
	completed := requested
	completed.State, completed.ResultHash, completed.AcceptedAtMs = "completed", hash, n.f.now.Add(-55*time.Second).UnixMilli()
	backend := &supportOperatorTestBackend{control: control, command: command, requested: requested, completed: completed, result: result}
	return supportOperatorTestFixture{n: n, control: control, api: api, backend: backend, createID: requestID}
}

func (f supportOperatorTestFixture) grant(t *testing.T, action, device string, expire time.Time) {
	t.Helper()
	requireWindowGrant(t, f.n, action, device, expire)
}

func (f supportOperatorTestFixture) address(device, commandID string) map[string]any {
	return map[string]any{"schemaVersion": 1, "targetDevice": device, "commandId": commandID}
}

func (f supportOperatorTestFixture) request(ttl int) supportstatus.Request {
	return supportstatus.Request{SchemaVersion: 1, Action: supportstatus.Action, TargetDevice: f.n.target.Device, TTLSeconds: ttl}
}

func (f supportOperatorTestFixture) call(t *testing.T, action, operation string, payload any, expected int) ([]byte, []byte) {
	t.Helper()
	raw, token, proof := configurationCall(t, f.n, f.control, action, operation, payload)
	req := httptest.NewRequest(http.MethodPost, f.control.Origin+"/v1/control/action", bytes.NewReader(raw))
	req.RemoteAddr = "127.0.0.1:8000"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "DPoP "+token)
	req.Header.Set("DPoP", proof)
	w := httptest.NewRecorder()
	f.api.ServeHTTP(w, req)
	if w.Code != expected {
		t.Fatalf("%s returned HTTP %d, wanted %d", action, w.Code, expected)
	}
	return w.Body.Bytes(), raw
}

func TestSupportStatusOperatorRoutesOnlyClosedExactGrants(t *testing.T) {
	f := newSupportOperatorTestFixture(t)
	device, command := f.n.target.Device, f.backend.command
	hour := f.n.f.now.Add(time.Hour)
	f.grant(t, supportstatus.GetGrant, device, hour)
	f.call(t, supportstatus.GetGrant, identity.Hash([]byte("nil backend")), f.address(device, command.CommandID), http.StatusForbidden)
	f.control.SupportStatus = f.backend
	f.call(t, supportstatus.RequestGrant, f.createID, f.request(300), http.StatusForbidden)
	f.call(t, "support.status.*", identity.Hash([]byte("wildcard action")), f.address(device, command.CommandID), http.StatusBadRequest)
	foreign := f.address(device, command.CommandID)
	foreign["permit"] = "synthetic forbidden field"
	f.call(t, supportstatus.GetGrant, identity.Hash([]byte("unknown field")), foreign, http.StatusBadRequest)
	// The fixture's broad wildcard ACL must not supplement a get grant.
	f.call(t, supportstatus.ReadResultGrant, identity.Hash([]byte("metadata only")), f.address(device, command.CommandID), http.StatusForbidden)
	if len(f.backend.calls) != 0 {
		t.Fatal("disabled, invalid or ungranted operation reached backend")
	}
	sibling := "synthetic-status-sibling"
	seedConfigurationDevice(t, storedLayersFixture{n: f.n}, sibling, true)
	f.grant(t, supportstatus.GetGrant, sibling, hour)
	f.call(t, supportstatus.GetGrant, identity.Hash([]byte("valid acl but mismatched returned target")), f.address(sibling, command.CommandID), http.StatusForbidden)
	if len(f.backend.calls) != 1 || f.backend.calls[0].TargetDevice != sibling || f.backend.calls[0].Actor != f.n.actor.ID ||
		f.backend.calls[0].Grant != supportstatus.GetGrant || f.backend.calls[0].CommandID != command.CommandID {
		t.Fatal("backend did not receive exact authorized scope")
	}
}

func TestSupportStatusOperatorStaleMfaDoesNotObserveCommands(t *testing.T) {
	f := newSupportOperatorTestFixture(t)
	f.control.SupportStatus = f.backend
	device := f.n.target.Device
	f.grant(t, supportstatus.ReadResultGrant, device, f.n.f.now.Add(time.Hour))
	f.n.f.v.p.ACR, f.n.f.v.p.Methods = "", nil
	known, _ := f.call(t, supportstatus.ReadResultGrant, identity.Hash([]byte("known result while stale")),
		f.address(device, f.backend.command.CommandID), http.StatusForbidden)
	unknown, _ := f.call(t, supportstatus.ReadResultGrant, identity.Hash([]byte("unknown result while stale")),
		f.address(device, identity.Hash([]byte("nonexistent result fixture"))), http.StatusForbidden)
	withoutGrant, _ := f.call(t, supportstatus.GetGrant, identity.Hash([]byte("stale without get scope")),
		f.address(device, f.backend.command.CommandID), http.StatusForbidden)
	if !bytes.Equal(known, unknown) || !bytes.Contains(known, []byte("catalog_reauthentication_required")) ||
		bytes.Contains(withoutGrant, []byte("catalog_reauthentication_required")) || len(f.backend.calls) != 0 {
		t.Fatal("stale MFA exposed a command or unrelated scope")
	}
}

func TestSupportStatusOperatorRequestMetadataResultAndCancelStaySeparated(t *testing.T) {
	f := newSupportOperatorTestFixture(t)
	f.control.SupportStatus = f.backend
	device, command := f.n.target.Device, f.backend.command
	hour := f.n.f.now.Add(time.Hour)
	for _, action := range []string{supportstatus.RequestGrant, supportstatus.GetGrant, supportstatus.CancelGrant, supportstatus.ReadResultGrant} {
		f.grant(t, action, device, hour)
	}
	created, sent := f.call(t, supportstatus.RequestGrant, f.createID, f.request(300), http.StatusOK)
	repeated, _ := f.call(t, supportstatus.RequestGrant, f.createID, f.request(300), http.StatusOK)
	f.call(t, supportstatus.RequestGrant, f.createID, f.request(301), http.StatusConflict)
	if !bytes.Equal(created, repeated) || len(f.backend.originals) != 2 || !bytes.Equal(f.backend.originals[0].Body, sent) ||
		f.backend.originals[0].Proof == f.backend.originals[1].Proof {
		t.Fatal("request retry altered original admission or reused a proof")
	}
	if actor, envelope, _, err := verifyConfigurationReceipt(t.Context(), f.n.f.v, f.backend.originals[0],
		f.control.Origin, f.control.AssuranceACR, f.n.f.now); err != nil || actor != f.n.actor.ID ||
		envelope.Action != supportstatus.RequestGrant || envelope.RequestID != f.createID {
		t.Fatal("sealed request is not independently verifiable in CONFIG", err)
	}
	metadata, _ := f.call(t, supportstatus.GetGrant, identity.Hash([]byte("metadata only")),
		f.address(device, command.CommandID), http.StatusOK)
	canceled, _ := f.call(t, supportstatus.CancelGrant, identity.Hash([]byte("cancel retry")),
		f.address(device, command.CommandID), http.StatusOK)
	cancelRetry, _ := f.call(t, supportstatus.CancelGrant, identity.Hash([]byte("cancel retry")),
		f.address(device, command.CommandID), http.StatusOK)
	if !bytes.Equal(canceled, cancelRetry) {
		t.Fatal("retry changed the same cancellation projection")
	}
	for _, item := range []struct {
		body  []byte
		state string
	}{{created, "requested"}, {metadata, "completed"}, {canceled, "canceled"}} {
		var fields map[string]json.RawMessage
		var projection supportstatus.Metadata
		if identity.Decode(item.body, &projection, true) != nil || json.Unmarshal(item.body, &fields) != nil || len(fields) != 6 ||
			projection.State != item.state || projection.CommandID != command.CommandID || projection.TargetDevice != device ||
			projection.RequestedAtMs != command.RequestedAtMs || projection.ExpiresAtMs != command.ExpiresAtMs {
			t.Fatal("metadata exposed result fields or changed receipt state")
		}
	}
	rawResult, _ := f.call(t, supportstatus.ReadResultGrant, identity.Hash([]byte("result read")),
		f.address(device, command.CommandID), http.StatusOK)
	var projected supportstatus.AdminResult
	if identity.Decode(rawResult, &projected, true) != nil || projected.Snapshot != f.backend.result.Snapshot ||
		projected.AcceptedAtMs != f.backend.completed.AcceptedAtMs || bytes.Contains(rawResult, []byte(f.backend.result.PermitHash)) ||
		bytes.Contains(rawResult, []byte(f.backend.completed.ResultHash)) {
		t.Fatal("result projection changed coarse status or leaked internal bindings")
	}
}

func TestSupportStatusOperatorAuditAndDeadlineFenceBackendEffects(t *testing.T) {
	f := newSupportOperatorTestFixture(t)
	f.control.SupportStatus = f.backend
	device := f.n.target.Device
	f.grant(t, supportstatus.GetGrant, device, f.n.f.now.Add(time.Hour))
	f.backend.effect = func(ctx context.Context, tx *sql.Tx, scope SupportStatusOperatorScope) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
		 VALUES($1,'synthetic-backend-effect',$2,$3,1,'','','fixture')`, scope.Actor, scope.TargetDevice, scope.RequestID)
		return err
	}
	if _, err := fixtureOwner.Exec(`CREATE FUNCTION support_status_operator_audit_fail() RETURNS trigger LANGUAGE plpgsql AS $$
	 BEGIN IF NEW.action='support.status.get' THEN RAISE EXCEPTION 'synthetic audit failure'; END IF; RETURN NEW; END; $$;
	 CREATE TRIGGER support_status_operator_audit_fail BEFORE INSERT ON public.catalog_audit
	 FOR EACH ROW EXECUTE FUNCTION support_status_operator_audit_fail()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS support_status_operator_audit_fail ON public.catalog_audit;
		 DROP FUNCTION IF EXISTS support_status_operator_audit_fail()`); err != nil {
			t.Error(err)
		}
	})
	address := f.address(device, f.backend.command.CommandID)
	f.call(t, supportstatus.GetGrant, identity.Hash([]byte("audit failure")), address, http.StatusServiceUnavailable)
	var effects int
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM public.catalog_audit WHERE action='synthetic-backend-effect'`).
		Scan(&effects); err != nil || effects != 0 {
		t.Fatal("audit failure did not roll back backend work", err)
	}
	if _, err := fixtureOwner.Exec(`DROP TRIGGER support_status_operator_audit_fail ON public.catalog_audit`); err != nil {
		t.Fatal(err)
	}
	var originalWasRechecked bool
	f.backend.revalidate = func(ctx context.Context, tx *sql.Tx, scope SupportStatusOperatorScope, at time.Time) error {
		var observed int
		err := tx.QueryRowContext(ctx, `SELECT count(*) FROM public.catalog_audit
		 WHERE actor=$1 AND action=$2 AND target=$3 AND request_id=$4 AND outcome='allowed'`,
			scope.Actor, scope.Grant, scope.TargetDevice, scope.RequestID).Scan(&observed)
		if err != nil || observed != 1 {
			return enrollment.ErrUnavailable
		}
		originalWasRechecked = true
		return enrollment.ErrDenied
	}
	f.call(t, supportstatus.GetGrant, identity.Hash([]byte("original authority lost across audit")), address, http.StatusForbidden)
	f.backend.revalidate = nil
	if !originalWasRechecked {
		t.Fatal("original authority was not rechecked after the required audit")
	}
	if _, err := fixtureOwner.Exec(`UPDATE public.catalog_acl SET expires=$1
	 WHERE actor=$2 AND action=$3 AND target_kind='device' AND target_id=$4`, f.n.f.now.Add(time.Second).Unix(),
		f.n.actor.ID, supportstatus.GetGrant, device); err != nil {
		t.Fatal(err)
	}
	before := f.backend.effect
	f.backend.effect = func(ctx context.Context, tx *sql.Tx, scope SupportStatusOperatorScope) error {
		if err := before(ctx, tx, scope); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `SELECT pg_sleep(1.05)`)
		return err
	}
	f.call(t, supportstatus.GetGrant, identity.Hash([]byte("acl expires during backend")), address, http.StatusForbidden)
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM public.catalog_audit WHERE action='synthetic-backend-effect'`).
		Scan(&effects); err != nil || effects != 0 {
		t.Fatal("expired caller authority did not roll back backend work", err)
	}
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM public.catalog_audit WHERE action='support.status.get' AND outcome='allowed'`).
		Scan(&effects); err != nil || effects != 0 {
		t.Fatal("denied work left a successful audit", err)
	}
}
