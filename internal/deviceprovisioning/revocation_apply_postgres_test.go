//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
)

type revocationApplyProbe struct {
	userInventoryProbe
	call func(string, string, any, int, ...string) []byte
}

const revocationSibling = "synthetic-retained-registration"
const revocationOther = "synthetic-other-owner-registration"

func revocationSessions(device string) map[string]string {
	return map[string]string{"first": device, "second": device, "sibling": revocationSibling, "other": revocationOther}
}

func newRevocationApplyProbe(t *testing.T) revocationApplyProbe {
	t.Helper()
	n, c, _ := configurationControlFixture(t)
	if err := n.publisher.RunOnce(t.Context(), n.f.now); err != nil {
		t.Fatal(err)
	}
	api, call := configurationHTTPCaller(t, n, c)
	api.Clock = time.Now
	api.Configurations = c.ControlAction
	f := revocationApplyProbe{userInventoryProbe{n, c}, call}
	f.exec(t, `DELETE FROM catalog_acl WHERE actor=$1`, n.actor.ID)
	f.seed(t, n.target.Owner, revocationSibling, true)
	f.seed(t, identity.Hash([]byte("synthetic other owner")), revocationOther, true)
	f.grant(t, "device", n.target.Device, 600)

	// Two independent sessions on the lost device and one on each control.
	for label, device := range revocationSessions(n.target.Device) {
		f.exec(t, `INSERT INTO identity_sessions(id,device,access_hash,refresh_hash,access_until,refresh_until,generation,nonce)
		 VALUES($1,$2,$3,$4,$5,$6,1,$7)`, label, device, identity.Hash([]byte("synthetic access material "+label)),
			identity.Hash([]byte("synthetic refresh material "+label)), n.f.now.Unix()+600, n.f.now.Unix()+900, "fixture nonce "+label)
	}
	f.exec(t, `INSERT INTO identity_refresh_history(hash,session,expires)
	 SELECT refresh_hash,id,refresh_until FROM identity_sessions`)
	// Disposable opaque bytes exercise withdrawal. No provider is contacted.
	f.exec(t, `INSERT INTO identity_overlay_broker
	 (device,reference,version,owner,jkt,namespace,security_epoch,grant_hash,resource,resource_revision,
	  scope_hash,scope,operation,deadline_ms,created_ms,state,dispatched_ms,provider_id,attempts,provider_expires_ms,secret)
	 SELECT d.id,'fixture',1,d.owner,d.jkt,'fixture-'||d.id,1,a.grant_hash,'test-resource',1,
	  'synthetic-scope',decode('00','hex'),'operation-'||d.id,$1,$2,'issued',$3,'provider-'||d.id,1,$4,decode('010203','hex')
	 FROM identity_devices d JOIN identity_accounts a ON a.owner=d.owner`,
		n.f.now.Add(5*time.Minute).UnixMilli(), n.f.now.Add(-time.Minute).UnixMilli(),
		n.f.now.Add(-time.Second).UnixMilli(), n.f.now.Add(time.Hour).UnixMilli())
	f.checkState(t, false)
	return f
}

func (f revocationApplyProbe) checkState(t *testing.T, revoked bool) {
	t.Helper()
	// Test the session flags separately. Lookup also checks the device's active bit.
	var ok bool
	err := fixtureOwner.QueryRowContext(t.Context(), `SELECT
	 (SELECT count(*)=2 AND bool_and(enabled) FROM identity_accounts)
	 AND (SELECT count(*)=3 AND bool_and(approved AND active=(id<>$1 OR NOT $2)) FROM identity_devices)
	 AND (SELECT count(*)=4 AND bool_and(active=(device<>$1 OR NOT $2)) FROM identity_sessions)
	 AND (SELECT count(*)=3 AND bool_and(state='issued' AND retire=(device=$1 AND $2)
	  AND withdraw_key=(device=$1 AND $2)
	  AND CASE WHEN device=$1 AND $2 THEN secret IS NULL ELSE secret IS NOT DISTINCT FROM decode('010203','hex') END)
	  FROM identity_overlay_broker)
	 AND (SELECT count(*)=CASE WHEN $2 THEN 1 ELSE 0 END FROM managed_device_revocation_receipts)
	 AND (EXISTS(SELECT 1 FROM catalog_audit WHERE action=$3 AND outcome='authorized'))=$2`,
		f.n.target.Device, revoked, revocationApplyAction).Scan(&ok)
	if err != nil || !ok {
		t.Fatal("unexpected revocation scope, withdrawal or receipt count", err)
	}
	for label, device := range revocationSessions(f.n.target.Device) {
		for _, kind := range []string{"access", "refresh"} {
			binding, err := f.n.deviceStore.Lookup(t.Context(), "synthetic "+kind+" material "+label, kind == "refresh")
			if err != nil || binding.Session != label || binding.Device != device ||
				binding.Active != (device != f.n.target.Device || !revoked) {
				t.Fatal("old session or unrelated device has incorrect access", err)
			}
		}
	}
}

func (f revocationApplyProbe) allow(t *testing.T, actor, device string) {
	t.Helper()
	f.exec(t, `INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires)
	 VALUES($1,$2,'device',$3,$4)`, actor, revocationApplyAction, device, f.n.f.now.Unix()+600)
}

func (f revocationApplyProbe) review(t *testing.T, device, operation string) map[string]string {
	t.Helper()
	raw := f.call(revocationReadAction, operation, map[string]string{"id": device}, 200)
	var view RevocationStatus
	if identity.Decode(raw, &view, true) != nil || view.Device != device || view.ControlAccess != "active" {
		t.Fatal("expected an active registration before applying revocation")
	}
	return map[string]string{"id": device, "confirmDevice": device, "reviewRequestId": identity.Hash([]byte(operation))}
}

// Move just the synthetic read outside the review interval without sleeping,
// extending credentials or modifying the immutable receipt.
func (f revocationApplyProbe) ageReview(t *testing.T, id string) {
	t.Helper()
	result, err := fixtureOwner.ExecContext(t.Context(), `UPDATE catalog_audit SET observed_at=observed_at-181
	 WHERE actor=$1 AND request_id=$2 AND action=$3 AND outcome='read'`, f.n.actor.ID, id, revocationReadAction)
	if err != nil {
		t.Fatal(err)
	}
	if count, err := result.RowsAffected(); err != nil || count != 1 {
		t.Fatal("expected exactly one prior review", err)
	}
}

func TestRevocationApplyRequiresExactGrantFreshReviewAndMFA(t *testing.T) {
	f := newRevocationApplyProbe(t)
	n := f.n
	device, actor := n.target.Device, n.actor.ID
	const read = "configuration.drafts.read"
	const operation = "inspect lost registration"
	payload := f.review(t, device, operation)
	f.call(revocationApplyAction, "reader only", payload, 403)
	f.exec(t, `INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires)
	 VALUES($1,'*','*','*',$2),($1,$3,'device','*',$2),($1,$3,'*',$4,$2),($1,'*','device',$4,$2)`,
		actor, n.f.now.Unix()+600, revocationApplyAction, device)
	f.call(revocationApplyAction, "wildcards cannot revoke", payload, 403)
	f.exec(t, `DELETE FROM catalog_acl WHERE actor=$1 AND action<>$2`, actor, read)
	f.allow(t, actor, revocationSibling)
	f.call(revocationApplyAction, "exact grant for sibling", payload, 403)
	f.allow(t, actor, device)
	f.exec(t, `DELETE FROM catalog_acl WHERE actor=$1 AND action=$2`, actor, read)
	f.call(revocationApplyAction, "read grant withdrawn since review", payload, 403)
	f.grant(t, "device", device, 600)

	p := &n.f.v.p
	authTime := p.AuthTime
	p.AuthTime = n.f.now.Unix() - 601
	if !bytes.Contains(f.call(revocationApplyAction, "expired assurance", payload, 403),
		[]byte("catalog_reauthentication_required")) {
		t.Fatal("fresh assurance was not required for a scoped operation")
	}
	p.AuthTime = authTime

	// A second operator has both permissions but cannot use the first review.
	subject := p.Subject
	p.Subject = "synthetic-second-operator"
	other := identity.Hash([]byte(p.Issuer + "\x00" + p.Subject))
	f.exec(t, `INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires)
	 VALUES($1,$2,'device',$3,$4)`, other, read, device, n.f.now.Unix()+600)
	f.allow(t, other, device)
	f.call(revocationApplyAction, "cross actor review", payload, 403)
	p.Subject = subject

	for label, malformed := range map[string]map[string]string{
		"incomplete":     {"id": device, "reviewRequestId": payload["reviewRequestId"]},
		"missing review": {"id": device, "confirmDevice": device},
		"bad review":     {"id": device, "confirmDevice": device, "reviewRequestId": "!"},
		"bad id":         {"id": strings.Repeat("x", 65), "confirmDevice": device, "reviewRequestId": payload["reviewRequestId"]},
		"extra":          {"id": device, "confirmDevice": device, "reviewRequestId": payload["reviewRequestId"], "actor": actor},
	} {
		f.call(revocationApplyAction, label, malformed, 400)
	}
	f.call(revocationApplyAction, operation, payload, 403)
	f.call(revocationApplyAction, "not confirmed", map[string]string{
		"id": device, "confirmDevice": revocationSibling, "reviewRequestId": payload["reviewRequestId"],
	}, 403)
	f.call(revocationApplyAction, "no matching review", map[string]string{
		"id": device, "confirmDevice": device, "reviewRequestId": identity.Hash([]byte("missing review")),
	}, 403)
	f.grant(t, "device", revocationSibling, 600)
	sibling := f.review(t, revocationSibling, "inspect another registration")
	f.call(revocationApplyAction, "wrong target for review", map[string]string{
		"id": device, "confirmDevice": device, "reviewRequestId": sibling["reviewRequestId"],
	}, 403)
	f.ageReview(t, payload["reviewRequestId"])
	f.call(revocationApplyAction, "expired review", payload, 403)
	f.checkState(t, false)
}

func TestRevocationApplyWithdrawsOnlyReviewedDeviceAndReplaysOriginalReceipt(t *testing.T) {
	f := newRevocationApplyProbe(t)
	n := f.n
	device := n.target.Device
	f.allow(t, n.actor.ID, device)
	payload := f.review(t, device, "review active registration")
	const operation = "confirm lost device"
	request := identity.Hash([]byte(operation))
	raw, _, _ := configurationCall(t, n, f.c, revocationApplyAction, request, payload)
	started := time.Now().UnixMilli()
	result := f.call(revocationApplyAction, operation, payload, 200)
	var receipt struct {
		Device          string `json:"device"`
		RequestID       string `json:"requestId"`
		ControlAccess   string `json:"controlAccess"`
		RecordedAtMs    int64  `json:"recordedAtMs"`
		ProxyRevocation string `json:"proxyRevocation"`
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(result, &fields) != nil || len(fields) != 5 || identity.Decode(result, &receipt, true) != nil ||
		receipt.Device != device || receipt.RequestID != request || receipt.ControlAccess != "revoked" ||
		receipt.ProxyRevocation != "unsupported" || receipt.RecordedAtMs < started || receipt.RecordedAtMs > time.Now().UnixMilli() {
		t.Fatal("unexpected revocation receipt")
	}
	var matched bool
	err := fixtureOwner.QueryRowContext(t.Context(), `SELECT EXISTS(
	 SELECT 1 FROM managed_device_revocation_receipts r JOIN catalog_audit a
	 ON a.actor=r.actor AND a.target=r.device AND a.request_id=r.request_id AND a.before_hash=r.body_hash
	 WHERE r.actor=$1 AND r.request_id=$2 AND r.device=$3 AND r.body_hash=$4 AND r.recorded_at_ms=$5
	 AND a.action=$6 AND a.service_actor='syn443_control_api' AND a.outcome='authorized'
	 )`, n.actor.ID, request, device, identity.Hash(raw), receipt.RecordedAtMs, revocationApplyAction).Scan(&matched)
	if err != nil || !matched {
		t.Fatal("missing receipt or matching audit for the original bytes", err)
	}
	f.checkState(t, true)
	id := map[string]string{"id": device}
	var view RevocationStatus
	if identity.Decode(f.call(revocationReadAction, "check revoked registration", id, 200), &view, true) != nil ||
		view.ControlAccess != "revoked" || view.NetBirdPeer != "pending" || view.ProxyRevocation != "unsupported" {
		t.Fatal("device retirement was confused with provider confirmation")
	}
	f.call("configuration.inventory.get", "retired inventory", id, 403)
	f.call("configuration.runtime.get", "retired runtime", id, 403)

	// A fresh DPoP proof can recover the exact committed response. Even an
	// equivalent object with a different wire order is a conflicting request.
	reordered := struct {
		ID      string `json:"id"`
		Confirm string `json:"confirmDevice"`
		Review  string `json:"reviewRequestId"`
	}{device, device, payload["reviewRequestId"]}
	otherRaw, _, _ := configurationCall(t, n, f.c, revocationApplyAction, request, reordered)
	if bytes.Equal(raw, otherRaw) {
		t.Fatal("alternate request did not change wire order")
	}
	f.call(revocationApplyAction, operation, reordered, 409)
	f.call(revocationApplyAction, "another request for revoked device", payload, 409)
	f.ageReview(t, payload["reviewRequestId"])
	if !bytes.Equal(result, f.call(revocationApplyAction, operation, payload, 200)) {
		t.Fatal("receipt recovery after review expiry changed the original response")
	}
	f.exec(t, `DELETE FROM catalog_acl WHERE actor=$1 AND action=$2`, n.actor.ID, revocationApplyAction)
	f.call(revocationApplyAction, operation, payload, 403)
	f.checkState(t, true)
}

func TestRevocationApplyKeepsStorageOwnerOnly(t *testing.T) {
	f := newRevocationApplyProbe(t)
	denied := func(db *sql.DB, query string) {
		t.Helper()
		_, err := db.ExecContext(t.Context(), query)
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != "42501" {
			t.Fatal("expected PostgreSQL insufficient privilege for direct operation", err)
		}
	}
	for _, db := range []*sql.DB{fixtureControl, fixtureDevice, fixtureSigner, fixtureSourceWorker, fixtureOverlayWorker} {
		denied(db, `SELECT * FROM public.managed_device_revocation_receipts`)
		denied(db, `INSERT INTO public.managed_device_revocation_receipts DEFAULT VALUES`)
		denied(db, `UPDATE public.managed_device_revocation_receipts SET recorded_at_ms=1 WHERE false`)
		denied(db, `DELETE FROM public.managed_device_revocation_receipts WHERE false`)
		if db != fixtureControl {
			denied(db, `SELECT * FROM public.managed_device_revocation_apply(1,'synthetic-review-identifier',1)`)
		}
	}
	denied(fixtureControl, `UPDATE public.identity_devices SET active=false WHERE false`)
	denied(fixtureControl, `UPDATE public.identity_sessions SET active=false WHERE false`)

	// A genuine review is not the transaction-local apply authorization.
	f.allow(t, f.n.actor.ID, f.n.target.Device)
	payload := f.review(t, f.n.target.Device, "review without apply")
	var audit int64
	if err := fixtureOwner.QueryRowContext(t.Context(), `SELECT id FROM catalog_audit WHERE request_id=$1 AND action=$2`,
		payload["reviewRequestId"], revocationReadAction).Scan(&audit); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := fixtureControl.QueryRowContext(t.Context(), `SELECT count(*) FROM public.managed_device_revocation_apply($1,$2,$3)`,
		audit, payload["reviewRequestId"], time.Now().Unix()+120).Scan(&count); err != nil || count != 0 {
		t.Fatal("read alone authorized a direct operation", err)
	}
	f.checkState(t, false)
}

func TestRevocationApplyRollsBackWhenAuthorityExpiresAtSessionWrite(t *testing.T) {
	f := newRevocationApplyProbe(t)
	n := f.n
	f.allow(t, n.actor.ID, n.target.Device)
	payload := f.review(t, n.target.Device, "review before blocked session write")
	const operation = "blocked session write"
	raw, _, _ := configurationCall(t, n, f.c, revocationApplyAction, identity.Hash([]byte(operation)), payload)
	var envelope invitation.Envelope
	if err := identity.DecodeConfiguration(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	lock, err := fixtureOwner.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	// SHARE allows reads, but stalls the session UPDATE after the device
	// change and broker withdrawal have already run in the same transaction.
	if _, err = lock.ExecContext(ctx, `LOCK TABLE public.identity_sessions IN SHARE MODE`); err != nil {
		_ = lock.Rollback()
		t.Fatal(err)
	}
	start := time.Now()
	var elapsed atomic.Int64
	current := func() time.Time { return start.Add(time.Duration(elapsed.Load()) * time.Second) }
	done := make(chan error, 1)
	go func() {
		defer close(done)
		receipt, err := f.c.applyRevocation(ctx, n.actor.ID, envelope, start.Unix()+60, current, identity.Hash(raw), true)
		if receipt != (RevocationReceipt{}) {
			err = errors.New("receipt returned after authority expired")
		}
		done <- err
	}()
	defer func() {
		cancel()
		_ = lock.Rollback()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("blocked revocation worker still running")
		}
	}()
	deadline := time.Now().Add(3 * time.Second)
	for {
		var waiting bool
		err = lock.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE relation='public.identity_sessions'::regclass
		 AND mode='RowExclusiveLock' AND NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))`).Scan(&waiting)
		if err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case err := <-done:
			t.Fatal("request ended before the session write", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("request never reached session write")
		}
		time.Sleep(5 * time.Millisecond)
	}
	elapsed.Store(60)
	if err = lock.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("expired write was not denied", err)
		}
	case <-ctx.Done():
		t.Fatal("revocation exceeded its bounded duration")
	}
	f.checkState(t, false)
	// The rollback left neither the operation ID nor the original review consumed.
	f.call(revocationApplyAction, operation, payload, 200)
	f.checkState(t, true)
}

func TestRevocationApplyRejectsInactiveScopeAndConcurrentDuplicates(t *testing.T) {
	f := newRevocationApplyProbe(t)
	n := f.n
	device := n.target.Device
	if revocationApplyRoleRestricted(t.Context(), fixtureOwner) {
		t.Fatal("an owner connection was accepted as the restricted API")
	}
	f.allow(t, n.actor.ID, device)
	payload := f.review(t, device, "review before account changes")
	const missing = "synthetic-absent-registration"
	f.grant(t, "device", missing, 600)
	f.allow(t, n.actor.ID, missing)
	f.call(revocationReadAction, "inspect absent registration", map[string]string{"id": missing}, 403)
	f.call(revocationApplyAction, "absent registration with exact grants", map[string]string{
		"id": missing, "confirmDevice": missing, "reviewRequestId": payload["reviewRequestId"],
	}, 403)

	var validUntil int64
	if err := fixtureOwner.QueryRowContext(t.Context(), `SELECT valid_until FROM identity_accounts WHERE owner=$1`,
		n.target.Owner).Scan(&validUntil); err != nil {
		t.Fatal(err)
	}
	f.exec(t, `UPDATE identity_accounts SET enabled=false WHERE owner=$1`, n.target.Owner)
	f.call(revocationApplyAction, "disabled account after review", payload, 403)
	f.exec(t, `UPDATE identity_accounts SET enabled=true,valid_until=$2 WHERE owner=$1`, n.target.Owner, n.f.now.Unix()-1)
	f.call(revocationApplyAction, "expired account after review", payload, 403)
	f.exec(t, `UPDATE identity_accounts SET valid_until=$2 WHERE owner=$1`, n.target.Owner, validUntil)
	f.checkState(t, false)

	// Prepare both signed requests before starting any goroutine. Each must
	// consume a distinct proof on the real HTTP path for identical wire bytes.
	payload = f.review(t, device, "review after account restoration")
	request := identity.Hash([]byte("concurrent revocation"))
	raw, token, first := configurationCall(t, n, f.c, revocationApplyAction, request, payload)
	copyRaw, copyToken, second := configurationCall(t, n, f.c, revocationApplyAction, request, payload)
	if !bytes.Equal(raw, copyRaw) || token != copyToken || first == second {
		t.Fatal("duplicate fixture requires identical requests and two proofs")
	}
	api, _ := configurationHTTPCaller(t, n, f.c)
	api.Clock = time.Now
	api.Configurations = f.c.ControlAction
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	lock, err := fixtureOwner.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	defer func() {
		cancel()
		_ = lock.Rollback()
		workers.Wait()
	}()
	// Allow both transactions to validate their permissions, but prevent
	// either from entering the owner function until both reach the audit.
	if _, err = lock.ExecContext(ctx, `LOCK TABLE public.catalog_audit IN SHARE MODE`); err != nil {
		t.Fatal(err)
	}
	replies := [2]*httptest.ResponseRecorder{httptest.NewRecorder(), httptest.NewRecorder()}
	for i, proof := range []string{first, second} {
		req := httptest.NewRequestWithContext(ctx, "POST", f.c.Origin+"/v1/control/action", bytes.NewReader(raw))
		req.RemoteAddr = "127.0.0.1:8000"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "DPoP "+token)
		req.Header.Set("DPoP", proof)
		workers.Go(func() { api.ServeHTTP(replies[i], req) })
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		var waiting int
		err = lock.QueryRowContext(ctx, `SELECT count(DISTINCT pid) FROM pg_locks WHERE relation='public.catalog_audit'::regclass
		 AND mode='RowExclusiveLock' AND NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid))`).Scan(&waiting)
		if err != nil {
			t.Fatal(err)
		}
		if waiting == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("both revocations did not reach the audit concurrently")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err = lock.Commit(); err != nil {
		t.Fatal(err)
	}
	workers.Wait()
	var receipt RevocationReceipt
	if replies[0].Code != 200 || replies[1].Code != 200 || !bytes.Equal(replies[0].Body.Bytes(), replies[1].Body.Bytes()) ||
		identity.Decode(replies[0].Body.Bytes(), &receipt, true) != nil || receipt.Device != device ||
		receipt.RequestID != request || receipt.ControlAccess != "revoked" || receipt.RecordedAtMs <= 0 ||
		receipt.ProxyRevocation != "unsupported" {
		t.Fatal("concurrent duplicate did not return the same successful receipt", replies[0].Code, replies[1].Code)
	}
	var matches int
	err = fixtureOwner.QueryRowContext(t.Context(), `SELECT count(*) FROM managed_device_revocation_receipts
	 WHERE actor=$1 AND request_id=$2 AND device=$3 AND body_hash=$4 AND recorded_at_ms=$5`,
		n.actor.ID, request, device, identity.Hash(raw), receipt.RecordedAtMs).Scan(&matches)
	if err != nil || matches != 1 {
		t.Fatal("concurrent replies do not match one persisted receipt", err)
	}
	f.checkState(t, true)
}
