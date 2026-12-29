//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestRevocationStatusRequiresDeviceReadAndReturnsOnlyFiveFields(t *testing.T) {
	n, c := runtimeViewFixture(t)
	seedConfigurationDevice(t, storedLayersFixture{n: n}, "other-device", true)
	seedConfigurationDevice(t, storedLayersFixture{n: n}, "pending-device", false)
	if _, err := fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1`, n.actor.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := fixtureOwner.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires)
	 VALUES($1,'configuration.drafts.read','device',$2,$3)`, n.actor.ID, n.target.Device, n.f.now.Unix()+300); err != nil {
		t.Fatal(err)
	}
	api, call := configurationHTTPCaller(t, n, c)
	api.Configurations = c.ControlAction
	payload := map[string]string{"id": n.target.Device}
	check := func(access string) {
		t.Helper()
		body := call(revocationReadAction, "revocation "+access, payload, 200)
		var view RevocationStatus
		var fields map[string]json.RawMessage
		if json.Unmarshal(body, &fields) != nil || len(fields) != 5 || identity.Decode(body, &view, true) != nil ||
			view.Device != n.target.Device || view.ControlAccess != access || view.NetBirdPeer != "untracked" ||
			view.ProxyRevocation != "unsupported" || view.ObservedAtMs < n.f.now.UnixMilli() ||
			view.ObservedAtMs >= n.f.v.p.Expires*1000 {
			t.Fatal("incorrect registration metadata or extra fields")
		}
		if strings.Contains(fmt.Sprintf("%v %#v", view, view), n.target.Device) {
			t.Fatal("revocation metadata leaked in diagnostics")
		}
	}
	check("active")
	if _, err := fixtureOwner.Exec(`UPDATE identity_devices SET active=false WHERE id=$1`, n.target.Device); err != nil {
		t.Fatal(err)
	}
	check("revoked")
	call("configuration.inventory.get", "revoked inventory", payload, 403)
	call("configuration.runtime.get", "revoked runtime", payload, 403)
	if !bytes.Equal(call(revocationReadAction, "outside grant", map[string]string{"id": "other-device"}, 403),
		call(revocationReadAction, "unknown device", map[string]string{"id": "unknown-device"}, 403)) {
		t.Fatal("foreign device existence disclosed")
	}
	if _, err := fixtureOwner.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires)
		VALUES($1,'configuration.drafts.read','device','pending-device',$2)`, n.actor.ID, n.f.now.Unix()+300); err != nil {
		t.Fatal(err)
	}
	call(revocationReadAction, "unapproved", map[string]string{"id": "pending-device"}, 403)
	call(revocationReadAction, "unexpected field", map[string]string{"id": n.target.Device, "actor": n.actor.ID}, 400)
	raw, token, proof := configurationCall(t, n, c, revocationReadAction, identity.Hash([]byte("invalid proof")), payload)
	if _, err := c.Dispatch(t.Context(), token, "wrong-proof", raw, n.f.now); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("missing operator proof accepted")
	}
	n.f.v.p.Subject = "unrelated-operator"
	if _, err := c.Dispatch(t.Context(), token, proof, raw, n.f.now); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("another principal inherited a device grant")
	}
	var count, audit int64
	if err := fixtureOwner.QueryRow(`SELECT count(*),max(id) FROM catalog_audit WHERE actor=$1
	 AND action='configuration.revocation.get' AND target=$2 AND outcome='read' AND service_actor='syn443_control_api'`,
		n.actor.ID, n.target.Device).Scan(&count, &audit); err != nil || count != 2 {
		t.Fatal("unexpected audit record count", err)
	}
	var value sql.NullString
	if err := fixtureControl.QueryRow(`SELECT public.managed_device_revocation_peer($1)`, audit).Scan(&value); err != nil || value.Valid {
		t.Fatal("old audit authorized a new read", err)
	}
	tx, err := fixtureControl.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := tx.QueryRow(`INSERT INTO catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
	 VALUES($1,'configuration.revocation.get','other-device',$2,$3,'','','read') RETURNING id`,
		n.actor.ID, identity.Hash([]byte("synthetic forbidden audit")), n.f.now.Unix()).Scan(&audit); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(`SELECT public.managed_device_revocation_peer($1)`, audit).Scan(&value); err != nil || value.Valid {
		t.Fatal("audit bypassed per-device SQL grant", err)
	}
}

func TestRevocationStatusSummarizesEveryBrokerOperation(t *testing.T) {
	n, c := runtimeViewFixture(t)
	api, call := configurationHTTPCaller(t, n, c)
	api.Configurations = c.ControlAction
	created := n.f.now.Add(-time.Minute)
	dispatched := created.Add(time.Second)
	expires := dispatched.Add(24 * time.Hour).UnixMilli()
	seedOperation := func(ref, state string, used int, evidence, retire bool, attempts int, providerExpiry int64) {
		t.Helper()
		var proof []byte
		if evidence {
			proof = bytes.Repeat([]byte("synthetic-private-proof"), 3)
		}
		_, err := fixtureOwner.Exec(`INSERT INTO identity_overlay_broker
		(device,reference,version,owner,jkt,namespace,security_epoch,grant_hash,resource,resource_revision,
		 scope_hash,scope,operation,deadline_ms,created_ms,state,dispatched_ms,provider_id,provider_used,peer_evidence,retire,
		 attempts,provider_expires_ms)
		 SELECT d.id,$2,1,d.owner,d.jkt,'synthetic-namespace-'||$2,1,a.grant_hash,'test-resource',1,
		 'synthetic-scope',decode('00','hex'),'test-operation-'||$2,$3,$8,$4,
		 CASE WHEN $4='queued' THEN 0 ELSE $9::bigint END,
		 CASE WHEN $4 IN ('queued','dispatched','uncertain') THEN '' ELSE 'provider-object-'||$2 END,$5,$6,$7,
		 $10,CASE WHEN $4 IN ('queued','dispatched','uncertain') THEN 0 ELSE $11::bigint END
		 FROM identity_devices d JOIN identity_accounts a ON a.owner=d.owner WHERE d.id=$1`,
			n.target.Device, ref, created.Add(5*time.Minute).UnixMilli(), state, used, proof, retire,
			created.UnixMilli(), dispatched.UnixMilli(), attempts, providerExpiry)
		if err != nil {
			t.Fatal(err)
		}
	}
	seed := func(ref, state string, used int, evidence, retire bool) {
		t.Helper()
		attempts := map[string]int{"queued": 0, "dispatched": 1, "uncertain": 1, "issued": 1, "disabled": 2,
			"registered": 2, "established": 3, "retired": 4}
		seedOperation(ref, state, used, evidence, retire, attempts[state], expires)
	}
	check := func(label, access, want string) {
		t.Helper()
		raw := call(revocationReadAction, label, map[string]string{"id": n.target.Device}, 200)
		var result RevocationStatus
		if identity.Decode(raw, &result, true) != nil || result.Device != n.target.Device ||
			result.ControlAccess != access || result.NetBirdPeer != want || result.ProxyRevocation != "unsupported" {
			t.Fatal("unexpected broker summary", label)
		}
	}
	seed("unused", "retired", 0, false, true)
	check("unused retirement", "active", "never_issued")
	seed("old", "retired", 1, true, true)
	check("prior confirmed", "active", "confirmed")
	// New enrollment is also pending on an active device, even with no
	// retirement request. A previous deletion cannot describe this peer.
	for _, state := range []string{"queued", "dispatched", "uncertain", "issued", "disabled"} {
		seed("current-attempt", state, 0, false, false)
		check("current "+state, "active", "pending")
		if _, err := fixtureOwner.Exec(`DELETE FROM identity_overlay_broker WHERE device=$1 AND reference='current-attempt'`, n.target.Device); err != nil {
			t.Fatal(err)
		}
	}
	// A valid historical retirement must not hide another operation with
	// missing dispatch evidence, even if it has an apparent peer receipt.
	for _, state := range []string{"registered", "established", "retired"} {
		for _, missing := range []string{"claim", "expiry"} {
			attempts, expiry := 4, expires
			if missing == "claim" {
				attempts = 0
			} else {
				expiry = 0
			}
			seedOperation("incomplete", state, 1, true, state == "retired", attempts, expiry)
			check(state+" without "+missing, "active", "blocked")
			if _, err := fixtureOwner.Exec(`DELETE FROM identity_overlay_broker WHERE reference='incomplete'`); err != nil {
				t.Fatal(err)
			}
		}
	}
	seed("live", "established", 1, true, false)
	check("current peer", "active", "managed")
	if _, err := fixtureOwner.Exec(`UPDATE identity_devices SET active=false WHERE id=$1`, n.target.Device); err != nil {
		t.Fatal(err)
	}
	check("awaiting deletion", "revoked", "pending")
	if _, err := fixtureOwner.Exec(`UPDATE identity_overlay_broker SET state='retired', attempts=attempts+1 WHERE reference='live'`); err != nil {
		t.Fatal(err)
	}
	check("all owned peers removed", "revoked", "confirmed")
	for _, state := range []string{"queued", "dispatched", "uncertain", "issued", "disabled", "registered"} {
		used := 0
		if state == "disabled" || state == "registered" {
			used = 1
		}
		seed("later", state, used, state == "registered", true)
		check("later "+state, "revoked", "pending")
		if _, err := fixtureOwner.Exec(`DELETE FROM identity_overlay_broker WHERE reference='later'`); err != nil {
			t.Fatal(err)
		}
	}
	seed("failed", "retired", 1, true, true)
	if _, err := fixtureOwner.Exec(`UPDATE identity_overlay_broker SET error_code='provider_unavailable' WHERE reference='failed'`); err != nil {
		t.Fatal(err)
	}
	check("invalid retirement evidence", "revoked", "blocked")
	if _, err := fixtureOwner.Exec(`DELETE FROM identity_overlay_broker WHERE reference='failed'`); err != nil {
		t.Fatal(err)
	}
	seed("unproven", "retired", 1, false, true)
	check("used without peer evidence", "revoked", "blocked")
	seed("unresolved", "uncertain", 0, false, true)
	check("blocked dominates unknown", "revoked", "blocked")
}

func TestRevocationStatusRejectsExpiredAuthorityAndUnsafeRole(t *testing.T) {
	n, c := runtimeViewFixture(t)
	if _, err := fixtureControl.Exec(`SELECT state FROM identity_overlay_broker`); err == nil {
		t.Fatal("control has direct broker access")
	}
	for _, db := range []*sql.DB{fixtureDevice, fixtureSourceWorker, fixtureSigner} {
		if _, err := db.Exec(`SELECT public.managed_device_revocation_peer(1)`); err == nil {
			t.Fatal("another runtime role can invoke the projection")
		}
	}
	if _, err := fixtureOwner.Exec(`REVOKE EXECUTE ON FUNCTION public.managed_device_revocation_peer(bigint) FROM syn443_control_api`); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := fixtureOwner.Exec(`GRANT EXECUTE ON FUNCTION public.managed_device_revocation_peer(bigint) TO syn443_control_api`); err != nil {
			t.Error(err)
		}
	}()
	if !errors.Is(ConfigurationRuntimeRole(t.Context(), fixtureControl, false), enrollment.ErrDenied) {
		t.Fatal("missing projection grant escaped startup")
	}
	if _, err := fixtureOwner.Exec(`GRANT EXECUTE ON FUNCTION public.managed_device_revocation_peer(bigint) TO syn443_control_api`); err != nil {
		t.Fatal(err)
	}
	if err := ConfigurationRuntimeRole(t.Context(), fixtureControl, false); err != nil {
		t.Fatal(err)
	}
	if _, err := fixtureOwner.Exec(`UPDATE catalog_acl SET expires=$1 WHERE actor=$2`, n.f.now.Unix()+60, n.actor.ID); err != nil {
		t.Fatal(err)
	}
	lock, err := fixtureOwner.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Rollback()
	if _, err = lock.Exec(`LOCK TABLE catalog_audit IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	request := identity.Hash([]byte("revocation read blocked at audit"))
	var elapsed atomic.Int64
	now := func() time.Time { return n.f.now.Add(time.Duration(elapsed.Load()) * time.Second) }
	done := make(chan error, 1)
	go func() {
		result, err := c.revocationStatus(t.Context(), n.actor.ID, n.target.Device, request, n.f.now.Unix()+120, now)
		if result != (RevocationStatus{}) {
			err = errors.New("expired status escaped")
		}
		done <- err
	}()
	deadline := time.Now().Add(3 * time.Second)
	for {
		var waiting bool
		err = fixtureOwner.QueryRow(`SELECT EXISTS(SELECT 1 FROM pg_locks WHERE relation='public.catalog_audit'::regclass
		 AND mode='RowExclusiveLock' AND NOT granted)`).Scan(&waiting)
		if err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("status read never reached audit lock")
		}
		time.Sleep(5 * time.Millisecond)
	}
	elapsed.Store(60)
	if err = lock.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-done:
		if !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("expired ACL did not block status", err)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("status request did not honor its time bound")
	}
	var rows int
	if err = fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_audit WHERE request_id=$1`, request).Scan(&rows); err != nil || rows != 0 {
		t.Fatal("expired read committed audit", err)
	}
}
