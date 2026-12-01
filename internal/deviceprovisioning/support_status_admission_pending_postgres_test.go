//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

func pendingStatusCommand(t *testing.T, f *statusRuntimeAdmissionFixture, request string, ttl int) (supportstatus.Command, []byte) {
	t.Helper()
	raw, _ := f.call(t, supportstatus.RequestGrant, request, f.request(ttl), http.StatusOK)
	var view supportstatus.Metadata
	if identity.Decode(raw, &view, true) != nil {
		t.Fatal("invalid admitted metadata")
	}
	var command []byte
	if err := fixtureOwner.QueryRow(`SELECT command FROM managed_support_status_commands WHERE id=$1`, view.CommandID).Scan(&command); err != nil {
		t.Fatal(err)
	}
	decoded, err := supportstatus.DecodeCommand(command)
	if err != nil {
		t.Fatal(err)
	}
	if view.State != "requested" || view.CommandID != decoded.CommandID || view.TargetDevice != decoded.TargetDevice ||
		view.RequestedAtMs != decoded.RequestedAtMs || view.ExpiresAtMs != decoded.ExpiresAtMs {
		t.Fatal("returned metadata differs from stored command identity or lifetime")
	}
	return decoded, raw
}

func pendingStatusAdvance(f *statusRuntimeAdmissionFixture, at time.Time) {
	f.n.f.now = at
	f.n.f.v.p.AuthTime, f.n.f.v.p.Expires = at.Unix(), at.Add(5*time.Minute).Unix()
}

func TestSupportStatusAdmissionPendingCapPreservesExactRetryAndDeviceScope(t *testing.T) {
	f := newStatusRuntimeAdmissionFixture(t)
	command, first := pendingStatusCommand(t, f, f.createID, 300)
	var before string
	if err := fixtureOwner.QueryRow(`SELECT receipt_hash FROM managed_support_status_admissions WHERE command_id=$1`, command.CommandID).Scan(&before); err != nil {
		t.Fatal(err)
	}
	f.call(t, supportstatus.RequestGrant, identity.Hash([]byte("synthetic second pending request")), f.request(300), http.StatusConflict)
	retry, _ := f.call(t, supportstatus.RequestGrant, f.createID, f.request(300), http.StatusOK)
	if !bytes.Equal(first, retry) {
		t.Fatal("full pending slot changed exact established retry")
	}
	var after string
	if err := fixtureOwner.QueryRow(`SELECT receipt_hash FROM managed_support_status_admissions WHERE command_id=$1`, command.CommandID).Scan(&after); err != nil || before != after {
		t.Fatal("retry replaced original proof lineage")
	}
	if commands, admissions, allowed := statusAdmissionCounts(t); commands != 1 || admissions != 1 || allowed != 2 {
		t.Fatal("cap conflict inserted another command or changed accepted audit count")
	}
	// The limit belongs to the device, not to the current operator's grant.
	f.n.f.v.p.Subject = "synthetic-second-pending-operator"
	f.n.actor.ID = identity.Hash([]byte(f.n.f.v.p.Issuer + "\x00" + f.n.f.v.p.Subject))
	f.grant(t, supportstatus.RequestGrant, command.TargetDevice, f.n.f.now.Add(time.Hour))
	f.call(t, supportstatus.RequestGrant, identity.Hash([]byte("synthetic other operator pending request")), f.request(300), http.StatusConflict)
	var conflicts int
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_audit WHERE action='support.status.request' AND outcome='conflict'`).Scan(&conflicts); err != nil || conflicts != 2 {
		t.Fatal("per-device conflicts lost the ordinary closed audit path")
	}
	// A different approved synthetic device has its own slot, even for this actor.
	other := "synthetic-second-status-device"
	jkt, err := identity.PublicJWK(&f.n.f.key.PublicKey).Thumbprint()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = fixtureOwner.Exec(`INSERT INTO identity_devices(id,owner,jkt,request_body,receipt,approved) VALUES($1,$2,$3,$4,$5,true)`, other, f.n.target.Owner, jkt, []byte("synthetic device request"), []byte("synthetic device receipt")); err != nil {
		t.Fatal(err)
	}
	f.grant(t, supportstatus.RequestGrant, other, f.n.f.now.Add(time.Hour))
	request := f.request(300)
	request.TargetDevice = other
	f.call(t, supportstatus.RequestGrant, identity.Hash([]byte("synthetic different device request")), request, http.StatusOK)
	if commands, admissions, _ := statusAdmissionCounts(t); commands != 2 || admissions != 2 {
		t.Fatal("pending cap was global instead of per device")
	}
}

func TestSupportStatusAdmissionPendingCapReleasesOnlyIneligibleCommands(t *testing.T) {
	for _, change := range []string{"command-deadline", "admission-deadline", "canceled", "completed", "original-regrant", "epoch", "device-floor"} {
		t.Run(change, func(t *testing.T) {
			f := newStatusRuntimeAdmissionFixture(t)
			ttl := 900
			if change == "command-deadline" {
				ttl = 60
			}
			command, first := pendingStatusCommand(t, f, f.createID, ttl)
			pendingStatusAdvance(f, time.UnixMilli(command.RequestedAtMs+3000))
			var advancedDeviceFloor int64
			switch change {
			case "command-deadline", "admission-deadline":
				var until int64
				if err := fixtureOwner.QueryRow(`SELECT admission_until_ms FROM managed_support_status_admissions WHERE command_id=$1`, command.CommandID).Scan(&until); err != nil {
					t.Fatal(err)
				}
				if change == "command-deadline" {
					// The catalog clock persists whole Unix seconds while the
					// original command's returned expiry has millisecond precision.
					// Inject the first representable time at or after that expiry.
					expiry := time.UnixMilli(command.ExpiresAtMs)
					at := expiry.Truncate(time.Second)
					if at.Before(expiry) {
						at = at.Add(time.Second)
					}
					if at.UnixMilli() >= until {
						t.Fatal("fixture reached admission deadline instead of command deadline")
					}
					pendingStatusAdvance(f, at)
				} else if until < command.ExpiresAtMs {
					pendingStatusAdvance(f, time.UnixMilli(until))
				} else {
					t.Fatal("fixture failed to separate command and admission deadlines")
				}
			case "canceled", "completed":
				operator, err := NewSupportStatusOperator(f.control.Store, func(context.Context) (int64, error) { return f.head.Load(), nil })
				if err != nil {
					t.Fatal(err)
				}
				f.control.SupportStatus = operator
				if change == "canceled" {
					f.grant(t, supportstatus.CancelGrant, command.TargetDevice, f.n.f.now.Add(time.Hour))
					f.call(t, supportstatus.CancelGrant, identity.Hash([]byte("synthetic cap release cancel")), f.address(command.TargetDevice, command.CommandID), http.StatusOK)
				} else {
					fixture := &statusRuntimeOperatorFixture{statusRuntimeAdmissionFixture: f, operator: operator, command: command}
					fixture.accepted(t, false, false)
				}
			case "original-regrant":
				if _, err := fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1 AND action='support.status.request' AND target_id=$2`, f.n.actor.ID, command.TargetDevice); err != nil {
					t.Fatal(err)
				}
				f.grant(t, supportstatus.RequestGrant, command.TargetDevice, f.n.f.now.Add(time.Hour))
			case "epoch":
				f.head.Store(8)
				supportStatusAuthorityEpoch(t, fixtureOwner, 8)
			case "device-floor":
				// A real device revoke permanently deactivates the identity.
				// Advance the same private sequence used by its schema trigger
				// through the fixture owner to isolate floor staleness on a live
				// device. Restricted request roles cannot make this update.
				if err := fixtureOwner.QueryRow(`UPDATE public.managed_support_status_device_floors
				 SET floor=nextval('public.managed_support_status_authority_sequence'::regclass)
				 WHERE device=$1 RETURNING floor`, command.TargetDevice).Scan(&advancedDeviceFloor); err != nil ||
					advancedDeviceFloor <= command.RevocationFloor {
					t.Fatal("fixture did not advance the effective revocation floor", err)
				}
			}
			newID := identity.Hash([]byte("synthetic slot after " + change))
			replacement, _ := pendingStatusCommand(t, f, newID, 300)
			if commands, admissions, _ := statusAdmissionCounts(t); commands != 2 || admissions != 2 {
				t.Fatal("ineligible old command still occupied pending slot")
			}
			if change == "device-floor" {
				if replacement.TargetDevice != command.TargetDevice || replacement.KeyThumbprint != command.KeyThumbprint ||
					replacement.AuthorizationBinding != command.AuthorizationBinding || replacement.SecurityEpoch != command.SecurityEpoch ||
					replacement.RevocationFloor != advancedDeviceFloor {
					t.Fatal("floor transition changed device binding or failed to stamp the new floor")
				}
				f.call(t, supportstatus.RequestGrant, f.createID, f.request(ttl), http.StatusForbidden)
			}
			if change == "command-deadline" || change == "admission-deadline" {
				// An exact old request remains a lookup, even while a newer command
				// occupies the only live slot; its old timestamps are never revived.
				retry, _ := f.call(t, supportstatus.RequestGrant, f.createID, f.request(ttl), http.StatusOK)
				if !bytes.Equal(first, retry) {
					t.Fatal("old exact retry acquired a new TTL after slot release")
				}
			}
		})
	}
}

func TestSupportStatusAdmissionPendingCapSerializesConcurrentRequestIDs(t *testing.T) {
	f := newStatusRuntimeAdmissionFixture(t)
	f.createID = identity.Hash([]byte("synthetic pending concurrent first"))
	first, sealedFirst := f.input(t)
	f.createID = identity.Hash([]byte("synthetic pending concurrent second"))
	second, sealedSecond := f.input(t)
	tx, err := fixtureControl.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var ownerPID int
	if err = tx.QueryRow(`SELECT pg_backend_pid()`).Scan(&ownerPID); err != nil {
		t.Fatal(err)
	}
	if _, err = f.admission.Request(t.Context(), tx, first, sealedFirst); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		other, e := fixtureControl.BeginTx(ctx, nil)
		if e != nil {
			done <- e
			return
		}
		defer other.Rollback()
		_, e = f.admission.Request(ctx, other, second, sealedSecond)
		done <- e
	}()
	deadline := time.Now().Add(3 * time.Second)
	for {
		var waiting bool
		if err = fixtureOwner.QueryRow(`SELECT EXISTS(SELECT 1 FROM pg_stat_activity a WHERE $1=ANY(pg_blocking_pids(a.pid)) AND a.wait_event='advisory')`, ownerPID).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case e := <-done:
			t.Fatal("second new ID did not wait for per-device pending fence", e)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("second command never waited on the real device admission lock")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err = f.control.finishSupportStatusOperator(t.Context(), tx, first, func() time.Time { return f.n.f.now.Add(time.Second) }, first.UntilMs, "allowed", nil); err != nil {
		t.Fatal(err)
	}
	if err = <-done; !errors.Is(err, enrollment.ErrConflict) {
		t.Fatal("concurrent different ID exceeded one pending slot", err)
	}
	if commands, admissions, allowed := statusAdmissionCounts(t); commands != 1 || admissions != 1 || allowed != 1 {
		t.Fatal("concurrent pending admission cardinality exceeded its bound")
	}
}

func TestSupportStatusAdmissionPendingCapRetainsRoleAndIsolationBoundary(t *testing.T) {
	f := newStatusRuntimeAdmissionFixture(t)
	scope, sealed := f.input(t)
	for name, db := range map[string]*sql.DB{"device": fixtureDevice, "publisher": fixtureSigner, "source": fixtureSourceWorker, "owner": fixtureOwner} {
		t.Run(name, func(t *testing.T) {
			if _, err := db.Exec(`SELECT * FROM managed_support_status_admit($1,$2,$3,$4,300,$5,$6,$7,7,$8)`, scope.Actor, scope.RequestID, scope.TargetDevice, scope.PayloadHash, scope.AcceptedAtMs, scope.UntilMs, sealed, scope.ObservedAtMs); err == nil {
				t.Fatal("non-control session bypassed bounded admission")
			}
		})
	}
	tx, err := fixtureControl.BeginTx(t.Context(), &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.admission.Request(t.Context(), tx, scope, sealed); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("snapshot isolation could create from a stale pending count", err)
	}
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	_, first := pendingStatusCommand(t, f, f.createID, 300)
	tx, err = fixtureControl.BeginTx(t.Context(), &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	view, err := f.admission.Request(t.Context(), tx, scope, sealed)
	var original supportstatus.Metadata
	if err != nil || json.Unmarshal(first, &original) != nil || view != original {
		t.Fatal("existing exact lookup incorrectly consumed pending capacity", err)
	}
	var direct bool
	if err = fixtureControl.QueryRow(`SELECT has_table_privilege(current_user,'managed_support_status_commands','INSERT,UPDATE,DELETE') OR has_any_column_privilege(current_user,'managed_support_status_commands','INSERT,UPDATE')`).Scan(&direct); err != nil || direct {
		t.Fatal("pending cap introduced direct runtime mutation privileges")
	}
}
