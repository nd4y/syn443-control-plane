//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

type statusRuntimeOperatorFixture struct {
	*statusRuntimeAdmissionFixture
	operator *SQLSupportStatusOperator
	command  supportstatus.Command
}

func newStatusRuntimeOperatorFixture(t *testing.T, originalSeconds ...int) *statusRuntimeOperatorFixture {
	t.Helper()
	f := &statusRuntimeOperatorFixture{statusRuntimeAdmissionFixture: newStatusRuntimeAdmissionFixture(t)}
	// The real TestMain migration must install these fragments. A fixture-only
	// install could hide missing integration; constructors must not apply roles.
	if !strings.Contains(ConfigurationSchema, supportStatusRuntimeSchema) || !strings.Contains(ConfigurationRoles, supportStatusRuntimeRoles) {
		t.Fatal("operator SQL is absent from the integrating owner migration")
	}
	var err error
	f.operator, err = NewSupportStatusOperator(f.control.Store, func(context.Context) (int64, error) { return f.head.Load(), nil })
	if err != nil {
		t.Fatal(err)
	}
	f.control.SupportStatus = f.operator
	if len(originalSeconds) != 0 {
		if _, err = fixtureOwner.Exec(`UPDATE catalog_acl SET expires=$3 WHERE actor=$1 AND action='support.status.request' AND target_kind='device' AND target_id=$2`,
			f.n.actor.ID, f.n.target.Device, f.n.f.now.Add(time.Duration(originalSeconds[0])*time.Second).Unix()); err != nil {
			t.Fatal(err)
		}
	}
	f.call(t, supportstatus.RequestGrant, f.createID, f.request(300), http.StatusOK)
	var raw []byte
	if err = fixtureOwner.QueryRow(`SELECT command FROM managed_support_status_commands`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	f.command, err = supportstatus.DecodeCommand(raw)
	if err != nil {
		t.Fatal(err)
	}
	f.advance(time.UnixMilli(f.command.RequestedAtMs + 3000))
	return f
}

func (f *statusRuntimeOperatorFixture) advance(now time.Time) {
	f.n.f.now = now
	f.n.f.v.p.AuthTime, f.n.f.v.p.Expires = now.Unix(), now.Add(5*time.Minute).Unix()
}

func (f *statusRuntimeOperatorFixture) scope(grant string) SupportStatusOperatorScope {
	return SupportStatusOperatorScope{Actor: f.n.actor.ID, RequestID: identity.Hash([]byte("synthetic-runtime-operator-" + grant)),
		Grant: grant, TargetDevice: f.command.TargetDevice, CommandID: f.command.CommandID,
		ObservedAtMs: f.n.f.now.UnixMilli(), UntilMs: f.n.f.now.Add(time.Hour).UnixMilli()}
}

func (f *statusRuntimeOperatorFixture) allow(t *testing.T, grants ...string) {
	t.Helper()
	for _, grant := range grants {
		f.grant(t, grant, f.command.TargetDevice, f.n.f.now.Add(time.Hour))
	}
}

// Seed an already accepted synthetic row under owner authority. This is not a
// device upload fixture: real signing/model validation is followed by the same
// deferred permit/result/state constraints exercised by the storage suite.
func (f *statusRuntimeOperatorFixture) complete(t *testing.T, tx *sql.Tx, corruptDigest bool, active bool) supportstatus.Result {
	t.Helper()
	command := f.command
	issued := time.UnixMilli(command.RequestedAtMs + 1000)
	var authorityUntil int64
	if err := tx.QueryRow(`SELECT LEAST(a.valid_until,acl.expires)*1000 FROM identity_devices d JOIN identity_accounts a ON a.owner=d.owner
	 JOIN catalog_acl acl ON acl.actor=$1 AND acl.action='support.status.request' AND acl.target_kind='device' AND acl.target_id=d.id WHERE d.id=$2`, f.n.actor.ID, command.TargetDevice).Scan(&authorityUntil); err != nil {
		t.Fatal(err)
	}
	approval, err := policy.IssueSupportStatusApproval(command, f.n.actor.ID, "config-fixture", f.n.f.key, authorityUntil, issued)
	if err != nil {
		t.Fatal(err)
	}
	permit, err := policy.IssueSupportStatusPermit(command, f.n.actor.ID, approval,
		map[string]*ecdsa.PublicKey{"config-fixture": &f.n.f.key.PublicKey}, "policy-fixture", f.n.f.phone, authorityUntil, issued)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := policy.VerifySupportStatusPermit(permit, command, map[string]*ecdsa.PublicKey{"policy-fixture": &f.n.f.phone.PublicKey}, issued)
	if err != nil {
		t.Fatal(err)
	}
	requestHash, _ := supportstatus.RequestHash(command)
	result := supportstatus.Result{SchemaVersion: 1, Action: supportstatus.Action, CommandID: command.CommandID,
		RequestHash: requestHash, PermitHash: identity.Hash([]byte(permit)), CapturedAfterMs: issued.UnixMilli() + 500,
		CapturedBeforeMs: issued.UnixMilli() + 700,
		Snapshot:         supportstatus.Snapshot{Build: 77, Phase: "off", EngineKnown: true, Network: "wifi"}}
	if active {
		result.Snapshot.Phase, result.Snapshot.EngineActive = "online", true
		if err = tx.QueryRow(`SELECT revision FROM identity_devices WHERE id=$1`, command.TargetDevice).Scan(&result.Snapshot.PolicyRevision); err != nil {
			t.Fatal(err)
		}
	}
	accepted := command.RequestedAtMs + 2000
	if err = supportstatus.ValidateResultForCommand(result, claims, command, result.PermitHash, accepted); err != nil {
		t.Fatal(err)
	}
	hash, _ := supportstatus.ResultHash(result)
	if corruptDigest {
		hash = identity.Hash([]byte("synthetic mismatched accepted digest"))
	}
	if _, err = tx.Exec(`INSERT INTO managed_support_status_permits(command_id,approval,approval_hash,permit,permit_hash,issued_at_ms,expires_at_ms) VALUES($1,$2,$3,$4,$5,$6,$7)`, command.CommandID, []byte(approval), identity.Hash([]byte(approval)), []byte(permit), result.PermitHash, issued.UnixMilli(), claims.ExpiresAtMs); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(`INSERT INTO managed_support_status_results(command_id,result_hash,permit_hash,result,accepted_at_ms) VALUES($1,$2,$3,$4,$5)`, command.CommandID, hash, result.PermitHash, statusWire(result), accepted); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(`UPDATE managed_support_status_commands SET state='completed' WHERE id=$1`, command.CommandID); err != nil {
		t.Fatal(err)
	}
	return result
}

func (f *statusRuntimeOperatorFixture) accepted(t *testing.T, corrupt, active bool) supportstatus.Result {
	t.Helper()
	tx, err := fixtureOwner.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	result := f.complete(t, tx, corrupt, active)
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestSupportStatusRuntimeOperatorSeparatesMetadataResultAndCaller(t *testing.T) {
	f := newStatusRuntimeOperatorFixture(t)
	result := f.accepted(t, false, false)
	// A different current operator can read only with its separate exact grant;
	// original request authority continues to belong to the original actor.
	f.n.f.v.p.Subject = "synthetic-second-status-operator"
	f.n.actor.ID = identity.Hash([]byte(f.n.f.v.p.Issuer + "\x00" + f.n.f.v.p.Subject))
	f.allow(t, supportstatus.GetGrant)
	metadata, _ := f.call(t, supportstatus.GetGrant, identity.Hash([]byte("runtime metadata")), f.address(f.command.TargetDevice, f.command.CommandID), http.StatusOK)
	var fields map[string]json.RawMessage
	if json.Unmarshal(metadata, &fields) != nil || len(fields) != 6 || fields["snapshot"] != nil || fields["resultHash"] != nil || fields["acceptedAtMs"] != nil {
		t.Fatal("get leaked accepted result material")
	}
	f.call(t, supportstatus.ReadResultGrant, identity.Hash([]byte("runtime denied result")), f.address(f.command.TargetDevice, f.command.CommandID), http.StatusForbidden)
	f.allow(t, supportstatus.ReadResultGrant)
	raw, _ := f.call(t, supportstatus.ReadResultGrant, identity.Hash([]byte("runtime exact result")), f.address(f.command.TargetDevice, f.command.CommandID), http.StatusOK)
	var view supportstatus.AdminResult
	fields = nil
	if identity.Decode(raw, &view, true) != nil || json.Unmarshal(raw, &fields) != nil || len(fields) != 7 || view.Snapshot != result.Snapshot || view.CapturedAfterMs != result.CapturedAfterMs || view.AcceptedAtMs != f.command.RequestedAtMs+2000 {
		t.Fatal("separate result read changed the original closed observation")
	}
	for _, forbidden := range []string{"requestHash", "permitHash", "resultHash", "requestId", "requestedBy", "authorizationBinding"} {
		if bytes.Contains(raw, []byte(forbidden)) {
			t.Fatal("result projection leaked internal identity or digest fields")
		}
	}
	var allowed, denied int
	if err := fixtureOwner.QueryRow(`SELECT count(*) FILTER(WHERE outcome='allowed'),count(*) FILTER(WHERE outcome='denied') FROM catalog_audit WHERE actor=$1 AND action='support.status.result.read'`, f.n.actor.ID).Scan(&allowed, &denied); err != nil || allowed != 1 || denied != 1 {
		t.Fatal("separate result grant did not retain allowed/denied audit")
	}
}

func TestSupportStatusRuntimeOperatorOriginalAuthorityAndTypedResultFailClosed(t *testing.T) {
	for _, change := range []string{"original-regrant", "current-read-revoked", "epoch", "device", "wrong-target", "digest", "active-policy-expired"} {
		t.Run(change, func(t *testing.T) {
			f := newStatusRuntimeOperatorFixture(t)
			f.allow(t, supportstatus.GetGrant, supportstatus.ReadResultGrant)
			f.accepted(t, change == "digest", change == "active-policy-expired")
			device := f.command.TargetDevice
			if change == "active-policy-expired" {
				f.call(t, supportstatus.ReadResultGrant, identity.Hash([]byte("active policy still valid")), f.address(device, f.command.CommandID), http.StatusOK)
			}
			switch change {
			case "original-regrant":
				if _, err := fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1 AND action='support.status.request' AND target_id=$2`, f.n.actor.ID, device); err != nil {
					t.Fatal(err)
				}
				f.allow(t, supportstatus.RequestGrant)
			case "current-read-revoked":
				if _, err := fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1 AND action='support.status.result.read' AND target_id=$2`, f.n.actor.ID, device); err != nil {
					t.Fatal(err)
				}
			case "epoch":
				f.head.Store(8)
			case "device":
				if _, err := fixtureOwner.Exec(`UPDATE identity_devices SET active=false WHERE id=$1`, device); err != nil {
					t.Fatal(err)
				}
			case "wrong-target":
				device = "synthetic-foreign-status-device"
			case "active-policy-expired":
				if _, err := fixtureOwner.Exec(`UPDATE identity_devices SET offline_until=$2 WHERE id=$1`, device, f.n.f.now.Add(-time.Second).Unix()); err != nil {
					t.Fatal(err)
				}
			}
			f.call(t, supportstatus.ReadResultGrant, identity.Hash([]byte("denied runtime result "+change)), f.address(device, f.command.CommandID), http.StatusForbidden)
			if change == "digest" {
				// Metadata requires valid receipt scalars, never decoding result bytes.
				f.call(t, supportstatus.GetGrant, identity.Hash([]byte("metadata with inaccessible content")), f.address(device, f.command.CommandID), http.StatusOK)
			}
			var count int
			if err := fixtureOwner.QueryRow(`SELECT count(*) FROM managed_support_status_results WHERE command_id=$1`, f.command.CommandID).Scan(&count); err != nil || count != 1 {
				t.Fatal("denial erased original accepted result")
			}
		})
	}
}

func TestSupportStatusRuntimeOperatorCancelRetryAndAuditDeadlineRollback(t *testing.T) {
	t.Run("cancel-and-historical-retry", func(t *testing.T) {
		f := newStatusRuntimeOperatorFixture(t)
		f.allow(t, supportstatus.CancelGrant)
		first, _ := f.call(t, supportstatus.CancelGrant, identity.Hash([]byte("first runtime cancel")), f.address(f.command.TargetDevice, f.command.CommandID), http.StatusOK)
		f.advance(time.UnixMilli(f.command.ExpiresAtMs + 1000))
		retry, _ := f.call(t, supportstatus.CancelGrant, identity.Hash([]byte("first runtime cancel")), f.address(f.command.TargetDevice, f.command.CommandID), http.StatusOK)
		if !bytes.Equal(first, retry) {
			t.Fatal("historical cancel renewed metadata")
		}
		var count int
		if err := fixtureOwner.QueryRow(`SELECT count(*) FROM managed_support_status_cancellations`).Scan(&count); err != nil || count != 1 {
			t.Fatal("cancel retry replaced transaction fence")
		}
	})
	t.Run("required-audit-failure", func(t *testing.T) {
		f := newStatusRuntimeOperatorFixture(t)
		f.allow(t, supportstatus.CancelGrant)
		if _, err := fixtureOwner.Exec(`CREATE FUNCTION status_runtime_audit_fail() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN IF NEW.action='support.status.cancel' THEN RAISE EXCEPTION 'synthetic required cancel audit failure'; END IF; RETURN NEW; END$$; CREATE TRIGGER status_runtime_audit_fail BEFORE INSERT ON catalog_audit FOR EACH ROW EXECUTE FUNCTION status_runtime_audit_fail()`); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS status_runtime_audit_fail ON catalog_audit;DROP FUNCTION IF EXISTS status_runtime_audit_fail()`); err != nil {
				t.Error(err)
			}
		})
		f.call(t, supportstatus.CancelGrant, identity.Hash([]byte("runtime audit rollback")), f.address(f.command.TargetDevice, f.command.CommandID), http.StatusServiceUnavailable)
		var state string
		var fences int
		if err := fixtureOwner.QueryRow(`SELECT state,(SELECT count(*) FROM managed_support_status_cancellations) FROM managed_support_status_commands WHERE id=$1`, f.command.CommandID).Scan(&state, &fences); err != nil || state != "requested" || fences != 0 {
			t.Fatal("failed audit committed cancellation or its fence")
		}
	})
	t.Run("expiry-after-savepoint-mutation", func(t *testing.T) {
		f := newStatusRuntimeOperatorFixture(t)
		f.allow(t, supportstatus.CancelGrant)
		scope := f.scope(supportstatus.CancelGrant)
		tx, err := fixtureControl.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err = tx.Exec(`SAVEPOINT support_status_operator_effect`); err != nil {
			t.Fatal(err)
		}
		if _, _, err = f.operator.Cancel(t.Context(), tx, scope); err != nil {
			t.Fatal(err)
		}
		err = f.control.finishSupportStatusOperator(t.Context(), tx, scope, func() time.Time { return time.UnixMilli(f.command.ExpiresAtMs) }, scope.UntilMs, "allowed", nil)
		if !errors.Is(err, enrollment.ErrUnavailable) {
			t.Fatal("late new cancellation escaped final deadline fence", err)
		}
		if err = tx.Rollback(); err != nil {
			t.Fatal(err)
		}
		var state string
		var fences, audits int
		if err = fixtureOwner.QueryRow(`SELECT state,(SELECT count(*) FROM managed_support_status_cancellations),(SELECT count(*) FROM catalog_audit WHERE action='support.status.cancel') FROM managed_support_status_commands WHERE id=$1`, f.command.CommandID).Scan(&state, &fences, &audits); err != nil || state != "requested" || fences != 0 || audits != 0 {
			t.Fatal("late cancellation retained mutation/audit")
		}
	})
}

func TestSupportStatusRuntimeOperatorRolesAndFinalEpochFence(t *testing.T) {
	f := newStatusRuntimeOperatorFixture(t)
	f.allow(t, supportstatus.GetGrant, supportstatus.CancelGrant, supportstatus.ReadResultGrant)
	for name, db := range map[string]*sql.DB{"control": fixtureControl, "device": fixtureDevice, "publisher": fixtureSigner, "source": fixtureSourceWorker, "owner": fixtureOwner} {
		t.Run(name, func(t *testing.T) {
			if name != "owner" {
				if _, err := db.Exec(`SELECT * FROM managed_support_status_cancellations`); err == nil {
					t.Fatal("runtime read cancellation fence table")
				}
				if _, err := db.Exec(`SELECT managed_support_status_operator_lock($1,'support.status.get',$2,$3,7,$4)`, f.n.actor.ID, f.command.TargetDevice, f.command.CommandID, f.n.f.now.UnixMilli()); err == nil {
					t.Fatal("runtime called private lock helper")
				}
			}
			if name == "control" {
				return
			}
			for _, function := range []string{"managed_support_status_get", "managed_support_status_cancel", "managed_support_status_result_read"} {
				if _, err := db.Exec("SELECT * FROM "+function+"($1,$2,$3,7,$4)", f.n.actor.ID, f.command.TargetDevice, f.command.CommandID, f.n.f.now.UnixMilli()); err == nil {
					t.Fatal("non-control session executed operator entry")
				}
			}
			if _, err := db.Exec(`SELECT managed_support_status_operator_revalidate($1,'support.status.get',$2,$3,7,$4)`, f.n.actor.ID, f.command.TargetDevice, f.command.CommandID, f.n.f.now.UnixMilli()); err == nil {
				t.Fatal("non-control session revalidated operator read")
			}
		})
	}
	tx, err := fixtureControl.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	scope := f.scope(supportstatus.GetGrant)
	if _, _, err = f.operator.Metadata(t.Context(), tx, scope); err != nil {
		t.Fatal(err)
	}
	f.head.Store(8)
	err = f.control.finishSupportStatusOperator(t.Context(), tx, scope, func() time.Time { return f.n.f.now.Add(time.Second) }, scope.UntilMs, "allowed", nil)
	if !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("changed independent epoch survived final read fence", err)
	}
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	var count int
	if err = fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_audit WHERE action='support.status.get' AND outcome='allowed'`).Scan(&count); err != nil || count != 0 {
		t.Fatal("failed final read fence committed allowed audit")
	}
}

func TestSupportStatusRuntimeOperatorCancelSerializesWithCompletion(t *testing.T) {
	f := newStatusRuntimeOperatorFixture(t)
	f.allow(t, supportstatus.CancelGrant)
	locker, err := fixtureOwner.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer locker.Rollback()
	var pid int
	if err = locker.QueryRow(`SELECT pg_backend_pid() FROM managed_support_status_commands WHERE id=$1 FOR UPDATE`, f.command.CommandID).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	scope := f.scope(supportstatus.CancelGrant)
	go func() {
		tx, e := fixtureControl.BeginTx(ctx, nil)
		if e != nil {
			done <- e
			return
		}
		defer tx.Rollback()
		_, _, e = f.operator.Cancel(ctx, tx, scope)
		done <- e
	}()
	deadline := time.Now().Add(3 * time.Second)
	for {
		var waiting bool
		if err = fixtureOwner.QueryRow(`SELECT EXISTS(SELECT 1 FROM pg_stat_activity a WHERE $1=ANY(pg_blocking_pids(a.pid)))`, pid).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("cancel never waited for the actual command row lock")
		}
		time.Sleep(10 * time.Millisecond)
	}
	f.complete(t, locker, false, false)
	if err = locker.Commit(); err != nil {
		t.Fatal(err)
	}
	if err = <-done; !errors.Is(err, enrollment.ErrConflict) {
		t.Fatal("cancel overwrote serialized completed result", err)
	}
	var state string
	var count int
	if err = fixtureOwner.QueryRow(`SELECT state,(SELECT count(*) FROM managed_support_status_results WHERE command_id=$1) FROM managed_support_status_commands WHERE id=$1`, f.command.CommandID).Scan(&state, &count); err != nil || state != "completed" || count != 1 {
		t.Fatal("cancel race lost first completion")
	}
}

func TestSupportStatusRuntimeOperatorOriginalAndPolicyCutoffSurviveCommit(t *testing.T) {
	for _, branch := range []string{supportstatus.GetGrant, supportstatus.CancelGrant, supportstatus.ReadResultGrant, "active-policy"} {
		t.Run(branch, func(t *testing.T) {
			f := newStatusRuntimeOperatorFixture(t, 120)
			grant := branch
			active := branch == "active-policy"
			if active {
				grant = supportstatus.ReadResultGrant
			}
			if grant == supportstatus.ReadResultGrant {
				f.accepted(t, false, active)
			}
			var cutoff int64
			if err := fixtureOwner.QueryRow(`SELECT expires*1000 FROM catalog_acl WHERE actor=$1 AND action='support.status.request' AND target_id=$2`, f.n.actor.ID, f.command.TargetDevice).Scan(&cutoff); err != nil {
				t.Fatal(err)
			}
			if active {
				cutoff = f.n.f.now.Add(60*time.Second).Unix() * 1000
				if _, err := fixtureOwner.Exec(`UPDATE identity_devices SET offline_until=$2 WHERE id=$1`, f.command.TargetDevice, cutoff/1000); err != nil {
					t.Fatal(err)
				}
			}
			f.n.f.v.p.Subject = "synthetic-later-deadline-operator"
			f.n.actor.ID = identity.Hash([]byte(f.n.f.v.p.Issuer + "\x00" + f.n.f.v.p.Subject))
			f.allow(t, grant)
			scope := f.scope(grant)
			if scope.UntilMs <= cutoff {
				t.Fatal("fixture did not separate current and original authority deadlines")
			}
			tx, err := fixtureControl.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if _, err = tx.Exec(`SAVEPOINT support_status_operator_effect`); err != nil {
				t.Fatal(err)
			}
			until, err := f.operator.ConstrainScope(t.Context(), tx, scope, f.n.f.now)
			if err != nil || until != cutoff {
				t.Fatal("backend did not return the exact earlier cutoff", err)
			}
			// Exercise the outer adapter clamp before effects, then its second
			// after-audit clamp and actual post-commit visibility fence below.
			scope, err = f.control.constrainSupportStatusScope(t.Context(), tx, scope, f.n.f.now)
			if err != nil || scope.UntilMs != cutoff {
				t.Fatal("adapter did not retain earlier cutoff", err)
			}
			switch grant {
			case supportstatus.GetGrant:
				_, _, err = f.operator.Metadata(t.Context(), tx, scope)
			case supportstatus.CancelGrant:
				_, _, err = f.operator.Cancel(t.Context(), tx, scope)
			case supportstatus.ReadResultGrant:
				_, _, _, err = f.operator.Result(t.Context(), tx, scope)
			}
			if err != nil {
				t.Fatal(err)
			}
			current := func() time.Time {
				var committed int
				if err := fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_audit WHERE action=$1 AND request_id=$2 AND outcome='allowed'`, grant, scope.RequestID).Scan(&committed); err != nil {
					t.Fatal(err)
				}
				if committed != 0 {
					return time.UnixMilli(cutoff)
				}
				return f.n.f.now.Add(time.Second)
			}
			err = f.control.finishSupportStatusOperator(t.Context(), tx, scope, current, scope.UntilMs, "allowed", nil)
			want := enrollment.ErrDenied
			if grant == supportstatus.CancelGrant {
				want = enrollment.ErrUnavailable
			}
			if !errors.Is(err, want) {
				t.Fatal("committed late action disclosed a successful projection", err)
			}
			var audits int
			if err = fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_audit WHERE action=$1 AND request_id=$2 AND outcome='allowed'`, grant, scope.RequestID).Scan(&audits); err != nil || audits != 1 {
				t.Fatal("commit visibility fixture did not commit its audit")
			}
		})
	}
}
