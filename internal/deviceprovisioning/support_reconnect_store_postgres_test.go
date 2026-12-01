//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"database/sql"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportreconnectstore"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusstore"
)

type reconnectGuardFunc func(context.Context, *sql.Tx, supportreconnectstore.Check, time.Time) (int64, error)

func (f reconnectGuardFunc) Revalidate(ctx context.Context, tx *sql.Tx, c supportreconnectstore.Check, at time.Time) (int64, error) {
	return f(ctx, tx, c, at)
}

type reconnectStoreFixture struct {
	base        *statusBoundFixture
	store       *supportreconnectstore.Store
	guard       reconnectGuardFunc
	command     supportstatus.ReconnectCommand
	input       supportstatus.ReconnectRequest
	result      supportstatus.ReconnectResult
	operator    supportstatus.ReconnectOperatorBinding
	issuer      supportreconnectstore.Issuer
	approval    string
	incarnation int64
}

func newReconnectStoreFixture(t *testing.T) *reconnectStoreFixture {
	t.Helper()
	f := &reconnectStoreFixture{base: newStatusBoundFixture(t)}
	// Explicit owner-only migration for this isolated fixture. Production boot,
	// role grants and status schema are unchanged by the reconnect package.
	if _, err := fixtureOwner.Exec(supportreconnectstore.Schema); err != nil {
		t.Fatal(err)
	}
	id, err := supportreconnectstore.CommandID(f.base.actor, "reconnect-request-0001")
	if err != nil {
		t.Fatal(err)
	}
	f.command = supportstatus.ReconnectCommand(f.base.command)
	f.command.CommandID, f.command.Action = id, supportstatus.ReconnectAction
	f.input = supportstatus.ReconnectRequest{SchemaVersion: 1, Action: supportstatus.ReconnectAction, TargetDevice: f.command.TargetDevice, TTLSeconds: 300}
	for _, action := range []string{supportstatus.ReconnectRequestGrant, supportstatus.ReconnectCancelGrant} {
		if _, err = fixtureOwner.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES($1,$2,'device',$3,$4)`, f.base.actor, action, f.command.TargetDevice, f.base.now.Add(time.Hour).Unix()); err != nil {
			t.Fatal(err)
		}
	}
	if err = fixtureOwner.QueryRow(`SELECT incarnation FROM managed_support_reconnect_incarnations WHERE actor=$1 AND target_id=$2`, f.base.actor, f.command.TargetDevice).Scan(&f.incarnation); err != nil {
		t.Fatal(err)
	}
	f.operator = supportstatus.ReconnectOperatorBinding{RequesterHash: f.base.actor, GrantIncarnation: f.incarnation, UntilMs: f.base.now.Add(time.Hour).UnixMilli()}
	f.approval, err = policy.IssueSupportReconnectApproval(f.command, f.operator, "config-test", f.base.configKey, f.base.now)
	if err != nil {
		t.Fatal(err)
	}
	f.issuer = supportreconnectstore.Issuer{ConfigRoots: f.base.issuer.ConfigRoots, PolicyRoots: f.base.issuer.PolicyRoots, PolicyKeyID: f.base.issuer.PolicyKeyID, PolicyKey: f.base.issuer.PolicyKey}
	hash, err := supportstatus.ReconnectRequestHash(f.command)
	if err != nil {
		t.Fatal(err)
	}
	f.result = supportstatus.ReconnectResult{SchemaVersion: 1, Action: supportstatus.ReconnectAction, CommandID: id, RequestHash: hash, PermitHash: identity.Hash([]byte("synthetic unissued reconnect permit")), Disposition: supportstatus.ReconnectAcknowledged}
	f.guard = func(ctx context.Context, tx *sql.Tx, c supportreconnectstore.Check, at time.Time) (int64, error) {
		// A synthetic admission/session assertion only. Real account/device/ACL
		// locks and the package's independent incarnation/head checks still run.
		if c.RequestedBy != f.base.actor || c.OriginalRequestID != "reconnect-request-0001" || c.InputHash != identity.Hash(statusWire(f.input)) || c.Command.CommandID != f.command.CommandID {
			return 0, supportreconnectstore.ErrDenied
		}
		var unused string
		if tx.QueryRowContext(ctx, `SELECT owner FROM identity_accounts WHERE owner=(SELECT owner FROM identity_devices WHERE id=$1) FOR SHARE`, c.Command.TargetDevice).Scan(&unused) != nil {
			return 0, supportreconnectstore.ErrDenied
		}
		if tx.QueryRowContext(ctx, `SELECT id FROM identity_devices WHERE id=$1 FOR SHARE`, c.Command.TargetDevice).Scan(&unused) != nil {
			return 0, supportreconnectstore.ErrDenied
		}
		until := f.base.now.Add(time.Hour).UnixMilli()
		switch c.Action {
		case supportstatus.ReconnectRequestGrant, supportstatus.ReconnectCancelGrant:
			var expires int64
			if tx.QueryRowContext(ctx, `SELECT expires FROM catalog_acl WHERE actor=$1 AND action=$2 AND target_kind='device' AND target_id=$3 FOR SHARE`, c.Actor, c.Action, c.Command.TargetDevice).Scan(&expires) != nil {
				return 0, supportreconnectstore.ErrDenied
			}
			until = expires * 1000
		case "support.reconnect.result.accept", "support.reconnect.result.retry":
			var live bool
			var key string
			if len(c.ResultInputHash) != 43 || c.Actor != c.Command.TargetDevice || tx.QueryRowContext(ctx, `SELECT session_live,session_key FROM support_status_fixture_authority WHERE device=$1 FOR SHARE`, c.Command.TargetDevice).Scan(&live, &key) != nil || !live || key != c.Command.KeyThumbprint {
				return 0, supportreconnectstore.ErrDenied
			}
		case "support.reconnect.permit.issue", "support.reconnect.expire":
			if c.Actor != "" {
				return 0, supportreconnectstore.ErrDenied
			}
		default:
			return 0, supportreconnectstore.ErrDenied
		}
		if until <= at.UnixMilli() {
			return 0, supportreconnectstore.ErrDenied
		}
		return until, nil
	}
	f.store, err = supportreconnectstore.New(fixtureOwner, f.guard, f.base.epoch)
	if err != nil {
		t.Fatal(err)
	}
	return f
}
func (f *reconnectStoreFixture) create(t *testing.T) {
	t.Helper()
	if _, err := f.store.Create(t.Context(), f.base.actor, "reconnect-request-0001", statusWire(f.input), f.command, f.base.now); err != nil {
		t.Fatal(err)
	}
}
func (f *reconnectStoreFixture) issue(t *testing.T) supportreconnectstore.IssuedPermit {
	t.Helper()
	p, err := f.store.Issue(t.Context(), "reconnect-issue-0001", f.command.CommandID, f.approval, f.issuer, f.base.now)
	if err != nil {
		t.Fatal(err)
	}
	f.result.PermitHash = p.Hash
	return p
}
func (f *reconnectStoreFixture) accept(at time.Time) (supportstatus.ReconnectReceipt, error) {
	return f.store.Accept(context.Background(), f.command.TargetDevice, "reconnect-result-0001", f.command.CommandID, statusWire(f.result), f.issuer, at)
}

type reconnectSnapshot struct {
	Commands, Permits, Results, Audits int
	State                              string
}

func reconnectStored(t *testing.T, f *reconnectStoreFixture) reconnectSnapshot {
	t.Helper()
	var s reconnectSnapshot
	err := fixtureOwner.QueryRow(`SELECT (SELECT count(*) FROM managed_support_reconnect_commands),
	 (SELECT count(*) FROM managed_support_reconnect_permits),(SELECT count(*) FROM managed_support_reconnect_results),
	 (SELECT count(*) FROM catalog_audit WHERE action LIKE 'support.reconnect.%'),
	 COALESCE((SELECT state FROM managed_support_reconnect_commands WHERE id=$1),'')`, f.command.CommandID).Scan(&s.Commands, &s.Permits, &s.Results, &s.Audits, &s.State)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSupportReconnectStorageImmutableCreateAndDomain(t *testing.T) {
	f := newReconnectStoreFixture(t)
	f.create(t)
	candidate := f.command
	candidate.RequestedAtMs += 1000
	candidate.ExpiresAtMs += 1000
	got, err := f.store.Create(t.Context(), f.base.actor, "reconnect-request-0001", statusWire(f.input), candidate, f.base.now)
	if err != nil || got.Command != f.command || got.State != "requested" {
		t.Fatal("retry changed original immutable command")
	}
	before := reconnectStored(t, f)
	if _, err = f.store.Create(t.Context(), f.base.actor, "reconnect-request-0001", append([]byte(" \n"), statusWire(f.input)...), f.command, f.base.now); !errors.Is(err, supportstatus.ErrConflict) {
		t.Fatal("reencoded admission did not conflict")
	}
	if after := reconnectStored(t, f); after != before {
		t.Fatal("conflict mutated command or audit")
	}
	statusID, err := supportstatusstore.CommandID(f.base.actor, "reconnect-request-0001")
	if err != nil || statusID == f.command.CommandID {
		t.Fatal("status and reconnect command IDs overlap")
	}
	statusCommand := supportstatus.Command(f.command)
	statusCommand.Action = supportstatus.Action
	if _, err = f.store.Create(t.Context(), f.base.actor, "reconnect-request-0001", statusWire(f.base.input), supportstatus.ReconnectCommand(statusCommand), f.base.now); !errors.Is(err, supportstatus.ErrInvalid) {
		t.Fatal("status command entered reconnect store")
	}
	if _, err = f.store.Create(t.Context(), f.base.actor, "reconnect-request-0001", bytes.Repeat([]byte("x"), 1025), f.command, f.base.now); !errors.Is(err, supportstatus.ErrInvalid) {
		t.Fatal("oversized request admitted")
	}
	if _, err = fixtureOwner.Exec(`UPDATE managed_support_reconnect_commands SET expires_at_ms=expires_at_ms+1000 WHERE id=$1`, f.command.CommandID); err == nil {
		t.Fatal("owner update changed immutable request")
	}
	f.base.create(t)
	if _, err = f.store.Issue(t.Context(), "reconnect-status-lookup", f.base.command.CommandID, f.approval, f.issuer, f.base.now); !errors.Is(err, supportreconnectstore.ErrDenied) {
		t.Fatal("reconnect store exposed an existing status command")
	}
	if _, err = f.base.store.Issue(t.Context(), "status-reconnect-lookup", f.command.CommandID, f.base.approval, f.base.issuer, f.base.now); !errors.Is(err, supportstatusstore.ErrDenied) {
		t.Fatal("status store exposed an existing reconnect command")
	}
}

func TestSupportReconnectStorageFirstPermitAndExactRetry(t *testing.T) {
	f := newReconnectStoreFixture(t)
	f.create(t)
	wrong := f.issuer
	wrong.ConfigRoots = map[string]*ecdsa.PublicKey{"config-test": &f.base.issuer.PolicyKey.PublicKey}
	if _, err := f.store.Issue(t.Context(), "reconnect-issue-wrong", f.command.CommandID, f.approval, wrong, f.base.now); !errors.Is(err, supportreconnectstore.ErrDenied) {
		t.Fatal("foreign CONFIG root admitted")
	}
	if s := reconnectStored(t, f); s.Permits != 0 {
		t.Fatal("failed verification persisted permit")
	}
	first := f.issue(t)
	retry := f.issuer
	retry.PolicyKey = nil
	again, err := f.store.Issue(t.Context(), "reconnect-issue-retry", f.command.CommandID, f.approval, retry, f.base.now.Add(time.Second))
	if err != nil || again != first {
		t.Fatal("exact issue retry resigned or changed first permit")
	}
	var raw []byte
	if err = fixtureOwner.QueryRow(`SELECT permit FROM managed_support_reconnect_permits WHERE command_id=$1`, f.command.CommandID).Scan(&raw); err != nil || string(raw) != first.Compact || identity.Hash(raw) != first.Hash {
		t.Fatal("first signed bytes not preserved")
	}
	second, err := policy.IssueSupportReconnectApproval(f.command, f.operator, "config-test", f.base.configKey, f.base.now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	before := reconnectStored(t, f)
	if _, err = f.store.Issue(t.Context(), "reconnect-issue-changed", f.command.CommandID, second, f.issuer, f.base.now.Add(time.Second)); !errors.Is(err, supportstatus.ErrConflict) {
		t.Fatal("new approval replaced first permit")
	}
	if reconnectStored(t, f) != before {
		t.Fatal("approval conflict changed state/audit")
	}
	if _, err = fixtureOwner.Exec(`UPDATE managed_support_reconnect_permits SET expires_at_ms=expires_at_ms-1 WHERE command_id=$1`, f.command.CommandID); err == nil {
		t.Fatal("permit mutation was allowed")
	}
}

func TestSupportReconnectStorageFirstReceiptExactBytesAndExpiry(t *testing.T) {
	f := newReconnectStoreFixture(t)
	f.create(t)
	p := f.issue(t)
	first, err := f.accept(f.base.now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	again, err := f.accept(f.base.now.Add(2 * time.Second))
	if err != nil || again != first {
		t.Fatal("exact response changed original receipt")
	}
	var raw, receipt []byte
	if err = fixtureOwner.QueryRow(`SELECT result,receipt FROM managed_support_reconnect_results WHERE command_id=$1`, f.command.CommandID).Scan(&raw, &receipt); err != nil || !bytes.Equal(raw, statusWire(f.result)) {
		t.Fatal("first response bytes lost")
	}
	decoded, err := supportstatus.DecodeReconnectReceipt(receipt)
	if err != nil || decoded != first {
		t.Fatal("stored terminal receipt differs")
	}
	before := reconnectStored(t, f)
	if _, err = f.store.Accept(t.Context(), f.command.TargetDevice, "reconnect-result-0001", f.command.CommandID, append([]byte("\n"), raw...), f.issuer, f.base.now.Add(2*time.Second)); !errors.Is(err, supportstatus.ErrConflict) {
		t.Fatal("canonical-equivalent raw replay accepted")
	}
	f.result.Disposition = supportstatus.ReconnectDismissed
	if _, err = f.accept(f.base.now.Add(2 * time.Second)); !errors.Is(err, supportstatus.ErrConflict) {
		t.Fatal("different response accepted")
	}
	f.result.Disposition = supportstatus.ReconnectAcknowledged
	if _, err = f.accept(time.UnixMilli(p.ExpiresAtMs)); !errors.Is(err, supportreconnectstore.ErrDenied) {
		t.Fatal("expired exact response replay accepted")
	}
	if reconnectStored(t, f) != before {
		t.Fatal("rejected response changed state or audit")
	}
	if _, err = fixtureOwner.Exec(`DELETE FROM managed_support_reconnect_results WHERE command_id=$1`, f.command.CommandID); err == nil {
		t.Fatal("first receipt could be removed while command exists")
	}
}

func TestSupportReconnectStorageOriginalAuthorityIsNeverReadopted(t *testing.T) {
	t.Run("new-request-needs-minimum-authority-lifetime", func(t *testing.T) {
		f := newReconnectStoreFixture(t)
		if _, err := fixtureOwner.Exec(`UPDATE catalog_acl SET expires=$1 WHERE actor=$2 AND action='support.reconnect.suggest' AND target_id=$3`, f.base.now.Add(59*time.Second).Unix(), f.base.actor, f.command.TargetDevice); err != nil {
			t.Fatal(err)
		}
		if _, err := f.store.Create(t.Context(), f.base.actor, "reconnect-request-0001", statusWire(f.input), f.command, f.base.now); !errors.Is(err, supportreconnectstore.ErrDenied) {
			t.Fatal("new request consumed authority with less than sixty seconds remaining")
		}
		if s := reconnectStored(t, f); s.Commands != 0 || s.Audits != 0 {
			t.Fatal("short authority left pending admission")
		}
	})
	for _, change := range []string{"regrant", "epoch", "head-unavailable", "session", "account"} {
		t.Run(change, func(t *testing.T) {
			f := newReconnectStoreFixture(t)
			f.create(t)
			f.issue(t)
			before := reconnectStored(t, f)
			switch change {
			case "regrant":
				if _, err := fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1 AND action='support.reconnect.suggest'`, f.base.actor); err != nil {
					t.Fatal(err)
				}
				if _, err := fixtureOwner.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES($1,'support.reconnect.suggest','device',$2,$3)`, f.base.actor, f.command.TargetDevice, f.base.now.Add(time.Hour).Unix()); err != nil {
					t.Fatal(err)
				}
			case "epoch":
				f.base.head.Add(1)
			case "head-unavailable":
				f.base.unavailable.Store(true)
			case "session":
				if _, err := fixtureOwner.Exec(`UPDATE support_status_fixture_authority SET session_live=false`); err != nil {
					t.Fatal(err)
				}
			case "account":
				if _, err := fixtureOwner.Exec(`UPDATE identity_accounts SET enabled=false WHERE owner=$1`, f.base.owner); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := f.accept(f.base.now.Add(time.Second)); !errors.Is(err, supportreconnectstore.ErrDenied) {
				t.Fatal("changed live authority settled response")
			}
			if change != "session" {
				if _, err := f.store.Create(t.Context(), f.base.actor, "reconnect-request-0001", statusWire(f.input), f.command, f.base.now); !errors.Is(err, supportreconnectstore.ErrDenied) {
					t.Fatal("request retry adopted current authority")
				}
				if _, err := f.store.Cancel(t.Context(), f.base.actor, "reconnect-cancel-0001", f.command.CommandID, f.base.now); !errors.Is(err, supportreconnectstore.ErrDenied) {
					t.Fatal("cancel adopted current authority")
				}
			}
			if reconnectStored(t, f) != before {
				t.Fatal("failed authority check left mutation/audit")
			}
		})
	}
}

func TestSupportReconnectStorageAuditFailureRollsBackEveryMutation(t *testing.T) {
	for _, operation := range []string{"create", "issue", "accept", "cancel", "expire"} {
		t.Run(operation, func(t *testing.T) {
			f := newReconnectStoreFixture(t)
			if operation != "create" {
				f.create(t)
			}
			if operation == "accept" {
				f.issue(t)
			}
			before := reconnectStored(t, f)
			if _, err := fixtureOwner.Exec(`CREATE FUNCTION reconnect_fixture_audit_fail() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN IF NEW.action LIKE 'support.reconnect.%' THEN RAISE EXCEPTION 'synthetic required audit failure';END IF;RETURN NEW;END$$;
		 CREATE TRIGGER reconnect_fixture_audit_fail BEFORE INSERT ON catalog_audit FOR EACH ROW EXECUTE FUNCTION reconnect_fixture_audit_fail()`); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS reconnect_fixture_audit_fail ON catalog_audit;DROP FUNCTION IF EXISTS reconnect_fixture_audit_fail()`); err != nil {
					t.Error(err)
				}
			})
			var err error
			switch operation {
			case "create":
				_, err = f.store.Create(t.Context(), f.base.actor, "reconnect-request-0001", statusWire(f.input), f.command, f.base.now)
			case "issue":
				_, err = f.store.Issue(t.Context(), "reconnect-issue-0001", f.command.CommandID, f.approval, f.issuer, f.base.now)
			case "accept":
				_, err = f.accept(f.base.now.Add(time.Second))
			case "cancel":
				_, err = f.store.Cancel(t.Context(), f.base.actor, "reconnect-cancel-0001", f.command.CommandID, f.base.now)
			case "expire":
				_, err = f.store.Expire(t.Context(), "reconnect-expire-0001", f.command.CommandID, time.UnixMilli(f.command.ExpiresAtMs))
			}
			if !errors.Is(err, supportreconnectstore.ErrUnavailable) || reconnectStored(t, f) != before {
				t.Fatal("required audit failure left partial transaction")
			}
		})
	}
}

func TestSupportReconnectStorageCancelAndExpirySerializeWithResponse(t *testing.T) {
	t.Run("concurrent-exact-create", func(t *testing.T) {
		f := newReconnectStoreFixture(t)
		start, done := make(chan struct{}), make(chan error, 2)
		for i := 0; i < 2; i++ {
			go func() {
				<-start
				_, err := f.store.Create(context.Background(), f.base.actor, "reconnect-request-0001", statusWire(f.input), f.command, f.base.now)
				done <- err
			}()
		}
		close(start)
		first, second := <-done, <-done
		if first != nil || second != nil {
			t.Fatal("concurrent exact create was not idempotent")
		}
		s := reconnectStored(t, f)
		if s.Commands != 1 || s.Permits != 0 || s.Results != 0 || s.Audits != 2 {
			t.Fatal("concurrent creation duplicated immutable command")
		}
	})
	t.Run("cancel-response-race", func(t *testing.T) {
		f := newReconnectStoreFixture(t)
		f.create(t)
		f.issue(t)
		start, accepted, canceled := make(chan struct{}), make(chan error, 1), make(chan error, 1)
		go func() { <-start; _, err := f.accept(f.base.now.Add(time.Second)); accepted <- err }()
		go func() {
			<-start
			_, err := f.store.Cancel(context.Background(), f.base.actor, "reconnect-cancel-race", f.command.CommandID, f.base.now.Add(time.Second))
			canceled <- err
		}()
		close(start)
		acceptErr, cancelErr := <-accepted, <-canceled
		if (acceptErr == nil) == (cancelErr == nil) || acceptErr != nil && !errors.Is(acceptErr, supportstatus.ErrConflict) || cancelErr != nil && !errors.Is(cancelErr, supportstatus.ErrConflict) {
			t.Fatal("cancel and first response did not serialize")
		}
		s := reconnectStored(t, f)
		if acceptErr == nil && (s.State != "completed" || s.Results != 1) || cancelErr == nil && (s.State != "canceled" || s.Results != 0) {
			t.Fatal("terminal state and result disagree")
		}
	})
	t.Run("expiry-response-race", func(t *testing.T) {
		f := newReconnectStoreFixture(t)
		f.create(t)
		f.issue(t)
		at := time.UnixMilli(f.command.ExpiresAtMs)
		start, accepted, expired := make(chan struct{}), make(chan error, 1), make(chan error, 1)
		go func() { <-start; _, err := f.accept(at); accepted <- err }()
		go func() {
			<-start
			_, err := f.store.Expire(context.Background(), "reconnect-expire-race", f.command.CommandID, at)
			expired <- err
		}()
		close(start)
		acceptErr, expireErr := <-accepted, <-expired
		if expireErr != nil || !errors.Is(acceptErr, supportreconnectstore.ErrDenied) && !errors.Is(acceptErr, supportstatus.ErrConflict) {
			t.Fatal("expiry allowed a late response")
		}
		s := reconnectStored(t, f)
		if s.State != "expired" || s.Results != 0 {
			t.Fatal("expiry fabricated a receipt")
		}
	})
}

func TestSupportReconnectStorageDeadlineIncludesCommandLockWait(t *testing.T) {
	f := newReconnectStoreFixture(t)
	f.create(t)
	p := f.issue(t)
	before := reconnectStored(t, f)
	tx, err := fixtureOwner.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	key := "support-reconnect/" + f.command.CommandID
	if _, err = tx.Exec(`SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, key); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := f.accept(time.UnixMilli(p.ExpiresAtMs - 250)); done <- err }()
	waitStatusLock(t, key)
	time.Sleep(260 * time.Millisecond)
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-done:
		if !errors.Is(err, supportreconnectstore.ErrDenied) {
			t.Fatal("lock wait renewed an expired response")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("response did not leave released command lock")
	}
	if reconnectStored(t, f) != before {
		t.Fatal("expired response left receipt or audit")
	}
}

func TestSupportReconnectStorageFinalAuthorityFenceRollsBackAudit(t *testing.T) {
	f := newReconnectStoreFixture(t)
	f.create(t)
	f.issue(t)
	before := reconnectStored(t, f)
	var sawAudit atomic.Bool
	guard := reconnectGuardFunc(func(ctx context.Context, tx *sql.Tx, c supportreconnectstore.Check, at time.Time) (int64, error) {
		var audits int
		if tx.QueryRowContext(ctx, `SELECT count(*) FROM catalog_audit WHERE action='support.reconnect.result.accept'`).Scan(&audits) != nil {
			return 0, supportreconnectstore.ErrDenied
		}
		if audits > 0 {
			sawAudit.Store(true)
			f.base.head.Add(1)
		}
		return f.guard(ctx, tx, c, at)
	})
	store, err := supportreconnectstore.New(fixtureOwner, guard, f.base.epoch)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.Accept(t.Context(), f.command.TargetDevice, "reconnect-result-final", f.command.CommandID, statusWire(f.result), f.issuer, f.base.now.Add(time.Second)); !errors.Is(err, supportreconnectstore.ErrDenied) || !sawAudit.Load() {
		t.Fatal("post-audit authority was not revalidated")
	}
	if reconnectStored(t, f) != before {
		t.Fatal("final authority failure retained staged receipt/audit")
	}
}

func TestSupportReconnectStorageGuardBindsExactResponseBytes(t *testing.T) {
	f := newReconnectStoreFixture(t)
	f.create(t)
	f.issue(t)
	raw := append([]byte(" \n"), statusWire(f.result)...)
	original := append([]byte(nil), raw...)
	var calls atomic.Int32
	guard := reconnectGuardFunc(func(ctx context.Context, tx *sql.Tx, c supportreconnectstore.Check, at time.Time) (int64, error) {
		if c.ResultInputHash != identity.Hash(original) || c.InputHash != identity.Hash(statusWire(f.input)) {
			return 0, supportreconnectstore.ErrDenied
		}
		calls.Add(1)
		raw[0] = '[' // the caller's reused buffer must not change the admitted copy
		return f.guard(ctx, tx, c, at)
	})
	store, err := supportreconnectstore.New(fixtureOwner, guard, f.base.epoch)
	if err != nil {
		t.Fatal(err)
	}
	first, err := store.Accept(t.Context(), f.command.TargetDevice, "reconnect-exact-body", f.command.CommandID, raw, f.issuer, f.base.now.Add(time.Second))
	if err != nil || calls.Load() < 3 {
		t.Fatal("exact authenticated body did not reach each authority fence")
	}
	again, err := store.Accept(t.Context(), f.command.TargetDevice, "reconnect-exact-body", f.command.CommandID, original, f.issuer, f.base.now.Add(2*time.Second))
	if err != nil || again != first {
		t.Fatal("retry lost original exact response binding")
	}
	var saved []byte
	if err = fixtureOwner.QueryRow(`SELECT result FROM managed_support_reconnect_results WHERE command_id=$1`, f.command.CommandID).Scan(&saved); err != nil || !bytes.Equal(saved, original) {
		t.Fatal("caller reuse changed first result bytes")
	}
}

func TestSupportReconnectStorageCommitEpochChangeReturnsOpaqueUnavailable(t *testing.T) {
	f := newReconnectStoreFixture(t)
	f.create(t)
	f.issue(t)
	var committed atomic.Bool
	head := func(ctx context.Context) (int64, error) {
		var count int
		// A separate owner connection cannot see the staged result before commit.
		if err := fixtureOwner.QueryRowContext(ctx, `SELECT count(*) FROM managed_support_reconnect_results WHERE command_id=$1`, f.command.CommandID).Scan(&count); err != nil {
			return 0, err
		}
		if count == 1 {
			committed.Store(true)
			return f.base.head.Load() + 1, nil
		}
		return f.base.head.Load(), nil
	}
	store, err := supportreconnectstore.New(fixtureOwner, f.guard, head)
	if err != nil {
		t.Fatal(err)
	}
	got, err := store.Accept(t.Context(), f.command.TargetDevice, "reconnect-commit-epoch", f.command.CommandID, statusWire(f.result), f.issuer, f.base.now.Add(time.Second))
	if !errors.Is(err, supportreconnectstore.ErrUnavailable) || got != (supportstatus.ReconnectReceipt{}) || !committed.Load() {
		t.Fatal("commit-time epoch rotation exposed a stale successful receipt")
	}
	s := reconnectStored(t, f)
	if s.State != "completed" || s.Results != 1 || s.Audits != 3 {
		t.Fatal("opaque late reply undid or duplicated committed transaction")
	}
	if _, err = store.Accept(t.Context(), f.command.TargetDevice, "reconnect-commit-epoch", f.command.CommandID, statusWire(f.result), f.issuer, f.base.now.Add(2*time.Second)); !errors.Is(err, supportreconnectstore.ErrDenied) {
		t.Fatal("new epoch adopted original command retry")
	}
	if reconnectStored(t, f) != s {
		t.Fatal("denied retry changed committed terminal receipt")
	}
}

func TestSupportReconnectStorageOwnerMigrationKeepsRolesDenied(t *testing.T) {
	f := newReconnectStoreFixture(t)
	f.create(t)
	p := f.issue(t)
	before := reconnectStored(t, f)
	if _, err := fixtureOwner.Exec(supportreconnectstore.Schema); err != nil {
		t.Fatal(err)
	}
	var incarnation int64
	if err := fixtureOwner.QueryRow(`SELECT incarnation FROM managed_support_reconnect_incarnations WHERE actor=$1 AND target_id=$2`, f.base.actor, f.command.TargetDevice).Scan(&incarnation); err != nil || incarnation != f.incarnation || reconnectStored(t, f) != before {
		t.Fatal("migration reapplication changed lineage")
	}
	for _, db := range []*sql.DB{fixtureControl, fixtureDevice, fixtureSigner, fixtureSourceWorker} {
		if _, err := db.Exec(`SELECT command FROM managed_support_reconnect_commands`); err == nil {
			t.Fatal("runtime role can read owner command")
		}
		if _, err := db.Exec(`DELETE FROM managed_support_reconnect_permits`); err == nil {
			t.Fatal("runtime role can mutate permits")
		}
		store, err := supportreconnectstore.New(db, f.guard, f.base.epoch)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = store.Issue(t.Context(), "reconnect-role-issue", f.command.CommandID, f.approval, f.issuer, f.base.now); !errors.Is(err, supportreconnectstore.ErrDenied) {
			t.Fatal("owner store accepted runtime connection")
		}
	}
	retryAt := time.UnixMilli(p.IssuedAtMs)
	if got, err := f.store.Issue(t.Context(), "reconnect-post-migration", f.command.CommandID, f.approval, f.issuer, retryAt); err != nil || got != p {
		t.Fatal("owner reapplication lost first permit", err)
	}
	if _, err := supportreconnectstore.New(fixtureOwner, f.guard, nil); !errors.Is(err, supportreconnectstore.ErrDenied) {
		t.Fatal("missing external epoch accepted")
	}
}
