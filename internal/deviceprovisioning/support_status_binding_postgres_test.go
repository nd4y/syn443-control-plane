//go:build postgres

package deviceprovisioning

import (
	"context"
	"database/sql"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusstore"
)

type statusBoundFixture struct {
	*statusStoreFixture
	head        atomic.Int64
	unavailable atomic.Bool
	incarnation int64
}

func (f *statusBoundFixture) epoch(context.Context) (int64, error) {
	if f.unavailable.Load() {
		return 0, errors.New("synthetic unavailable external head")
	}
	return f.head.Load(), nil
}

func newStatusBoundFixture(t *testing.T, target ...string) *statusBoundFixture {
	t.Helper()
	f := &statusBoundFixture{statusStoreFixture: newStatusStoreFixture(t, target...)}
	if _, err := fixtureOwner.Exec(`TRUNCATE public.managed_support_status_epoch`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := fixtureOwner.Exec(`TRUNCATE public.managed_support_status_epoch`); err != nil {
			t.Error(err)
		}
	})
	f.head.Store(7)
	supportStatusAuthorityEpoch(t, fixtureOwner, 7)
	r, err := supportstatusauthority.New(f.epoch)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := fixtureOwner.Begin()
	if err != nil {
		t.Fatal(err)
	}
	a, readErr := r.Read(t.Context(), tx, f.command.TargetDevice, f.actor, f.now)
	if err = tx.Rollback(); err != nil || readErr != nil {
		t.Fatal("prepare synthetic command from actual owner authority", readErr, err)
	}
	f.command.SecurityEpoch, f.command.RevocationFloor = a.SecurityEpoch, a.RevocationFloor
	f.incarnation = a.RequestGrantIncarnation
	// Only caller session/active-policy assertions remain fixture-owned. The
	// strict store independently reads real floors, exact ACL incarnation and head.
	if _, err = fixtureOwner.Exec(`UPDATE support_status_fixture_authority SET security_epoch=$1,revocation_floor=$2`, a.SecurityEpoch, a.RevocationFloor); err != nil {
		t.Fatal(err)
	}
	f.approval, err = policy.IssueSupportStatusApproval(f.command, f.actor, "config-test", f.configKey, f.command.ExpiresAtMs, f.now)
	if err != nil {
		t.Fatal(err)
	}
	f.result.RequestHash, err = supportstatus.RequestHash(f.command)
	if err != nil {
		t.Fatal(err)
	}
	original := f.guard
	f.guard = statusGuardFunc(func(ctx context.Context, tx *sql.Tx, check supportstatusstore.Check, at time.Time) error {
		if err := original(ctx, tx, check, at); err != nil {
			return err
		}
		if check.Action == supportstatus.GetGrant {
			var actor string
			if err := tx.QueryRowContext(ctx, `SELECT actor FROM catalog_acl WHERE actor=$1 AND action=$2 AND target_kind='device' AND target_id=$3 AND expires>$4 FOR SHARE`, check.Actor, supportstatus.GetGrant, check.Command.TargetDevice, at.Unix()).Scan(&actor); err != nil {
				return supportstatusstore.ErrDenied
			}
		}
		return nil
	})
	if _, err = fixtureOwner.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES($1,$2,'device',$3,$4)`, f.actor, supportstatus.GetGrant, f.command.TargetDevice, f.now.Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	f.store, err = supportstatusstore.NewBound(fixtureOwner, f.guard, f.epoch)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

type statusBindingSnapshot struct {
	Incarnation                   sql.NullInt64
	State, Input, Command, Permit string
	Result                        string
	Accepted                      int64
	Audits                        int
}

func statusBindingStored(t *testing.T, f *statusBoundFixture) statusBindingSnapshot {
	t.Helper()
	var out statusBindingSnapshot
	err := fixtureOwner.QueryRow(`SELECT c.request_grant_incarnation,c.state,c.input_hash,c.request_hash,
	 COALESCE(p.permit_hash,''),COALESCE(r.result_hash,''),COALESCE(r.accepted_at_ms,0),
	 (SELECT count(*) FROM catalog_audit WHERE before_hash=c.id)
	 FROM managed_support_status_commands c LEFT JOIN managed_support_status_permits p ON p.command_id=c.id
	 LEFT JOIN managed_support_status_results r ON r.command_id=c.id WHERE c.id=$1`, f.command.CommandID).
		Scan(&out.Incarnation, &out.State, &out.Input, &out.Command, &out.Permit, &out.Result, &out.Accepted, &out.Audits)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func statusBindingOperation(f *statusBoundFixture, operation string) error {
	ctx := context.Background()
	var err error
	switch operation {
	case "create-retry":
		_, _, err = f.store.Create(ctx, f.actor, f.request, statusWire(f.input), f.command, f.now)
	case "issue-first", "issue-retry":
		_, err = f.store.Issue(ctx, "status-binding-issue", f.command.CommandID, f.approval, f.issuer, f.now)
	case "accept-first":
		_, err = f.accept(f.now)
	case "accept-retry":
		_, err = f.accept(f.now.Add(6 * time.Minute))
	case "cancel":
		_, err = f.store.Cancel(ctx, f.actor, "status-binding-cancel", f.command.CommandID, f.now)
	case "expire":
		_, err = f.store.Expire(ctx, "status-binding-expire", f.command.CommandID, time.UnixMilli(f.command.ExpiresAtMs))
	case "metadata":
		_, _, err = f.store.Metadata(ctx, f.actor, "status-binding-get", f.command.CommandID, f.now)
	default:
		panic("unknown synthetic binding operation")
	}
	return err
}

func TestSupportStatusBindingPersistsFirstIncarnationAndExactRetry(t *testing.T) {
	f := newStatusBoundFixture(t)
	start, done := make(chan struct{}), make(chan error, 2)
	for range 2 {
		go func() { <-start; done <- statusBindingOperation(f, "create-retry") }()
	}
	close(start)
	if a, b := <-done, <-done; a != nil || b != nil {
		t.Fatal("same exact request did not converge on the first bound command", a, b)
	}
	first := statusBindingStored(t, f)
	if !first.Incarnation.Valid || first.Incarnation.Int64 != f.incarnation || first.Input != identity.Hash(statusWire(f.input)) {
		t.Fatal("first exact authority incarnation/raw input hash not persisted")
	}
	if _, _, err := f.store.Create(t.Context(), f.actor, f.request, append([]byte(" \n"), statusWire(f.input)...), f.command, f.now); !errors.Is(err, supportstatus.ErrConflict) {
		t.Fatal("bound retry adopted a different original request encoding")
	}
	if after := statusBindingStored(t, f); after != first {
		t.Fatal("reencoded request conflict changed original binding/audit")
	}
	for range 2 {
		if _, err := fixtureOwner.Exec(ConfigurationSchema + "\n" + ConfigurationRoles); err != nil {
			t.Fatal(err)
		}
	}
	if after := statusBindingStored(t, f); after != first {
		t.Fatal("repeat additive upgrade relabeled first admission")
	}
	if _, err := fixtureOwner.Exec(`UPDATE managed_support_status_commands SET request_grant_incarnation=request_grant_incarnation+1 WHERE id=$1`, f.command.CommandID); err == nil {
		t.Fatal("SQL allowed first incarnation replacement")
	}
	// A no-op ACL write must not make the same authority appear newly granted.
	if _, err := fixtureOwner.Exec(`UPDATE catalog_acl SET expires=expires WHERE actor=$1 AND action=$2 AND target_id=$3`, f.actor, supportstatus.RequestGrant, f.command.TargetDevice); err != nil {
		t.Fatal(err)
	}
	candidate := f.command
	candidate.RequestedAtMs += 1000
	candidate.ExpiresAtMs += 1000
	c, receipt, err := f.store.Create(t.Context(), f.actor, f.request, statusWire(f.input), candidate, f.now.Add(time.Second))
	if err != nil || c != f.command || receipt.State != "requested" {
		t.Fatal("exact unchanged-authority retry renewed original command")
	}
	f.issue(t)
	accepted, err := f.accept(f.now)
	if err != nil {
		t.Fatal(err)
	}
	f.roots = nil
	if retry, err := f.accept(f.now.Add(6 * time.Minute)); err != nil || retry != accepted {
		t.Fatal("bound historical exact result retry renewed or rejected receipt")
	}
	if c, receipt, err = f.store.Metadata(t.Context(), f.actor, "status-binding-history", f.command.CommandID, f.now.Add(6*time.Minute)); err != nil || c != f.command || receipt != accepted {
		t.Fatal("historical metadata lost original authority/receipt")
	}
	if after := statusBindingStored(t, f); after.Incarnation != first.Incarnation || after.Input != first.Input || after.Command != first.Command {
		t.Fatal("later operations changed original admission")
	}
}

func TestSupportStatusBindingRegrantCannotReviveAnyOperation(t *testing.T) {
	for _, operation := range []string{"create-retry", "issue-first", "issue-retry", "accept-first", "accept-retry", "cancel", "expire", "metadata"} {
		t.Run(operation, func(t *testing.T) {
			f := newStatusBoundFixture(t)
			f.createCommand(t)
			if operation != "issue-first" {
				f.issue(t)
			}
			if operation == "accept-retry" {
				if _, err := f.accept(f.now); err != nil {
					t.Fatal(err)
				}
			}
			before := statusBindingStored(t, f)
			// Restore exactly the same visible grant fields. Only its durable
			// incarnation distinguishes this new authorization from the original.
			tx, err := fixtureOwner.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if _, err = tx.Exec(`DELETE FROM catalog_acl WHERE actor=$1 AND action=$2 AND target_kind='device' AND target_id=$3`, f.actor, supportstatus.RequestGrant, f.command.TargetDevice); err != nil {
				t.Fatal(err)
			}
			if _, err = tx.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES($1,$2,'device',$3,$4)`, f.actor, supportstatus.RequestGrant, f.command.TargetDevice, f.now.Add(time.Hour).Unix()); err != nil {
				t.Fatal(err)
			}
			if err = tx.Commit(); err != nil {
				t.Fatal(err)
			}
			var current int64
			if err = fixtureOwner.QueryRow(`SELECT incarnation FROM managed_support_status_grant_incarnations WHERE actor=$1 AND action=$2 AND target_id=$3`, f.actor, supportstatus.RequestGrant, f.command.TargetDevice).Scan(&current); err != nil || current <= f.incarnation {
				t.Fatal("fixture did not install a new real grant incarnation")
			}
			if err = statusBindingOperation(f, operation); !errors.Is(err, supportstatusstore.ErrDenied) {
				t.Fatal("regranted operator authority revived old command", err)
			}
			if after := statusBindingStored(t, f); after != before {
				t.Fatal("denied regrant changed admission, result, permit or audit")
			}
		})
	}
}

func TestSupportStatusBindingMissingTrustAndHistoricalRowsFailClosed(t *testing.T) {
	for _, condition := range []string{"missing-head", "head-unavailable", "head-mismatch", "database-head-absent", "historical-unbound", "historical-completed", "legacy-cannot-downgrade"} {
		t.Run(condition, func(t *testing.T) {
			f := newStatusBoundFixture(t)
			if condition == "missing-head" {
				if _, err := supportstatusstore.NewBound(fixtureOwner, f.guard, nil); !errors.Is(err, supportstatusstore.ErrDenied) {
					t.Fatal("strict constructor accepted absent independent head")
				}
				return
			}
			switch condition {
			case "head-unavailable":
				f.unavailable.Store(true)
			case "head-mismatch":
				f.head.Store(8)
			case "database-head-absent":
				if _, err := fixtureOwner.Exec(`TRUNCATE managed_support_status_epoch`); err != nil {
					t.Fatal(err)
				}
			case "historical-unbound", "historical-completed":
				strict := f.store
				legacy, err := supportstatusstore.New(fixtureOwner, f.guard)
				if err != nil {
					t.Fatal(err)
				}
				f.store = legacy
				f.create(t)
				if condition == "historical-completed" {
					if _, err = f.accept(f.now); err != nil {
						t.Fatal(err)
					}
				}
				f.store = strict
				if _, err = fixtureOwner.Exec(ConfigurationSchema + "\n" + ConfigurationRoles); err != nil {
					t.Fatal(err)
				}
				if before := statusBindingStored(t, f); before.Incarnation.Valid {
					t.Fatal("upgrade guessed historical original authority")
				}
			case "legacy-cannot-downgrade":
				f.create(t)
				legacy, err := supportstatusstore.New(fixtureOwner, f.guard)
				if err != nil {
					t.Fatal(err)
				}
				f.store = legacy
			}
			if condition == "historical-unbound" || condition == "historical-completed" || condition == "legacy-cannot-downgrade" {
				before := statusBindingStored(t, f)
				for _, operation := range []string{"create-retry", "issue-retry", "accept-first", "accept-retry", "cancel", "expire", "metadata"} {
					if err := statusBindingOperation(f, operation); !errors.Is(err, supportstatusstore.ErrDenied) {
						t.Fatal("entry adopted or downgraded immutable admission", operation, err)
					}
				}
				if after := statusBindingStored(t, f); after != before {
					t.Fatal("denied entry changed historical/bound state")
				}
			} else {
				if err := statusBindingOperation(f, "create-retry"); !errors.Is(err, supportstatusstore.ErrDenied) {
					t.Fatal("untrusted external epoch admitted command", err)
				}
				var count int
				if err := fixtureOwner.QueryRow(`SELECT count(*) FROM managed_support_status_commands`).Scan(&count); err != nil || count != 0 {
					t.Fatal("missing trust left a partial command")
				}
			}
		})
	}
}

func TestSupportStatusBindingRechecksLockWaitAndRequiredAudit(t *testing.T) {
	t.Run("incarnation-change-commits-while-exact-retry-waits", func(t *testing.T) {
		f := newStatusBoundFixture(t)
		f.createCommand(t)
		before := statusBindingStored(t, f)
		lock, err := fixtureOwner.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Rollback()
		if _, err = lock.Exec(`UPDATE catalog_acl SET expires=expires+1 WHERE actor=$1 AND action=$2 AND target_id=$3`, f.actor, supportstatus.RequestGrant, f.command.TargetDevice); err != nil {
			t.Fatal(err)
		}
		var xid int64
		if err = lock.QueryRow(`SELECT txid_current()`).Scan(&xid); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- statusBindingOperation(f, "create-retry") }()
		waitStatusAuthorityLock(t, xid)
		// Restore the original visible fields before commit. A row-lock waiter
		// can read that live ACL, but must still reject its new incarnation.
		if _, err = lock.Exec(`UPDATE catalog_acl SET expires=$4 WHERE actor=$1 AND action=$2 AND target_id=$3`, f.actor, supportstatus.RequestGrant, f.command.TargetDevice, f.now.Add(time.Hour).Unix()); err != nil {
			t.Fatal(err)
		}
		if err = lock.Commit(); err != nil {
			t.Fatal(err)
		}
		if err = <-done; !errors.Is(err, supportstatusstore.ErrDenied) {
			t.Fatal("retry adopted new grant after actual authority-lock wait", err)
		}
		if after := statusBindingStored(t, f); after != before {
			t.Fatal("lock-wait denial changed original binding")
		}
	})
	t.Run("external-head-changes-after-required-create-audit", func(t *testing.T) {
		f := newStatusBoundFixture(t)
		var calls atomic.Int32
		var observed atomic.Bool
		guard := statusGuardFunc(func(ctx context.Context, tx *sql.Tx, check supportstatusstore.Check, at time.Time) error {
			if calls.Add(1) == 3 {
				var count int
				if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM catalog_audit WHERE action=$1`, supportstatus.RequestGrant).Scan(&count); err != nil || count != 1 {
					return supportstatusstore.ErrDenied
				}
				observed.Store(true)
				f.head.Store(8)
			}
			return f.guard(ctx, tx, check, at)
		})
		store, err := supportstatusstore.NewBound(fixtureOwner, guard, f.epoch)
		if err != nil {
			t.Fatal(err)
		}
		f.store = store
		if err = statusBindingOperation(f, "create-retry"); !errors.Is(err, supportstatusstore.ErrDenied) || !observed.Load() {
			t.Fatal("create did not require original head after audit", err)
		}
		var commands, audits int
		if err = fixtureOwner.QueryRow(`SELECT (SELECT count(*) FROM managed_support_status_commands),(SELECT count(*) FROM catalog_audit WHERE action=$1)`, supportstatus.RequestGrant).Scan(&commands, &audits); err != nil || commands != 0 || audits != 0 {
			t.Fatal("failed final authority check retained binding/audit")
		}
	})
}

func TestSupportStatusBindingMetadataRequiresExactCallerAndOwner(t *testing.T) {
	f := newStatusBoundFixture(t)
	f.create(t)
	before := statusBindingStored(t, f)
	if _, err := fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1 AND action=$2`, f.actor, supportstatus.GetGrant); err != nil {
		t.Fatal(err)
	}
	// The fixture retains the actor's wildcard ACL from ordinary provisioning.
	// That wildcard does not authorize this exact metadata operation.
	if err := statusBindingOperation(f, "metadata"); !errors.Is(err, supportstatusstore.ErrDenied) {
		t.Fatal("request/wildcard permission granted metadata")
	}
	if after := statusBindingStored(t, f); after != before {
		t.Fatal("denied metadata changed stored state")
	}
	viewer := identity.Hash([]byte("synthetic independent metadata viewer"))
	if _, err := fixtureOwner.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES($1,$2,'device',$3,$4)`, viewer, supportstatus.GetGrant, f.command.TargetDevice, f.now.Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	c, receipt, err := f.store.Metadata(t.Context(), viewer, "status-binding-view", f.command.CommandID, f.now)
	if err != nil || c != f.command || receipt.State != "requested" {
		t.Fatal("separately authorized viewer could not read bound metadata", err)
	}
	var audits int
	if err = fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_audit WHERE actor=$1 AND action=$2 AND target=$3 AND request_id='status-binding-view' AND before_hash=$4`, viewer, supportstatus.GetGrant, f.command.TargetDevice, f.command.CommandID).Scan(&audits); err != nil || audits != 1 {
		t.Fatal("metadata read lacks exact caller/device audit")
	}
	audited := statusBindingStored(t, f)
	if _, err = fixtureOwner.Exec(`CREATE FUNCTION support_status_binding_audit_fail() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN IF NEW.action='support.status.get' THEN RAISE EXCEPTION 'synthetic required metadata audit'; END IF; RETURN NEW; END$$;
	 CREATE TRIGGER support_status_binding_audit_fail BEFORE INSERT ON catalog_audit FOR EACH ROW EXECUTE FUNCTION support_status_binding_audit_fail()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS support_status_binding_audit_fail ON catalog_audit;DROP FUNCTION IF EXISTS support_status_binding_audit_fail()`); err != nil {
			t.Error(err)
		}
	})
	if _, _, err = f.store.Metadata(t.Context(), viewer, "status-binding-failed-audit", f.command.CommandID, f.now); !errors.Is(err, supportstatusstore.ErrUnavailable) {
		t.Fatal("metadata returned without required audit")
	}
	if after := statusBindingStored(t, f); after != audited {
		t.Fatal("failed metadata audit changed stored evidence")
	}
	for _, db := range []*sql.DB{fixtureControl, fixtureDevice, fixtureSigner, fixtureSourceWorker} {
		var calls atomic.Int32
		guard := statusGuardFunc(func(context.Context, *sql.Tx, supportstatusstore.Check, time.Time) error { calls.Add(1); return nil })
		store, err := supportstatusstore.NewBound(db, guard, f.epoch)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err = store.Metadata(t.Context(), viewer, "status-binding-runtime", f.command.CommandID, f.now); !errors.Is(err, supportstatusstore.ErrDenied) || calls.Load() != 0 {
			t.Fatal("runtime role reached owner-bound metadata guard")
		}
		var allowed bool
		if err = db.QueryRow(`SELECT has_column_privilege(current_user,'managed_support_status_commands','request_grant_incarnation','SELECT,INSERT,UPDATE,REFERENCES')`).Scan(&allowed); err != nil || allowed {
			t.Fatal("new admission column expanded runtime access")
		}
	}
}

type statusWideDeadlineGuard struct{ statusGuardFunc }

func (g statusWideDeadlineGuard) PermitUntil(context.Context, *sql.Tx, supportstatusstore.Check, time.Time) (int64, error) {
	return supportstatus.MaxInteger, nil
}

func TestSupportStatusBindingPermitDeadlineUsesSameExactAuthority(t *testing.T) {
	t.Run("new-command-requires-minimum-but-retry-does-not-renew-it", func(t *testing.T) {
		f := newStatusBoundFixture(t)
		if _, err := fixtureOwner.Exec(`UPDATE catalog_acl SET expires=$4 WHERE actor=$1 AND action=$2 AND target_id=$3`, f.actor, supportstatus.RequestGrant, f.command.TargetDevice, f.now.Add(59*time.Second).Unix()); err != nil {
			t.Fatal(err)
		}
		if err := statusBindingOperation(f, "create-retry"); !errors.Is(err, supportstatusstore.ErrDenied) {
			t.Fatal("new request admitted with less than minimum authority", err)
		}
		var commands, audits int
		if err := fixtureOwner.QueryRow(`SELECT (SELECT count(*) FROM managed_support_status_commands),(SELECT count(*) FROM catalog_audit WHERE action=$1)`, supportstatus.RequestGrant).Scan(&commands, &audits); err != nil || commands != 0 || audits != 0 {
			t.Fatal("insufficient lifetime retained a partial admission")
		}
		if _, err := fixtureOwner.Exec(`UPDATE catalog_acl SET expires=$4 WHERE actor=$1 AND action=$2 AND target_id=$3`, f.actor, supportstatus.RequestGrant, f.command.TargetDevice, f.now.Add(61*time.Second).Unix()); err != nil {
			t.Fatal(err)
		}
		f.createCommand(t)
		before := statusBindingStored(t, f)
		if c, receipt, err := f.store.Create(t.Context(), f.actor, f.request, statusWire(f.input), f.command, f.now.Add(2*time.Second)); err != nil || c != f.command || receipt.State != "requested" {
			t.Fatal("exact retry incorrectly required a fresh minimum lifetime", err)
		}
		if after := statusBindingStored(t, f); after.Incarnation != before.Incarnation || after.Command != before.Command {
			t.Fatal("retry reset original admission lifetime")
		}
	})
	t.Run("permit-clamps-wide-callback-to-original-authority", func(t *testing.T) {
		f := newStatusBoundFixture(t)
		until := f.now.Add(90 * time.Second)
		if _, err := fixtureOwner.Exec(`UPDATE catalog_acl SET expires=$4 WHERE actor=$1 AND action=$2 AND target_id=$3`, f.actor, supportstatus.RequestGrant, f.command.TargetDevice, until.Unix()); err != nil {
			t.Fatal(err)
		}
		store, err := supportstatusstore.NewBound(fixtureOwner, statusWideDeadlineGuard{f.guard}, f.epoch)
		if err != nil {
			t.Fatal(err)
		}
		f.store = store
		f.createCommand(t)
		first := f.issue(t)
		if first.ExpiresAtMs != until.UnixMilli() {
			t.Fatal("permit trusted a wider callback deadline than the bound original authority")
		}
		before := statusBindingStored(t, f)
		if _, err = f.store.Issue(t.Context(), "status-binding-expired-issue", f.command.CommandID, f.approval, f.issuer, until); !errors.Is(err, supportstatusstore.ErrDenied) {
			t.Fatal("expired original authority renewed a bound permit")
		}
		if after := statusBindingStored(t, f); after != before {
			t.Fatal("expired bound issuance changed stored permit/audit")
		}
	})
}
