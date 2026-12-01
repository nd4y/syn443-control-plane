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
	"github.com/nd4y/syn443-control-plane/internal/supportreconnectstore"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

// This fixture supplies only synthetic authenticated request context. Current
// account/device/ACL rows are really locked, and the store independently checks
// current exact original incarnation, shared floors and the external head.
func reconnectCapGuard() reconnectGuardFunc {
	return func(ctx context.Context, tx *sql.Tx, c supportreconnectstore.Check, at time.Time) (int64, error) {
		id, err := supportreconnectstore.CommandID(c.RequestedBy, c.OriginalRequestID)
		input := supportstatus.ReconnectRequest{SchemaVersion: 1, Action: supportstatus.ReconnectAction, TargetDevice: c.Command.TargetDevice, TTLSeconds: int((c.Command.ExpiresAtMs - c.Command.RequestedAtMs) / 1000)}
		if err != nil || c.Action != supportstatus.ReconnectRequestGrant || c.Actor != c.RequestedBy || id != c.Command.CommandID || c.InputHash != identity.Hash(statusWire(input)) {
			return 0, supportreconnectstore.ErrDenied
		}
		var unused string
		if tx.QueryRowContext(ctx, `SELECT owner FROM identity_accounts WHERE owner=(SELECT owner FROM identity_devices WHERE id=$1) FOR SHARE`, c.Command.TargetDevice).Scan(&unused) != nil {
			return 0, supportreconnectstore.ErrDenied
		}
		if tx.QueryRowContext(ctx, `SELECT id FROM identity_devices WHERE id=$1 FOR SHARE`, c.Command.TargetDevice).Scan(&unused) != nil {
			return 0, supportreconnectstore.ErrDenied
		}
		var until int64
		if tx.QueryRowContext(ctx, `SELECT expires FROM catalog_acl WHERE actor=$1 AND action='support.reconnect.suggest' AND target_kind='device' AND target_id=$2 FOR SHARE`, c.Actor, c.Command.TargetDevice).Scan(&until) != nil || until*1000 <= at.UnixMilli() {
			return 0, supportreconnectstore.ErrDenied
		}
		return until * 1000, nil
	}
}
func reconnectCapStore(t *testing.T, f *reconnectStoreFixture, db *sql.DB) *supportreconnectstore.Store {
	t.Helper()
	store, err := supportreconnectstore.New(db, reconnectCapGuard(), f.base.epoch)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

type reconnectCapRequest struct {
	actor, id string
	input     supportstatus.ReconnectRequest
	command   supportstatus.ReconnectCommand
	at        time.Time
}

func reconnectCapCandidate(t *testing.T, actor, id, device string, at time.Time) reconnectCapRequest {
	t.Helper()
	commandID, err := supportreconnectstore.CommandID(actor, id)
	if err != nil {
		t.Fatal(err)
	}
	c := supportstatus.ReconnectCommand{SchemaVersion: 1, Action: supportstatus.ReconnectAction, CommandID: commandID, TargetDevice: device, RequestedAtMs: at.UnixMilli(), ExpiresAtMs: at.Add(5 * time.Minute).UnixMilli()}
	var grant string
	if err = fixtureOwner.QueryRow(`SELECT d.jkt,a.grant_hash,e.security_epoch,GREATEST(af.floor,df.floor)
	 FROM identity_devices d JOIN identity_accounts a ON a.owner=d.owner
	 JOIN managed_support_status_account_floors af ON af.owner=a.owner JOIN managed_support_status_device_floors df ON df.device=d.id
	 CROSS JOIN managed_support_status_epoch e WHERE d.id=$1 AND e.singleton`, device).Scan(&c.KeyThumbprint, &grant, &c.SecurityEpoch, &c.RevocationFloor); err != nil {
		t.Fatal(err)
	}
	c.AuthorizationBinding = identity.Hash([]byte(c.KeyThumbprint + "\x00" + grant))
	return reconnectCapRequest{actor: actor, id: id, input: supportstatus.ReconnectRequest{SchemaVersion: 1, Action: supportstatus.ReconnectAction, TargetDevice: device, TTLSeconds: 300}, command: c, at: at}
}
func (r reconnectCapRequest) create(ctx context.Context, s *supportreconnectstore.Store) (supportreconnectstore.Metadata, error) {
	return s.Create(ctx, r.actor, r.id, statusWire(r.input), r.command, r.at)
}
func reconnectCapGrant(t *testing.T, actor, device string, until time.Time) {
	t.Helper()
	if _, err := fixtureOwner.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES($1,'support.reconnect.suggest','device',$2,$3)`, actor, device, until.Unix()); err != nil {
		t.Fatal(err)
	}
}
func reconnectCapWaiters(t *testing.T, key string, count int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		var waiting int
		if err := fixtureOwner.QueryRow(`SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted
		 AND classid::bigint=((hashtextextended($1,0)>>32)&4294967295) AND objid::bigint=(hashtextextended($1,0)&4294967295)`, key).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting >= count {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("create did not wait on the verified device capacity lock")
}

func TestSupportReconnectPendingCapPreservesExactRetryAndDeviceScope(t *testing.T) {
	f := newReconnectStoreFixture(t)
	f.create(t)
	s := reconnectCapStore(t, f, fixtureOwner)
	second := reconnectCapCandidate(t, f.base.actor, "reconnect-cap-second", f.command.TargetDevice, f.base.now)
	before := reconnectStored(t, f)
	if _, err := second.create(t.Context(), s); !errors.Is(err, supportstatus.ErrConflict) {
		t.Fatal("second live command exceeded device capacity")
	}
	if reconnectStored(t, f) != before {
		t.Fatal("capacity conflict changed state/audit")
	}
	candidate := f.command
	candidate.RequestedAtMs += 1000
	candidate.ExpiresAtMs += 1000
	retry, err := s.Create(t.Context(), f.base.actor, "reconnect-request-0001", statusWire(f.input), candidate, f.base.now)
	if err != nil || retry.Command != f.command || retry.State != "requested" {
		t.Fatal("full capacity denied or renewed exact original retry")
	}
	if after := reconnectStored(t, f); after.Commands != 1 || after.Audits != before.Audits+1 {
		t.Fatal("exact retry consumed another slot")
	}
	other := identity.Hash([]byte("synthetic reconnect cap other operator"))
	reconnectCapGrant(t, other, f.command.TargetDevice, f.base.now.Add(time.Hour))
	foreign := reconnectCapCandidate(t, other, "reconnect-cap-other-actor", f.command.TargetDevice, f.base.now)
	if _, err = foreign.create(t.Context(), s); !errors.Is(err, supportstatus.ErrConflict) {
		t.Fatal("another operator bypassed per-device capacity")
	}
	device := "reconnect-cap-device-0002"
	key := identity.Hash([]byte("synthetic reconnect cap second device key"))
	if _, err = fixtureOwner.Exec(`INSERT INTO identity_devices(id,owner,jkt,request_body,receipt,approved) VALUES($1,$2,$3,$4,$5,true)`, device, f.base.owner, key, []byte("synthetic request"), []byte("synthetic receipt")); err != nil {
		t.Fatal(err)
	}
	reconnectCapGrant(t, f.base.actor, device, f.base.now.Add(time.Hour))
	separate := reconnectCapCandidate(t, f.base.actor, "reconnect-cap-other-device", device, f.base.now)
	if _, err = separate.create(t.Context(), s); err != nil {
		t.Fatal("pending suggestion on one device blocked another device", err)
	}
	if after := reconnectStored(t, f); after.Commands != 2 {
		t.Fatal("different device reservation was lost")
	}
}

func TestSupportReconnectPendingCapReleasesOnlyIneligibleCommands(t *testing.T) {
	for _, kind := range []string{"canceled", "completed", "expired-command", "expired-state", "expired-permit", "expired-acl", "regrant", "account-binding", "device-floor", "epoch"} {
		t.Run(kind, func(t *testing.T) {
			f := newReconnectStoreFixture(t)
			at := f.base.now
			actor := f.base.actor
			if kind == "expired-acl" {
				if _, err := fixtureOwner.Exec(`UPDATE catalog_acl SET expires=$1 WHERE actor=$2 AND action='support.reconnect.suggest' AND target_id=$3`, at.Add(80*time.Second).Unix(), actor, f.command.TargetDevice); err != nil {
					t.Fatal(err)
				}
			}
			f.create(t)
			var advancedDeviceFloor int64
			switch kind {
			case "canceled":
				if _, err := f.store.Cancel(t.Context(), actor, "reconnect-cap-cancel", f.command.CommandID, at); err != nil {
					t.Fatal(err)
				}
			case "completed":
				f.issue(t)
				if _, err := f.accept(at.Add(time.Second)); err != nil {
					t.Fatal(err)
				}
				at = at.Add(2 * time.Second)
			case "expired-command":
				at = time.UnixMilli(f.command.ExpiresAtMs)
			case "expired-state":
				at = time.UnixMilli(f.command.ExpiresAtMs)
				if _, err := f.store.Expire(t.Context(), "reconnect-cap-expire", f.command.CommandID, at); err != nil {
					t.Fatal(err)
				}
			case "expired-permit":
				operator := f.operator
				operator.UntilMs = at.Add(50 * time.Second).UnixMilli()
				var err error
				f.approval, err = policy.IssueSupportReconnectApproval(f.command, operator, "config-test", f.base.configKey, at)
				if err != nil {
					t.Fatal(err)
				}
				p := f.issue(t)
				at = time.UnixMilli(p.ExpiresAtMs)
			case "expired-acl":
				at = at.Add(81 * time.Second)
				actor = identity.Hash([]byte("synthetic reconnect cap replacement operator"))
				reconnectCapGrant(t, actor, f.command.TargetDevice, at.Add(time.Hour))
			case "regrant":
				if _, err := fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1 AND action='support.reconnect.suggest' AND target_id=$2`, actor, f.command.TargetDevice); err != nil {
					t.Fatal(err)
				}
				reconnectCapGrant(t, actor, f.command.TargetDevice, at.Add(time.Hour))
			case "account-binding":
				if _, err := fixtureOwner.Exec(`UPDATE identity_accounts SET grant_hash=$1 WHERE owner=$2`, identity.Hash([]byte("synthetic replacement account grant")), f.base.owner); err != nil {
					t.Fatal(err)
				}
			case "device-floor":
				// Isolate floor staleness while preserving the approved device.
				// The owner fixture advances the same sequence as the real trigger.
				if err := fixtureOwner.QueryRow(`UPDATE public.managed_support_status_device_floors
				 SET floor=nextval('public.managed_support_status_authority_sequence'::regclass)
				 WHERE device=$1 RETURNING floor`, f.command.TargetDevice).Scan(&advancedDeviceFloor); err != nil ||
					advancedDeviceFloor <= f.command.RevocationFloor {
					t.Fatal("fixture did not advance the effective revocation floor", err)
				}
			case "epoch":
				if _, err := fixtureOwner.Exec(`UPDATE managed_support_status_epoch SET security_epoch=security_epoch+1 WHERE singleton`); err != nil {
					t.Fatal(err)
				}
				f.base.head.Add(1)
			}
			var original []byte
			var originalIncarnation int64
			var originalState string
			if err := fixtureOwner.QueryRow(`SELECT command,request_grant_incarnation,state FROM managed_support_reconnect_commands WHERE id=$1`, f.command.CommandID).Scan(&original, &originalIncarnation, &originalState); err != nil {
				t.Fatal(err)
			}
			s := reconnectCapStore(t, f, fixtureOwner)
			next := reconnectCapCandidate(t, actor, "reconnect-cap-replacement", f.command.TargetDevice, at)
			if kind == "device-floor" && (next.command.TargetDevice != f.command.TargetDevice ||
				next.command.KeyThumbprint != f.command.KeyThumbprint || next.command.AuthorizationBinding != f.command.AuthorizationBinding ||
				next.command.SecurityEpoch != f.command.SecurityEpoch || next.command.RevocationFloor != advancedDeviceFloor) {
				t.Fatal("new floor changed the holder's identity or was not stamped into the new command")
			}
			if admitted, err := next.create(t.Context(), s); err != nil || admitted.Command != next.command || admitted.State != "requested" {
				t.Fatal("ineligible pending command retained capacity", err)
			}
			if snapshot := reconnectStored(t, f); snapshot.Commands != 2 {
				t.Fatal("replacement did not preserve both immutable command records")
			}
			third := reconnectCapCandidate(t, actor, "reconnect-cap-third", f.command.TargetDevice, at)
			if _, err := third.create(t.Context(), s); !errors.Is(err, supportstatus.ErrConflict) {
				t.Fatal("replacement did not occupy exactly one slot")
			}
			var saved []byte
			var incarnation int64
			var state string
			if err := fixtureOwner.QueryRow(`SELECT command,request_grant_incarnation,state FROM managed_support_reconnect_commands WHERE id=$1`, f.command.CommandID).Scan(&saved, &incarnation, &state); err != nil || string(saved) != string(original) || incarnation != originalIncarnation || state != originalState {
				t.Fatal("capacity admission rewrote obsolete immutable history")
			}
			if kind == "regrant" || kind == "account-binding" || kind == "device-floor" || kind == "epoch" {
				if _, err := f.store.Create(t.Context(), f.base.actor, "reconnect-request-0001", statusWire(f.input), f.command, at); !errors.Is(err, supportreconnectstore.ErrDenied) {
					t.Fatal("replacement adopted old authority on exact retry")
				}
			}
			if kind == "expired-permit" {
				if _, err := f.store.Issue(t.Context(), "reconnect-cap-old-issue", f.command.CommandID, f.approval, f.issuer, at); !errors.Is(err, supportreconnectstore.ErrDenied) {
					t.Fatal("expired first permit revived beside replacement")
				}
			}
		})
	}
}

func TestSupportReconnectPendingCapSerializesDistinctConcurrentRequests(t *testing.T) {
	f := newReconnectStoreFixture(t)
	s := reconnectCapStore(t, f, fixtureOwner)
	first := reconnectCapCandidate(t, f.base.actor, "reconnect-cap-race-a", f.command.TargetDevice, f.base.now)
	second := reconnectCapCandidate(t, f.base.actor, "reconnect-cap-race-b", f.command.TargetDevice, f.base.now)
	lock, err := fixtureOwner.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Rollback()
	key := "support-reconnect/device/" + f.command.TargetDevice
	if _, err = lock.Exec(`SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, key); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 2)
	go func() { _, err := first.create(ctx, s); done <- err }()
	go func() { _, err := second.create(ctx, s); done <- err }()
	reconnectCapWaiters(t, key, 2)
	if err = lock.Rollback(); err != nil {
		t.Fatal(err)
	}
	a, b := <-done, <-done
	if (a == nil) == (b == nil) || a != nil && !errors.Is(a, supportstatus.ErrConflict) || b != nil && !errors.Is(b, supportstatus.ErrConflict) {
		t.Fatal("two concurrent request IDs did not reserve a single slot")
	}
	snapshot := reconnectStored(t, f)
	if snapshot.Commands != 1 || snapshot.Audits != 1 || snapshot.Permits != 0 || snapshot.Results != 0 {
		t.Fatal("capacity race left duplicate admission or audit")
	}
}

func TestSupportReconnectPendingCapWaitsAndAuditRollbackPreserveAuthority(t *testing.T) {
	t.Run("authority-time-includes-device-lock-wait", func(t *testing.T) {
		f := newReconnectStoreFixture(t)
		s := reconnectCapStore(t, f, fixtureOwner)
		if _, err := fixtureOwner.Exec(`UPDATE catalog_acl SET expires=$1 WHERE actor=$2 AND action='support.reconnect.suggest' AND target_id=$3`, f.base.now.Add(61*time.Second).Unix(), f.base.actor, f.command.TargetDevice); err != nil {
			t.Fatal(err)
		}
		r := reconnectCapCandidate(t, f.base.actor, "reconnect-cap-near-deadline", f.command.TargetDevice, f.base.now)
		lock, err := fixtureOwner.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Rollback()
		key := "support-reconnect/device/" + f.command.TargetDevice
		if _, err = lock.Exec(`SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, key); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() { _, err := r.create(ctx, s); done <- err }()
		reconnectCapWaiters(t, key, 1)
		time.Sleep(1100 * time.Millisecond)
		if err = lock.Rollback(); err != nil {
			t.Fatal(err)
		}
		if err = <-done; !errors.Is(err, supportreconnectstore.ErrDenied) {
			t.Fatal("device wait renewed insufficient original authority")
		}
		if snapshot := reconnectStored(t, f); snapshot.Commands != 0 || snapshot.Audits != 0 {
			t.Fatal("expired admission retained capacity or audit")
		}
	})
	t.Run("audit-rollback-releases-slot-to-waiter", func(t *testing.T) {
		f := newReconnectStoreFixture(t)
		first := reconnectCapCandidate(t, f.base.actor, "reconnect-cap-audit-fail", f.command.TargetDevice, f.base.now)
		second := reconnectCapCandidate(t, f.base.actor, "reconnect-cap-audit-next", f.command.TargetDevice, f.base.now)
		if _, err := fixtureOwner.Exec(`CREATE FUNCTION reconnect_cap_audit_fail() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN IF NEW.action='support.reconnect.suggest' AND NEW.request_id='reconnect-cap-audit-fail' THEN RAISE EXCEPTION 'synthetic cap audit failure';END IF;RETURN NEW;END$$;
		 CREATE TRIGGER reconnect_cap_audit_fail BEFORE INSERT ON catalog_audit FOR EACH ROW EXECUTE FUNCTION reconnect_cap_audit_fail()`); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS reconnect_cap_audit_fail ON catalog_audit;DROP FUNCTION IF EXISTS reconnect_cap_audit_fail()`); err != nil {
				t.Error(err)
			}
		})
		held, release := make(chan struct{}), make(chan struct{})
		defer func() {
			select {
			case <-release:
			default:
				close(release)
			}
		}()
		var calls atomic.Int32
		base := reconnectCapGuard()
		guard := reconnectGuardFunc(func(ctx context.Context, tx *sql.Tx, c supportreconnectstore.Check, at time.Time) (int64, error) {
			until, err := base(ctx, tx, c, at)
			if err == nil && c.RequestID == first.id && calls.Add(1) == 2 {
				close(held)
				select {
				case <-release:
				case <-ctx.Done():
					return 0, ctx.Err()
				}
			}
			return until, err
		})
		s, err := supportreconnectstore.New(fixtureOwner, guard, f.base.epoch)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		failed, next := make(chan error, 1), make(chan error, 1)
		go func() { _, err := first.create(ctx, s); failed <- err }()
		select {
		case <-held:
		case <-ctx.Done():
			t.Fatal("first request did not acquire its serialized device/command scope")
		}
		go func() { _, err := second.create(ctx, s); next <- err }()
		reconnectCapWaiters(t, "support-reconnect/device/"+f.command.TargetDevice, 1)
		close(release)
		if err = <-failed; !errors.Is(err, supportreconnectstore.ErrUnavailable) {
			t.Fatal("required audit failure was not returned")
		}
		if err = <-next; err != nil {
			t.Fatal("rollback leaked capacity into next transaction", err)
		}
		var id string
		if err = fixtureOwner.QueryRow(`SELECT id FROM managed_support_reconnect_commands`).Scan(&id); err != nil || id != second.command.CommandID {
			t.Fatal("rollback retained wrong admission")
		}
		if snapshot := reconnectStored(t, f); snapshot.Commands != 1 || snapshot.Audits != 1 {
			t.Fatal("audit rollback leaked command or audit")
		}
	})
}

func TestSupportReconnectPendingCapRetainsOwnerAndStatusIsolation(t *testing.T) {
	f := newReconnectStoreFixture(t)
	f.create(t)
	f.base.create(t)
	r := reconnectCapCandidate(t, f.base.actor, "reconnect-cap-role-test", f.command.TargetDevice, f.base.now)
	before := reconnectStored(t, f)
	for _, db := range []*sql.DB{fixtureControl, fixtureDevice, fixtureSigner, fixtureSourceWorker} {
		if _, err := r.create(t.Context(), reconnectCapStore(t, f, db)); !errors.Is(err, supportreconnectstore.ErrDenied) {
			t.Fatal("runtime role reached owner capacity mutation")
		}
		if _, err := db.Exec(`SELECT command FROM managed_support_reconnect_commands`); err == nil {
			t.Fatal("capacity index granted runtime read")
		}
	}
	if reconnectStored(t, f) != before {
		t.Fatal("role denials changed capacity/audit")
	}
	if _, err := fixtureOwner.Exec(supportreconnectstore.Schema); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM pg_indexes WHERE schemaname='public' AND indexname='managed_support_reconnect_pending_device'`).Scan(&count); err != nil || count != 1 {
		t.Fatal("pending device index missing after additive owner reapplication")
	}
	if reconnectStored(t, f) != before {
		t.Fatal("index reapplication changed immutable history")
	}
}
