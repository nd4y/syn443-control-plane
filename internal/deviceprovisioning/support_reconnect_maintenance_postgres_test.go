//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportreconnectstore"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

type reconnectMaintenanceFixture struct {
	*reconnectStoreFixture
	request reconnectCapRequest
	signed  string
}

func newReconnectMaintenanceFixture(t *testing.T) *reconnectMaintenanceFixture {
	t.Helper()
	f := newReconnectStoreFixture(t)
	return &reconnectMaintenanceFixture{reconnectStoreFixture: f, request: reconnectCapRequest{
		actor: f.base.actor, id: "reconnect-request-0001", input: f.input, command: f.command, at: f.base.now,
	}}
}

// Separate declared fixture devices respect the real one-pending-per-device cap.
// Only caller authentication is synthetic; current rows, signatures, children,
// immutable constraints and all maintenance SQL are exercised unchanged.
func reconnectMaintenanceSibling(t *testing.T, f *reconnectMaintenanceFixture, name string) *reconnectMaintenanceFixture {
	t.Helper()
	device := "reconnect-maintenance-" + name
	key := identity.Hash([]byte("synthetic reconnect maintenance key " + name))
	if _, err := fixtureOwner.Exec(`INSERT INTO identity_devices(id,owner,jkt,request_body,receipt,approved) VALUES($1,$2,$3,$4,$5,true)`, device, f.base.owner, key, []byte("synthetic request"), []byte("synthetic receipt")); err != nil {
		t.Fatal(err)
	}
	reconnectCapGrant(t, f.base.actor, device, f.base.now.Add(time.Hour))
	request := reconnectCapCandidate(t, f.base.actor, "reconnect-maintenance-"+name, device, f.base.now)
	c := *f.reconnectStoreFixture
	c.command, c.input = request.command, request.input
	c.result.CommandID = c.command.CommandID
	var err error
	c.result.RequestHash, err = supportstatus.ReconnectRequestHash(c.command)
	if err != nil {
		t.Fatal(err)
	}
	if err = fixtureOwner.QueryRow(`SELECT incarnation FROM managed_support_reconnect_incarnations WHERE actor=$1 AND target_id=$2`, f.base.actor, device).Scan(&c.incarnation); err != nil {
		t.Fatal(err)
	}
	c.operator.GrantIncarnation = c.incarnation
	c.approval, err = policy.IssueSupportReconnectApproval(c.command, c.operator, "config-test", f.base.configKey, f.base.now)
	if err != nil {
		t.Fatal(err)
	}
	c.guard = reconnectGuardFunc(func(ctx context.Context, tx *sql.Tx, check supportreconnectstore.Check, at time.Time) (int64, error) {
		if check.Command != c.command || check.RequestedBy != f.base.actor || check.OriginalRequestID != request.id {
			return 0, supportreconnectstore.ErrDenied
		}
		// This fixture supplies authenticated owner/device context for setup only.
		// Keep real account/device/original-ACL locking and independent store fences.
		check.Action, check.Actor = supportstatus.ReconnectRequestGrant, check.RequestedBy
		return reconnectCapGuard()(ctx, tx, check, at)
	})
	c.store, err = supportreconnectstore.New(fixtureOwner, c.guard, f.base.epoch)
	if err != nil {
		t.Fatal(err)
	}
	return &reconnectMaintenanceFixture{reconnectStoreFixture: &c, request: request}
}
func (f *reconnectMaintenanceFixture) createCommand(t *testing.T) {
	t.Helper()
	if _, err := f.request.create(t.Context(), f.store); err != nil {
		t.Fatal(err)
	}
}
func (f *reconnectMaintenanceFixture) create(t *testing.T) {
	t.Helper()
	f.createCommand(t)
	f.signed = f.issue(t).Compact
}
func reconnectMaintenanceRun(t *testing.T, f *reconnectMaintenanceFixture, at time.Time, batch int, want supportreconnectstore.MaintenanceSummary) {
	t.Helper()
	got, err := f.store.Maintain(t.Context(), at, supportreconnectstore.MinRetention, batch)
	if err != nil || got != want {
		t.Fatal("maintenance did not commit the exact bounded count", err)
	}
}
func reconnectMaintenanceCounts(t *testing.T, commands, permits, results int) {
	t.Helper()
	var c, p, r int
	if err := fixtureOwner.QueryRow(`SELECT (SELECT count(*) FROM managed_support_reconnect_commands),
 (SELECT count(*) FROM managed_support_reconnect_permits),(SELECT count(*) FROM managed_support_reconnect_results)`).Scan(&c, &p, &r); err != nil || c != commands || p != permits || r != results {
		t.Fatal("maintenance changed an unexpected parent or child count")
	}
}
func reconnectMaintenanceStored(t *testing.T, id string) (string, int) {
	t.Helper()
	var state string
	var count int
	if err := fixtureOwner.QueryRow(`SELECT state,(SELECT count(*) FROM managed_support_reconnect_results WHERE command_id=$1) FROM managed_support_reconnect_commands WHERE id=$1`, id).Scan(&state, &count); err != nil {
		t.Fatal(err)
	}
	return state, count
}

func TestSupportReconnectMaintenanceExpiresRevokedRequestsAtTheExactDeadline(t *testing.T) {
	f := newReconnectMaintenanceFixture(t)
	short := f.operator
	short.UntilMs = f.base.now.Add(50 * time.Second).UnixMilli()
	var signErr error
	f.approval, signErr = policy.IssueSupportReconnectApproval(f.command, short, "config-test", f.base.configKey, f.base.now)
	if signErr != nil {
		t.Fatal(signErr)
	}
	f.create(t)
	if _, err := fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1`, f.base.actor); err != nil {
		t.Fatal("synthetic original authority revocation")
	}
	var calls atomic.Int32
	guard := reconnectGuardFunc(func(context.Context, *sql.Tx, supportreconnectstore.Check, time.Time) (int64, error) {
		calls.Add(1)
		return 0, supportreconnectstore.ErrDenied
	})
	var err error
	head := func(context.Context) (int64, error) { calls.Add(1); return 0, supportreconnectstore.ErrDenied }
	f.store, err = supportreconnectstore.New(fixtureOwner, guard, head)
	if err != nil {
		t.Fatal("synthetic owner store")
	}
	expires := time.UnixMilli(f.command.ExpiresAtMs)
	// A shorter immutable first permit and withdrawn ACL do not shorten the
	// command's original live window or its later retention boundary.
	reconnectMaintenanceRun(t, f, f.base.now.Add(50*time.Second), 1, supportreconnectstore.MaintenanceSummary{})
	reconnectMaintenanceRun(t, f, expires.Add(-time.Millisecond), 1, supportreconnectstore.MaintenanceSummary{})
	if state, _ := reconnectMaintenanceStored(t, f.command.CommandID); state != "requested" {
		t.Fatal("request expired before its exact deadline")
	}
	reconnectMaintenanceRun(t, f, expires, 1, supportreconnectstore.MaintenanceSummary{Expired: 1})
	reconnectMaintenanceRun(t, f, expires, 1, supportreconnectstore.MaintenanceSummary{})
	if state, _ := reconnectMaintenanceStored(t, f.command.CommandID); state != "expired" || calls.Load() != 0 {
		t.Fatal("owner housekeeping consulted revoked authority or failed to expire")
	}
	reconnectMaintenanceCounts(t, 1, 1, 0)
	reconnectMaintenanceRun(t, f, expires.Add(supportreconnectstore.MinRetention-time.Millisecond), 1, supportreconnectstore.MaintenanceSummary{})
	reconnectMaintenanceRun(t, f, expires.Add(supportreconnectstore.MinRetention), 1, supportreconnectstore.MaintenanceSummary{Purged: 1})
	reconnectMaintenanceCounts(t, 0, 0, 0)
	var expired, purged int
	hash, hashErr := supportstatus.ReconnectRequestHash(f.command)
	if hashErr != nil {
		t.Fatal(hashErr)
	}
	if err = fixtureOwner.QueryRow(`SELECT count(*) FILTER(WHERE action='support.reconnect.expire' AND after_hash=$3 AND observed_at=$4),
	 count(*) FILTER(WHERE action='support.reconnect.purge' AND after_hash='' AND observed_at=$5)
	 FROM catalog_audit WHERE before_hash=$1 AND actor='' AND request_id=$1 AND target=$2 AND outcome='allowed' AND service_actor=current_user`,
		f.command.CommandID, f.command.TargetDevice, hash, expires.Unix(), expires.Add(supportreconnectstore.MinRetention).Unix()).Scan(&expired, &purged); err != nil || expired != 1 || purged != 1 {
		t.Fatal("expiry/purge did not retain one content-free owner audit each")
	}
}

func TestSupportReconnectMaintenanceRetainsHistoricalReceiptsUntilOriginalExpiryPlusRetention(t *testing.T) {
	f := newReconnectMaintenanceFixture(t)
	f.create(t)
	f.base.create(t)
	receipt, err := f.accept(f.base.now.Add(time.Second))
	if err != nil {
		t.Fatal("synthetic completed result")
	}
	canceled := reconnectMaintenanceSibling(t, f, "canceled")
	canceled.create(t)
	if _, err = canceled.store.Cancel(context.Background(), canceled.base.actor, "maintenance-cancel", canceled.command.CommandID, canceled.base.now); err != nil {
		t.Fatal("synthetic canceled command")
	}
	deadline := time.UnixMilli(f.command.ExpiresAtMs).Add(supportreconnectstore.MinRetention)
	reconnectMaintenanceRun(t, f, deadline.Add(-time.Millisecond), 2, supportreconnectstore.MaintenanceSummary{})
	var raw, permit []byte
	var accepted int64
	if err = fixtureOwner.QueryRow(`SELECT r.result,r.accepted_at_ms,p.permit FROM managed_support_reconnect_results r
	 JOIN managed_support_reconnect_permits p ON p.command_id=r.command_id WHERE r.command_id=$1`, f.command.CommandID).Scan(&raw, &accepted, &permit); err != nil || accepted != receipt.AcceptedAtMs || !bytes.Equal(raw, statusWire(f.result)) || string(permit) != f.signed {
		t.Fatal("retention changed exact historical bytes or acceptance time")
	}
	reconnectMaintenanceCounts(t, 2, 2, 1)
	reconnectMaintenanceRun(t, f, deadline, 2, supportreconnectstore.MaintenanceSummary{Purged: 2})
	reconnectMaintenanceCounts(t, 0, 0, 0)
	if state, _ := statusStored(t, f.base.command.CommandID); state != "requested" {
		t.Fatal("reconnect maintenance crossed into status commands")
	}
	var device int
	if err = fixtureOwner.QueryRow(`SELECT count(*) FROM identity_devices WHERE id=$1`, f.command.TargetDevice).Scan(&device); err != nil || device != 1 {
		t.Fatal("command purge crossed the known child-table boundary")
	}
	reconnectMaintenanceRun(t, f, deadline, 2, supportreconnectstore.MaintenanceSummary{})
	// A very old requested row must first record expiry, not silently vanish.
	late := reconnectMaintenanceSibling(t, f, "late")
	late.create(t)
	reconnectMaintenanceRun(t, f, deadline, 2, supportreconnectstore.MaintenanceSummary{Expired: 1})
	reconnectMaintenanceCounts(t, 1, 1, 0)
	reconnectMaintenanceRun(t, f, deadline, 2, supportreconnectstore.MaintenanceSummary{Purged: 1})
}

func TestSupportReconnectMaintenanceSkipsLockedCommandsAndConcurrentBatchesDoNotOverlap(t *testing.T) {
	f := newReconnectMaintenanceFixture(t)
	f.createCommand(t)
	for _, name := range []string{"one", "two", "three", "four"} {
		reconnectMaintenanceSibling(t, f, name).createCommand(t)
	}
	hold, err := fixtureOwner.Begin()
	if err != nil {
		t.Fatal("synthetic maintenance lock")
	}
	defer hold.Rollback()
	var locked string
	// Holding authority too proves housekeeping never reverses the normal
	// account/device -> command lock order by consulting authority after a row.
	if err = hold.QueryRow(`SELECT owner FROM identity_accounts WHERE owner=$1 FOR UPDATE`, f.base.owner).Scan(&locked); err != nil {
		t.Fatal("synthetic authority lock")
	}
	if err = hold.QueryRow(`SELECT id FROM managed_support_reconnect_commands ORDER BY expires_at_ms,id LIMIT 1 FOR UPDATE`).Scan(&locked); err != nil {
		t.Fatal("synthetic command lock")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	type outcome struct {
		value supportreconnectstore.MaintenanceSummary
		err   error
	}
	start, done := make(chan struct{}), make(chan outcome, 2)
	for range 2 {
		go func() {
			<-start
			value, err := f.store.Maintain(ctx, time.UnixMilli(f.command.ExpiresAtMs), supportreconnectstore.MinRetention, 2)
			done <- outcome{value, err}
		}()
	}
	close(start)
	for range 2 {
		select {
		case result := <-done:
			if result.err != nil || result.value != (supportreconnectstore.MaintenanceSummary{Expired: 2}) {
				t.Fatal("concurrent maintenance blocked or exceeded its batch")
			}
		case <-ctx.Done():
			t.Fatal("SKIP LOCKED maintenance waited on another owner's command/authority")
		}
	}
	if state, _ := reconnectMaintenanceStored(t, locked); state != "requested" {
		t.Fatal("maintenance changed a locked command")
	}
	if err = hold.Rollback(); err != nil {
		t.Fatal("synthetic lock release")
	}
	reconnectMaintenanceRun(t, f, time.UnixMilli(f.command.ExpiresAtMs), 2, supportreconnectstore.MaintenanceSummary{Expired: 1})
	var audited, duplicates int
	if err = fixtureOwner.QueryRow(`SELECT count(*),(SELECT count(*) FROM (SELECT before_hash FROM catalog_audit WHERE action='support.reconnect.expire'
	 GROUP BY before_hash HAVING count(*)<>1) d) FROM catalog_audit WHERE action='support.reconnect.expire'`).Scan(&audited, &duplicates); err != nil || audited != 5 || duplicates != 0 {
		t.Fatal("concurrent batches repeated or lost a maintenance audit")
	}
}

func TestSupportReconnectMaintenanceAuditFailureRollsBackTheWholeBatchAndChildren(t *testing.T) {
	for _, operation := range []string{"expire", "purge"} {
		t.Run(operation, func(t *testing.T) {
			f := newReconnectMaintenanceFixture(t)
			f.create(t)
			other := reconnectMaintenanceSibling(t, f, "audit-peer")
			other.create(t)
			at := time.UnixMilli(f.command.ExpiresAtMs)
			if operation == "purge" {
				if _, err := f.accept(f.base.now.Add(time.Second)); err != nil {
					t.Fatal("synthetic first completion")
				}
				if _, err := other.accept(other.base.now.Add(time.Second)); err != nil {
					t.Fatal("synthetic second completion")
				}
				at = at.Add(supportreconnectstore.MinRetention)
			}
			if _, err := fixtureOwner.Exec(`CREATE TABLE support_reconnect_maintenance_audit_fixture(n integer NOT NULL);INSERT INTO support_reconnect_maintenance_audit_fixture VALUES(0);
			 CREATE FUNCTION support_reconnect_maintenance_audit_fail() RETURNS trigger LANGUAGE plpgsql AS $$DECLARE seen integer; BEGIN
			 IF NEW.action IN ('support.reconnect.expire','support.reconnect.purge') THEN UPDATE support_reconnect_maintenance_audit_fixture SET n=n+1 RETURNING n INTO seen;
			 IF seen=2 THEN RAISE EXCEPTION 'synthetic required audit failure'; END IF; END IF;RETURN NEW;END$$;
			 CREATE TRIGGER support_reconnect_maintenance_audit_fail BEFORE INSERT ON catalog_audit FOR EACH ROW EXECUTE FUNCTION support_reconnect_maintenance_audit_fail()`); err != nil {
				t.Fatal("synthetic second-audit failure")
			}
			t.Cleanup(func() {
				if _, err := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS support_reconnect_maintenance_audit_fail ON catalog_audit;
				 DROP FUNCTION IF EXISTS support_reconnect_maintenance_audit_fail();DROP TABLE IF EXISTS support_reconnect_maintenance_audit_fixture`); err != nil {
					t.Error("synthetic audit fixture cleanup")
				}
			})
			value, err := f.store.Maintain(context.Background(), at, supportreconnectstore.MinRetention, 2)
			if !errors.Is(err, supportreconnectstore.ErrUnavailable) || value != (supportreconnectstore.MaintenanceSummary{}) {
				t.Fatal("missing second audit did not roll back the entire batch")
			}
			want, results := "requested", 0
			if operation == "purge" {
				want, results = "completed", 2
			}
			reconnectMaintenanceCounts(t, 2, 2, results)
			for _, id := range []string{f.command.CommandID, other.command.CommandID} {
				if state, _ := reconnectMaintenanceStored(t, id); state != want {
					t.Fatal("failed audit left a partial command mutation")
				}
			}
			var audits, count int
			if err = fixtureOwner.QueryRow(`SELECT count(*),(SELECT n FROM support_reconnect_maintenance_audit_fixture) FROM catalog_audit
			 WHERE action IN ('support.reconnect.expire','support.reconnect.purge')`).Scan(&audits, &count); err != nil || audits != 0 || count != 0 {
				t.Fatal("failed batch retained its first audit or fixture effect")
			}
		})
	}
}

func TestSupportReconnectMaintenanceRejectsRuntimeRolesAndUnboundedOrInexactArguments(t *testing.T) {
	f := newReconnectMaintenanceFixture(t)
	f.create(t)
	at := time.UnixMilli(f.command.ExpiresAtMs)
	for _, db := range []*sql.DB{fixtureControl, fixtureDevice, fixtureSigner, fixtureSourceWorker} {
		var calls atomic.Int32
		guard := reconnectGuardFunc(func(context.Context, *sql.Tx, supportreconnectstore.Check, time.Time) (int64, error) {
			calls.Add(1)
			return 0, nil
		})
		store, err := supportreconnectstore.New(db, guard, f.base.epoch)
		if err != nil {
			t.Fatal("synthetic ordinary-role store")
		}
		if value, err := store.Maintain(context.Background(), at, supportreconnectstore.MinRetention, 1); !errors.Is(err, supportreconnectstore.ErrDenied) || value != (supportreconnectstore.MaintenanceSummary{}) || calls.Load() != 0 {
			t.Fatal("runtime role reached owner maintenance")
		}
	}
	for _, args := range []struct {
		now       time.Time
		retention time.Duration
		batch     int
	}{
		{time.Time{}, supportreconnectstore.MinRetention, 1},
		{time.UnixMilli(supportstatus.MaxInteger + 1), supportreconnectstore.MinRetention, 1},
		{at.Add(time.Nanosecond), supportreconnectstore.MinRetention, 1},
		{at, 0, 1}, {at, supportreconnectstore.MinRetention - time.Millisecond, 1},
		{at, supportreconnectstore.MaxRetention + time.Millisecond, 1},
		{at, supportreconnectstore.MinRetention + time.Nanosecond, 1},
		{at, supportreconnectstore.MinRetention, 0}, {at, supportreconnectstore.MinRetention, supportreconnectstore.MaxMaintenanceBatch + 1},
	} {
		if value, err := f.store.Maintain(context.Background(), args.now, args.retention, args.batch); !errors.Is(err, supportstatus.ErrInvalid) || value != (supportreconnectstore.MaintenanceSummary{}) {
			t.Fatal("invalid maintenance cutoff/retention/batch reached SQL")
		}
	}
	var absent *supportreconnectstore.Store
	if _, err := absent.Maintain(context.Background(), at, supportreconnectstore.MinRetention, 1); !errors.Is(err, supportreconnectstore.ErrDenied) {
		t.Fatal("missing owner store")
	}
	if _, err := f.store.Maintain(nil, at, supportreconnectstore.MinRetention, 1); !errors.Is(err, supportreconnectstore.ErrDenied) {
		t.Fatal("missing owner context")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if value, err := f.store.Maintain(ctx, at, supportreconnectstore.MinRetention, 1); !errors.Is(err, supportreconnectstore.ErrUnavailable) || value != (supportreconnectstore.MaintenanceSummary{}) {
		t.Fatal("canceled maintenance reported a committed batch")
	}
	if state, _ := reconnectMaintenanceStored(t, f.command.CommandID); state != "requested" {
		t.Fatal("role/argument/cancellation denial mutated the original command")
	}
	for _, retention := range []time.Duration{supportreconnectstore.MinRetention, supportreconnectstore.MaxRetention} {
		value, err := f.store.Maintain(context.Background(), time.UnixMilli(1), retention, supportreconnectstore.MaxMaintenanceBatch)
		if err != nil || value != (supportreconnectstore.MaintenanceSummary{}) {
			t.Fatal("valid exact lower-time/retention/batch boundary rejected")
		}
		encoded, err := json.Marshal(value)
		if err != nil || string(encoded) != `{"expired":0,"purged":0}` {
			t.Fatal("maintenance summary exposed more than closed counts")
		}
	}
	reconnectMaintenanceRun(t, f, time.UnixMilli(supportstatus.MaxInteger), 1, supportreconnectstore.MaintenanceSummary{Expired: 1})
}

// This uses the actual restricted Control admission and installed sidecars.
// CONFIG has not consumed the sealed proof; retention must erase it only by
// the declared parent cascade, with the same required owner audit transaction.
func TestSupportReconnectMaintenanceCascadesRestrictedAdmissionProofsWithAuditRollback(t *testing.T) {
	for _, auditFailure := range []bool{false, true} {
		name := "purge"
		if auditFailure {
			name = "audit-rollback"
		}
		t.Run(name, func(t *testing.T) {
			f := newReconnectAdmissionFixture(t)
			scope, sealed, _ := f.input(t, identity.Hash([]byte("synthetic reconnect maintenance admission "+name)), 120)
			view := f.admit(t, scope, sealed)
			expires := time.UnixMilli(view.ExpiresAtMs)
			purgeAt := expires.Add(supportreconnectstore.MinRetention)
			type snapshot struct {
				command, admission, proof []byte
				state                     string
			}
			read := func() snapshot {
				t.Helper()
				var result snapshot
				if err := fixtureOwner.QueryRow(`SELECT (to_jsonb(c)-'state')::text,to_jsonb(a)::text,p.receipt,c.state
     FROM managed_support_reconnect_commands c JOIN managed_support_reconnect_admissions a ON a.command_id=c.id
     JOIN managed_support_reconnect_admission_proofs p ON p.command_id=a.command_id WHERE c.id=$1`, scope.CommandID).
					Scan(&result.command, &result.admission, &result.proof, &result.state); err != nil {
					t.Fatal("read joined retained admission", err)
				}
				return result
			}
			same := func(a, b snapshot) bool {
				return bytes.Equal(a.command, b.command) && bytes.Equal(a.admission, b.admission) && bytes.Equal(a.proof, b.proof)
			}
			initial := read()
			if initial.state != "requested" || !bytes.Equal(initial.proof, sealed) {
				t.Fatal("restricted admission did not persist the exact original sealed proof")
			}
			var grantUntil, incarnation int64
			if err := fixtureOwner.QueryRow(`SELECT g.expires,i.incarnation FROM catalog_acl g
    JOIN managed_support_reconnect_incarnations i USING(actor,action,target_kind,target_id)
    WHERE g.actor=$1 AND g.action='support.reconnect.suggest' AND g.target_kind='device' AND g.target_id=$2`, scope.Actor, scope.TargetDevice).
				Scan(&grantUntil, &incarnation); err != nil {
				t.Fatal(err)
			}
			maintain := func(at time.Time, want supportreconnectstore.MaintenanceSummary) {
				t.Helper()
				got, err := supportreconnectstore.Maintain(t.Context(), fixtureOwner, at, supportreconnectstore.MinRetention, 1)
				if err != nil || got != want {
					t.Fatal("joined admission maintenance count", err)
				}
			}
			for _, db := range []*sql.DB{fixtureControl, fixtureDevice, fixtureSigner, fixtureSourceWorker} {
				got, err := supportreconnectstore.Maintain(t.Context(), db, purgeAt, supportreconnectstore.MinRetention, 1)
				if !errors.Is(err, supportreconnectstore.ErrDenied) || got != (supportreconnectstore.MaintenanceSummary{}) {
					t.Fatal("runtime role purged joined admission")
				}
				if _, err = db.Exec(`SELECT receipt FROM managed_support_reconnect_admission_proofs`); err == nil {
					t.Fatal("runtime role read sealed admission proof directly")
				}
			}
			maintain(expires.Add(-time.Millisecond), supportreconnectstore.MaintenanceSummary{})
			if current := read(); current.state != "requested" || !same(current, initial) {
				t.Fatal("role denial or early maintenance changed immutable admission")
			}
			maintain(expires, supportreconnectstore.MaintenanceSummary{Expired: 1})
			maintain(purgeAt.Add(-time.Millisecond), supportreconnectstore.MaintenanceSummary{})
			retained := read()
			if retained.state != "expired" || !same(retained, initial) {
				t.Fatal("expiry shortened retained original admission or proof")
			}
			if auditFailure {
				if _, err := fixtureOwner.Exec(`CREATE FUNCTION reconnect_admission_purge_audit_fail() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN
     IF NEW.action='support.reconnect.purge' THEN RAISE EXCEPTION 'synthetic joined purge audit failure';END IF;RETURN NEW;END$$;
     CREATE TRIGGER reconnect_admission_purge_audit_fail BEFORE INSERT ON catalog_audit FOR EACH ROW EXECUTE FUNCTION reconnect_admission_purge_audit_fail()`); err != nil {
					t.Fatal(err)
				}
				cleanup := func() {
					t.Helper()
					if _, err := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS reconnect_admission_purge_audit_fail ON catalog_audit;
      DROP FUNCTION IF EXISTS reconnect_admission_purge_audit_fail()`); err != nil {
						t.Error("remove synthetic audit failure", err)
					}
				}
				t.Cleanup(cleanup)
				got, err := supportreconnectstore.Maintain(t.Context(), fixtureOwner, purgeAt, supportreconnectstore.MinRetention, 1)
				if !errors.Is(err, supportreconnectstore.ErrUnavailable) || got != (supportreconnectstore.MaintenanceSummary{}) {
					t.Fatal("audit failure returned a partial joined purge")
				}
				if current := read(); current.state != retained.state || !same(current, retained) {
					t.Fatal("audit failure left a partial admission/proof cascade")
				}
				var expired, purged int
				if err = fixtureOwner.QueryRow(`SELECT count(*) FILTER(WHERE action='support.reconnect.expire'),count(*) FILTER(WHERE action='support.reconnect.purge')
     FROM catalog_audit WHERE before_hash=$1`, scope.CommandID).Scan(&expired, &purged); err != nil || expired != 1 || purged != 0 {
					t.Fatal("failed purge lost prior expiry audit or retained new audit")
				}
				cleanup()
			}
			maintain(purgeAt, supportreconnectstore.MaintenanceSummary{Purged: 1})
			var remaining int
			if err := fixtureOwner.QueryRow(`SELECT (SELECT count(*) FROM managed_support_reconnect_commands WHERE id=$1)
    +(SELECT count(*) FROM managed_support_reconnect_admissions WHERE command_id=$1)
    +(SELECT count(*) FROM managed_support_reconnect_admission_proofs WHERE command_id=$1)`, scope.CommandID).Scan(&remaining); err != nil || remaining != 0 {
				t.Fatal("declared command/admission/proof cascade incomplete")
			}
			var savedUntil, savedIncarnation int64
			if err := fixtureOwner.QueryRow(`SELECT g.expires,i.incarnation FROM catalog_acl g
    JOIN managed_support_reconnect_incarnations i USING(actor,action,target_kind,target_id)
    WHERE g.actor=$1 AND g.action='support.reconnect.suggest' AND g.target_kind='device' AND g.target_id=$2`, scope.Actor, scope.TargetDevice).
				Scan(&savedUntil, &savedIncarnation); err != nil || savedUntil != grantUntil || savedIncarnation != incarnation {
				t.Fatal("retention changed original grant lineage")
			}
			var audited int
			if err := fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_audit WHERE actor='' AND service_actor=current_user AND action='support.reconnect.purge'
    AND target=$1 AND request_id=$2 AND before_hash=$2 AND after_hash='' AND outcome='allowed' AND observed_at=$3`,
				scope.TargetDevice, scope.CommandID, purgeAt.Unix()).Scan(&audited); err != nil || audited != 1 {
				t.Fatal("successful cascade did not preserve exact owner purge audit")
			}
			maintain(purgeAt, supportreconnectstore.MaintenanceSummary{})
		})
	}
}
