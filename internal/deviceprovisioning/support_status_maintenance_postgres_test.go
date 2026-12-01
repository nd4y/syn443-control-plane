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

	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusstore"
)

func maintenanceSibling(t *testing.T, f *statusStoreFixture, name string) *statusStoreFixture {
	t.Helper()
	c := *f
	c.request = "status-maintenance-" + name
	var err error
	c.command.CommandID, err = supportstatusstore.CommandID(c.actor, c.request)
	if err != nil {
		t.Fatal("synthetic maintenance command identity")
	}
	c.result.CommandID = c.command.CommandID
	c.result.RequestHash, err = supportstatus.RequestHash(c.command)
	if err != nil {
		t.Fatal("synthetic maintenance command hash")
	}
	c.approval, err = policy.IssueSupportStatusApproval(c.command, c.actor, "config-test", c.configKey, c.command.ExpiresAtMs, c.now)
	if err != nil {
		t.Fatal("synthetic maintenance approval")
	}
	c.signed = ""
	return &c
}

func maintenanceRun(t *testing.T, f *statusStoreFixture, at time.Time, batch int, want supportstatusstore.MaintenanceSummary) {
	t.Helper()
	got, err := f.store.Maintain(context.Background(), at, supportstatusstore.MinRetention, batch)
	if err != nil || got != want {
		t.Fatal("maintenance did not commit the exact bounded count")
	}
}

func maintenanceCounts(t *testing.T, commands, permits, results int) {
	t.Helper()
	var c, p, r int
	if err := fixtureOwner.QueryRow(`SELECT (SELECT count(*) FROM managed_support_status_commands),
	 (SELECT count(*) FROM managed_support_status_permits),(SELECT count(*) FROM managed_support_status_results)`).Scan(&c, &p, &r); err != nil || c != commands || p != permits || r != results {
		t.Fatal("maintenance changed an unexpected parent or child count")
	}
}

func TestSupportStatusMaintenanceExpiresRevokedRequestsAtTheExactDeadline(t *testing.T) {
	f := newStatusStoreFixture(t)
	f.create(t)
	if _, err := fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1`, f.actor); err != nil {
		t.Fatal("synthetic original authority revocation")
	}
	var calls atomic.Int32
	guard := statusGuardFunc(func(context.Context, *sql.Tx, supportstatusstore.Check, time.Time) error {
		calls.Add(1)
		return supportstatusstore.ErrDenied
	})
	var err error
	f.store, err = supportstatusstore.New(fixtureOwner, guard)
	if err != nil {
		t.Fatal("synthetic owner store")
	}
	expires := time.UnixMilli(f.command.ExpiresAtMs)
	maintenanceRun(t, f, expires.Add(-time.Millisecond), 1, supportstatusstore.MaintenanceSummary{})
	if state, _ := statusStored(t, f.command.CommandID); state != "requested" {
		t.Fatal("request expired before its exact deadline")
	}
	maintenanceRun(t, f, expires, 1, supportstatusstore.MaintenanceSummary{Expired: 1})
	maintenanceRun(t, f, expires, 1, supportstatusstore.MaintenanceSummary{})
	if state, _ := statusStored(t, f.command.CommandID); state != "expired" || calls.Load() != 0 {
		t.Fatal("owner housekeeping consulted revoked authority or failed to expire")
	}
	maintenanceCounts(t, 1, 1, 0)
	maintenanceRun(t, f, expires.Add(supportstatusstore.MinRetention-time.Millisecond), 1, supportstatusstore.MaintenanceSummary{})
	maintenanceRun(t, f, expires.Add(supportstatusstore.MinRetention), 1, supportstatusstore.MaintenanceSummary{Purged: 1})
	maintenanceCounts(t, 0, 0, 0)
	var expired, purged int
	if err = fixtureOwner.QueryRow(`SELECT count(*) FILTER(WHERE action='support.status.expire'),count(*) FILTER(WHERE action='support.status.purge')
	 FROM catalog_audit WHERE before_hash=$1 AND actor='' AND request_id=$1 AND service_actor=current_user`, f.command.CommandID).Scan(&expired, &purged); err != nil || expired != 1 || purged != 1 {
		t.Fatal("expiry/purge did not retain one content-free owner audit each")
	}
}

func TestSupportStatusMaintenanceRetainsHistoricalReceiptsUntilOriginalExpiryPlusRetention(t *testing.T) {
	f := newStatusStoreFixture(t)
	f.create(t)
	receipt, err := f.accept(f.now)
	if err != nil {
		t.Fatal("synthetic completed result")
	}
	canceled := maintenanceSibling(t, f, "canceled")
	canceled.create(t)
	if _, err = canceled.store.Cancel(context.Background(), canceled.actor, "maintenance-cancel", canceled.command.CommandID, canceled.now); err != nil {
		t.Fatal("synthetic canceled command")
	}
	deadline := time.UnixMilli(f.command.ExpiresAtMs).Add(supportstatusstore.MinRetention)
	maintenanceRun(t, f, deadline.Add(-time.Millisecond), 2, supportstatusstore.MaintenanceSummary{})
	var raw, permit []byte
	var accepted int64
	if err = fixtureOwner.QueryRow(`SELECT r.result,r.accepted_at_ms,p.permit FROM managed_support_status_results r
	 JOIN managed_support_status_permits p ON p.command_id=r.command_id WHERE r.command_id=$1`, f.command.CommandID).Scan(&raw, &accepted, &permit); err != nil || accepted != receipt.AcceptedAtMs || !bytes.Equal(raw, statusResultWire(f.result)) || string(permit) != f.signed {
		t.Fatal("retention changed exact historical bytes or acceptance time")
	}
	maintenanceCounts(t, 2, 2, 1)
	maintenanceRun(t, f, deadline, 2, supportstatusstore.MaintenanceSummary{Purged: 2})
	maintenanceCounts(t, 0, 0, 0)
	var device int
	if err = fixtureOwner.QueryRow(`SELECT count(*) FROM identity_devices WHERE id=$1`, f.command.TargetDevice).Scan(&device); err != nil || device != 1 {
		t.Fatal("command purge crossed the known child-table boundary")
	}
	maintenanceRun(t, f, deadline, 2, supportstatusstore.MaintenanceSummary{})
	// A very old requested row must first record expiry, not silently vanish.
	late := maintenanceSibling(t, f, "late")
	late.create(t)
	maintenanceRun(t, f, deadline, 2, supportstatusstore.MaintenanceSummary{Expired: 1})
	maintenanceCounts(t, 1, 1, 0)
	maintenanceRun(t, f, deadline, 2, supportstatusstore.MaintenanceSummary{Purged: 1})
}

func TestSupportStatusMaintenanceSkipsLockedCommandsAndConcurrentBatchesDoNotOverlap(t *testing.T) {
	f := newStatusStoreFixture(t)
	f.createCommand(t)
	for _, name := range []string{"one", "two", "three", "four"} {
		maintenanceSibling(t, f, name).createCommand(t)
	}
	hold, err := fixtureOwner.Begin()
	if err != nil {
		t.Fatal("synthetic maintenance lock")
	}
	defer hold.Rollback()
	var locked string
	// Holding authority too proves housekeeping never reverses the normal
	// account/device -> command lock order by consulting authority after a row.
	if err = hold.QueryRow(`SELECT owner FROM identity_accounts WHERE owner=$1 FOR UPDATE`, f.owner).Scan(&locked); err != nil {
		t.Fatal("synthetic authority lock")
	}
	if err = hold.QueryRow(`SELECT id FROM managed_support_status_commands ORDER BY expires_at_ms,id LIMIT 1 FOR UPDATE`).Scan(&locked); err != nil {
		t.Fatal("synthetic command lock")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	type outcome struct {
		value supportstatusstore.MaintenanceSummary
		err   error
	}
	start, done := make(chan struct{}), make(chan outcome, 2)
	for range 2 {
		go func() {
			<-start
			value, err := f.store.Maintain(ctx, time.UnixMilli(f.command.ExpiresAtMs), supportstatusstore.MinRetention, 2)
			done <- outcome{value, err}
		}()
	}
	close(start)
	for range 2 {
		select {
		case result := <-done:
			if result.err != nil || result.value != (supportstatusstore.MaintenanceSummary{Expired: 2}) {
				t.Fatal("concurrent maintenance blocked or exceeded its batch")
			}
		case <-ctx.Done():
			t.Fatal("SKIP LOCKED maintenance waited on another owner's command/authority")
		}
	}
	if state, _ := statusStored(t, locked); state != "requested" {
		t.Fatal("maintenance changed a locked command")
	}
	if err = hold.Rollback(); err != nil {
		t.Fatal("synthetic lock release")
	}
	maintenanceRun(t, f, time.UnixMilli(f.command.ExpiresAtMs), 2, supportstatusstore.MaintenanceSummary{Expired: 1})
	var audited, duplicates int
	if err = fixtureOwner.QueryRow(`SELECT count(*),(SELECT count(*) FROM (SELECT before_hash FROM catalog_audit WHERE action='support.status.expire'
	 GROUP BY before_hash HAVING count(*)<>1) d) FROM catalog_audit WHERE action='support.status.expire'`).Scan(&audited, &duplicates); err != nil || audited != 5 || duplicates != 0 {
		t.Fatal("concurrent batches repeated or lost a maintenance audit")
	}
}

func TestSupportStatusMaintenanceAuditFailureRollsBackTheWholeBatchAndChildren(t *testing.T) {
	for _, operation := range []string{"expire", "purge"} {
		t.Run(operation, func(t *testing.T) {
			f := newStatusStoreFixture(t)
			f.create(t)
			other := maintenanceSibling(t, f, "audit-peer")
			other.create(t)
			at := time.UnixMilli(f.command.ExpiresAtMs)
			if operation == "purge" {
				if _, err := f.accept(f.now); err != nil {
					t.Fatal("synthetic first completion")
				}
				if _, err := other.accept(other.now); err != nil {
					t.Fatal("synthetic second completion")
				}
				at = at.Add(supportstatusstore.MinRetention)
			}
			if _, err := fixtureOwner.Exec(`CREATE TABLE support_status_maintenance_audit_fixture(n integer NOT NULL);INSERT INTO support_status_maintenance_audit_fixture VALUES(0);
			 CREATE FUNCTION support_status_maintenance_audit_fail() RETURNS trigger LANGUAGE plpgsql AS $$DECLARE seen integer; BEGIN
			 IF NEW.action IN ('support.status.expire','support.status.purge') THEN UPDATE support_status_maintenance_audit_fixture SET n=n+1 RETURNING n INTO seen;
			 IF seen=2 THEN RAISE EXCEPTION 'synthetic required audit failure'; END IF; END IF;RETURN NEW;END$$;
			 CREATE TRIGGER support_status_maintenance_audit_fail BEFORE INSERT ON catalog_audit FOR EACH ROW EXECUTE FUNCTION support_status_maintenance_audit_fail()`); err != nil {
				t.Fatal("synthetic second-audit failure")
			}
			t.Cleanup(func() {
				if _, err := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS support_status_maintenance_audit_fail ON catalog_audit;
				 DROP FUNCTION IF EXISTS support_status_maintenance_audit_fail();DROP TABLE IF EXISTS support_status_maintenance_audit_fixture`); err != nil {
					t.Error("synthetic audit fixture cleanup")
				}
			})
			value, err := f.store.Maintain(context.Background(), at, supportstatusstore.MinRetention, 2)
			if !errors.Is(err, supportstatusstore.ErrUnavailable) || value != (supportstatusstore.MaintenanceSummary{}) {
				t.Fatal("missing second audit did not roll back the entire batch")
			}
			want, results := "requested", 0
			if operation == "purge" {
				want, results = "completed", 2
			}
			maintenanceCounts(t, 2, 2, results)
			for _, id := range []string{f.command.CommandID, other.command.CommandID} {
				if state, _ := statusStored(t, id); state != want {
					t.Fatal("failed audit left a partial command mutation")
				}
			}
			var audits, count int
			if err = fixtureOwner.QueryRow(`SELECT count(*),(SELECT n FROM support_status_maintenance_audit_fixture) FROM catalog_audit
			 WHERE action IN ('support.status.expire','support.status.purge')`).Scan(&audits, &count); err != nil || audits != 0 || count != 0 {
				t.Fatal("failed batch retained its first audit or fixture effect")
			}
		})
	}
}

func TestSupportStatusMaintenanceRejectsRuntimeRolesAndUnboundedOrInexactArguments(t *testing.T) {
	f := newStatusStoreFixture(t)
	f.create(t)
	at := time.UnixMilli(f.command.ExpiresAtMs)
	for _, db := range []*sql.DB{fixtureControl, fixtureDevice, fixtureSigner, fixtureSourceWorker} {
		var calls atomic.Int32
		guard := statusGuardFunc(func(context.Context, *sql.Tx, supportstatusstore.Check, time.Time) error { calls.Add(1); return nil })
		store, err := supportstatusstore.New(db, guard)
		if err != nil {
			t.Fatal("synthetic ordinary-role store")
		}
		if value, err := store.Maintain(context.Background(), at, supportstatusstore.MinRetention, 1); !errors.Is(err, supportstatusstore.ErrDenied) || value != (supportstatusstore.MaintenanceSummary{}) || calls.Load() != 0 {
			t.Fatal("runtime role reached owner maintenance")
		}
	}
	for _, args := range []struct {
		now       time.Time
		retention time.Duration
		batch     int
	}{
		{time.Time{}, supportstatusstore.MinRetention, 1},
		{time.UnixMilli(supportstatus.MaxInteger + 1), supportstatusstore.MinRetention, 1},
		{at.Add(time.Nanosecond), supportstatusstore.MinRetention, 1},
		{at, 0, 1}, {at, supportstatusstore.MinRetention - time.Millisecond, 1},
		{at, supportstatusstore.MaxRetention + time.Millisecond, 1},
		{at, supportstatusstore.MinRetention + time.Nanosecond, 1},
		{at, supportstatusstore.MinRetention, 0}, {at, supportstatusstore.MinRetention, supportstatusstore.MaxMaintenanceBatch + 1},
	} {
		if value, err := f.store.Maintain(context.Background(), args.now, args.retention, args.batch); !errors.Is(err, supportstatus.ErrInvalid) || value != (supportstatusstore.MaintenanceSummary{}) {
			t.Fatal("invalid maintenance cutoff/retention/batch reached SQL")
		}
	}
	var absent *supportstatusstore.Store
	if _, err := absent.Maintain(context.Background(), at, supportstatusstore.MinRetention, 1); !errors.Is(err, supportstatusstore.ErrDenied) {
		t.Fatal("missing owner store")
	}
	if _, err := f.store.Maintain(nil, at, supportstatusstore.MinRetention, 1); !errors.Is(err, supportstatusstore.ErrDenied) {
		t.Fatal("missing owner context")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if value, err := f.store.Maintain(ctx, at, supportstatusstore.MinRetention, 1); !errors.Is(err, supportstatusstore.ErrUnavailable) || value != (supportstatusstore.MaintenanceSummary{}) {
		t.Fatal("canceled maintenance reported a committed batch")
	}
	if state, _ := statusStored(t, f.command.CommandID); state != "requested" {
		t.Fatal("role/argument/cancellation denial mutated the original command")
	}
	for _, retention := range []time.Duration{supportstatusstore.MinRetention, supportstatusstore.MaxRetention} {
		value, err := f.store.Maintain(context.Background(), time.UnixMilli(1), retention, supportstatusstore.MaxMaintenanceBatch)
		if err != nil || value != (supportstatusstore.MaintenanceSummary{}) {
			t.Fatal("valid exact lower-time/retention/batch boundary rejected")
		}
		encoded, err := json.Marshal(value)
		if err != nil || string(encoded) != `{"expired":0,"purged":0}` {
			t.Fatal("maintenance summary exposed more than closed counts")
		}
	}
	maintenanceRun(t, f, time.UnixMilli(supportstatus.MaxInteger), 1, supportstatusstore.MaintenanceSummary{Expired: 1})
}
