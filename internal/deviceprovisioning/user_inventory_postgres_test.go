//go:build postgres

package deviceprovisioning

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

// Fixtures are seeded as the owner. Every list goes through the restricted API
// connection, including the calls blocked between selection and commit.
type userInventoryProbe struct {
	n networkFixture
	c *ConfigurationControl
}

func newUserInventoryProbe(t *testing.T) userInventoryProbe {
	t.Helper()
	n, c, _ := deviceInventoryFixture(t)
	return userInventoryProbe{n, c}
}

func (f userInventoryProbe) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := fixtureOwner.ExecContext(t.Context(), sql, args...); err != nil {
		t.Fatal("user inventory fixture SQL failed", err)
	}
}

func (f userInventoryProbe) seed(t *testing.T, owner, device string, approved bool) {
	t.Helper()
	n := f.n
	if owner != n.target.Owner {
		f.exec(t, `INSERT INTO identity_accounts(owner,issuer,subject,enabled,device_limit,valid_until,grant_hash)
			VALUES($1,$2,$3,true,16,$4,$5) ON CONFLICT(owner) DO NOTHING`,
			owner, n.f.v.p.Issuer, "synthetic-inventory-"+owner, n.f.now.Unix()+600, identity.Hash([]byte("inventory grant "+owner)))
		n.target.Owner = owner
	}
	seedConfigurationDevice(t, storedLayersFixture{n: n}, device, approved)
}

func (f userInventoryProbe) grant(t *testing.T, kind, id string, lifetime int64) {
	t.Helper()
	f.exec(t, `INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires)
		VALUES($1,'configuration.drafts.read',$2,$3,$4)
		ON CONFLICT(actor,action,target_kind,target_id) DO UPDATE SET expires=excluded.expires`,
		f.n.actor.ID, kind, id, f.n.f.now.Unix()+lifetime)
}

func (f userInventoryProbe) call(t *testing.T, action string, payload map[string]any) (any, error) {
	t.Helper()
	operation, err := random()
	if err != nil {
		t.Fatal("synthetic inventory operation unavailable")
	}
	raw, token, proof := configurationCall(t, f.n, f.c, action, operation, payload)
	return f.c.Dispatch(t.Context(), token, proof, raw, f.n.f.now)
}

func (f userInventoryProbe) users(t *testing.T, payload map[string]any, next string, owners ...string) {
	t.Helper()
	started := time.Now()
	v, err := f.call(t, "configuration.users.list", payload)
	page, ok := v.(UserInventory)
	if err != nil || !ok || page.Users == nil || len(page.Users) != len(owners) || page.Next != next ||
		page.ObservedAtMs < f.n.f.now.UnixMilli() || page.ObservedAtMs > f.n.f.now.Add(time.Since(started)).UnixMilli() {
		t.Fatal("incorrect authorized user page", err)
	}
	// Decode the public projection independently. Neither devices nor private
	// details may be added to an owner row or to the page envelope.
	var wire struct {
		Users []struct {
			Owner string `json:"owner"`
		} `json:"users"`
		Next         *string `json:"next"`
		ObservedAtMs int64   `json:"observedAtMs"`
	}
	raw, err := json.Marshal(page)
	if err != nil || identity.DecodeConfiguration(raw, &wire) != nil || wire.Users == nil ||
		len(wire.Users) != len(owners) || wire.Next == nil || *wire.Next != next || wire.ObservedAtMs != page.ObservedAtMs {
		t.Fatal("unexpected user page wire format")
	}
	for i, owner := range owners {
		row := page.Users[i]
		if row.Owner != owner || wire.Users[i].Owner != owner {
			t.Fatal("incorrect owner, ordering or duplicate in authorized page")
		}
		if strings.Contains(fmt.Sprintf("%v %#v %v %#v", page, page, row, row), owner) {
			t.Fatal("user inventory leaked through diagnostic formatting")
		}
	}
}

func (f userInventoryProbe) devices(t *testing.T, payload map[string]any, next string, devices ...string) DeviceInventory {
	t.Helper()
	started := time.Now()
	v, err := f.call(t, "configuration.devices.list", payload)
	page, ok := v.(DeviceInventory)
	if err != nil || !ok || page.Devices == nil || len(page.Devices) != len(devices) || page.Next != next ||
		page.ObservedAtMs < f.n.f.now.UnixMilli() || page.ObservedAtMs > f.n.f.now.Add(time.Since(started)).UnixMilli() {
		t.Fatal("incorrect owner-filtered device page", err)
	}
	raw, err := json.Marshal(page)
	requested, _ := payload["owner"].(string)
	if err != nil || strings.Contains(string(raw), `"owner"`) || strings.Contains(string(raw), f.n.target.Owner) || requested != "" && strings.Contains(string(raw), requested) {
		t.Fatal("owner escaped into device inventory")
	}
	for i, id := range devices {
		if page.Devices[i].Device != id {
			t.Fatal("device selection or ordering changed")
		}
	}
	return page
}

func TestUserInventoryRequiresBothGrantsAndKeepsDeviceListsPrivate(t *testing.T) {
	f := newUserInventoryProbe(t)
	n := f.n
	// Shared SSO is sufficient for these read-only actions.
	n.f.v.p.ACR = "0"
	n.f.v.p.Methods = nil
	n.f.v.p.AuthTime = n.f.now.Add(-time.Hour).Unix()
	other := identity.Hash([]byte("synthetic other user"))
	f.seed(t, n.target.Owner, "hidden-sibling", true)
	f.seed(t, other, "foreign-device", true)
	f.exec(t, `DELETE FROM catalog_acl WHERE actor=$1`, n.actor.ID)
	users := map[string]any{}
	devices := map[string]any{"owner": n.target.Owner}
	f.grant(t, "device", n.target.Device, 300)
	f.grant(t, "user", other, 300)
	// Both kinds are granted, but for unrelated recipients.
	f.users(t, users, "")
	f.devices(t, devices, "")
	f.devices(t, map[string]any{"owner": other}, "")
	f.devices(t, map[string]any{}, "", n.target.Device)
	f.grant(t, "user", n.target.Owner, 0)
	f.users(t, users, "")
	f.grant(t, "user", n.target.Owner, 300)
	f.users(t, users, "", n.target.Owner)
	f.devices(t, devices, "", n.target.Device)
	f.grant(t, "device", n.target.Device, 0)
	f.users(t, users, "")
	f.devices(t, devices, "")
	f.grant(t, "device", "*", 300)
	owners := []string{n.target.Owner, other}
	sort.Strings(owners)
	f.users(t, users, "", owners...)
	f.devices(t, map[string]any{"owner": other}, "", "foreign-device")
	var reads int
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_audit WHERE actor=$1
		AND action='configuration.users.list' AND outcome='read' AND target='users' AND service_actor='syn443_control_api'`, n.actor.ID).Scan(&reads); err != nil || reads != 5 {
		t.Fatal("empty or visible user reads not audited once under the restricted role", err)
	}
}

func TestUserInventoryExcludesDisabledExpiredUnapprovedAndInvalidOwners(t *testing.T) {
	f := newUserInventoryProbe(t)
	owner := f.n.target.Owner
	for _, kind := range []string{"unapproved", "inactive", "disabled", "expired"} {
		hidden := identity.Hash([]byte("synthetic owner " + kind))
		f.seed(t, hidden, kind, kind != "unapproved")
		switch kind {
		case "inactive":
			f.exec(t, `UPDATE identity_devices SET active=false WHERE owner=$1`, hidden)
		case "disabled":
			f.exec(t, `UPDATE identity_accounts SET enabled=false WHERE owner=$1`, hidden)
		case "expired":
			f.exec(t, `UPDATE identity_accounts SET valid_until=$1 WHERE owner=$2`, f.n.f.now.Unix(), hidden)
		}
		f.devices(t, map[string]any{"owner": hidden}, "")
		f.users(t, map[string]any{"prefix": hidden}, "")
	}
	f.seed(t, strings.Repeat("A", 42)+"B", "noncanonical-pad-bits", true)
	f.seed(t, "malformed-owner", "short-invalid", true)
	f.seed(t, owner, "unapproved-sibling", false)
	f.users(t, map[string]any{}, "", owner)
	f.devices(t, map[string]any{"owner": owner}, "", f.n.target.Device)
	f.exec(t, `UPDATE identity_devices SET active=false WHERE id=$1`, f.n.target.Device)
	f.users(t, map[string]any{}, "")
	f.devices(t, map[string]any{"owner": owner}, "")
}

func TestUserInventoryPaginatesDistinctLiteralPrefixesBeforeTheLimit(t *testing.T) {
	f := newUserInventoryProbe(t)
	// Keep the initial account out of this synthetic ordering fixture.
	f.exec(t, `UPDATE identity_accounts SET enabled=false WHERE owner=$1`, f.n.target.Owner)
	var owners []string
	for i := 0; i < 35; i++ {
		// 43 base64url bytes, final character has canonical zero pad bits.
		prefix := "z_A-"
		if i%2 == 1 {
			prefix = "z_a-"
		}
		owner := fmt.Sprintf("%s%02d", prefix, i) + strings.Repeat("x", 36) + "A"
		f.seed(t, owner, fmt.Sprintf("match-%02d", i), true)
		owners = append(owners, owner)
		// These sort before all matches and would satisfy an unescaped LIKE.
		other := fmt.Sprintf("zXA-%02d", i) + strings.Repeat("x", 36) + "A"
		f.seed(t, other, fmt.Sprintf("decoy-%02d", i), true)
	}
	sort.Strings(owners)
	for i := 0; i < 3; i++ {
		f.seed(t, owners[0], fmt.Sprintf("duplicate-%02d", i), true)
	}
	// Overlapping grants must not multiply owners or move the page cursor.
	f.grant(t, "user", owners[0], 300)
	f.grant(t, "device", "*", 300)
	f.users(t, map[string]any{"prefix": "Z_a-", "after": ""}, owners[31], owners[:32]...)
	f.users(t, map[string]any{"prefix": "z_A-", "after": owners[31]}, "", owners[32:]...)
	f.users(t, map[string]any{"prefix": "z_A-", "after": owners[34]}, "")
	f.users(t, map[string]any{"after": owners[2], "prefix": "Z_A-"}, "", owners[3:]...)
	f.users(t, map[string]any{"prefix": strings.ToUpper(owners[0])}, "", owners[0])
	f.users(t, map[string]any{"prefix": "_"}, "")
	// All earlier decoys now match the prefix but lack a device grant.
	// The page and its continuation must be calculated after authorization.
	f.exec(t, `DELETE FROM catalog_acl WHERE actor=$1`, f.n.actor.ID)
	f.grant(t, "user", "*", 300)
	f.exec(t, `INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires)
		SELECT $1,'configuration.drafts.read','device',id,$2 FROM identity_devices
		WHERE id LIKE 'match-%'`, f.n.actor.ID, f.n.f.now.Unix()+300)
	f.users(t, map[string]any{"prefix": "Z"}, owners[31], owners[:32]...)
	f.users(t, map[string]any{"after": owners[31]}, "", owners[32:]...)
}

func TestUserInventoryScopesDeviceSearchAndContinuationToExactOwner(t *testing.T) {
	f := newUserInventoryProbe(t)
	owner := "a" + strings.Repeat("x", 41) + "A"
	other := "A" + owner[1:]
	var devices []string
	for i := 0; i < 35; i++ {
		id := fmt.Sprintf("match_A-%02d", i)
		f.seed(t, owner, id, true)
		devices = append(devices, id)
		f.seed(t, other, fmt.Sprintf("match_A-0-%02d", i), true)
	}
	f.seed(t, owner, "matchXA-00", true)
	f.seed(t, owner, "match_A-35", false)
	in := map[string]any{"owner": owner, "prefix": "MATCH_a-", "includeReportExpiry": true}
	first := f.devices(t, in, devices[31], devices[:32]...)
	if !first.ReportExpiry {
		t.Fatal("owner filter dropped report expiry opt-in")
	}
	in["after"] = first.Next
	f.devices(t, in, "", devices[32:]...)
	// Continuation is not an authorization to retain a withdrawn user link.
	f.exec(t, `DELETE FROM catalog_acl WHERE actor=$1`, f.n.actor.ID)
	f.grant(t, "device", "*", 300)
	f.devices(t, in, "")
	f.grant(t, "user", owner, 300)
	f.devices(t, in, "", devices[32:]...)
	f.grant(t, "user", other, 300)
	in["after"] = devices[34]
	f.devices(t, in, "")
	f.devices(t, map[string]any{"owner": other, "prefix": "match_A-0-34"}, "", "match_A-0-34")
	f.devices(t, map[string]any{"owner": identity.Hash([]byte("unknown inventory owner"))}, "")
	f.devices(t, map[string]any{"prefix": "match_A-0-34"}, "", "match_A-0-34")
}

func TestUserInventoryRejectsMalformedRequestsAndUnauditedReads(t *testing.T) {
	f := newUserInventoryProbe(t)
	n := f.n
	users := "configuration.users.list"
	devices := "configuration.devices.list"
	deny := func(action string, payload map[string]any) {
		t.Helper()
		if _, err := f.call(t, action, payload); !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("invalid inventory input was not denied", err)
		}
	}
	for _, bad := range []any{nil, 5, []string{n.target.Owner}, n.target.Owner[:42], n.target.Owner + "=", strings.Repeat("x", 42) + "B", strings.Repeat("x", 42) + "/"} {
		deny(users, map[string]any{"after": bad})
		deny(devices, map[string]any{"owner": bad})
	}
	for _, bad := range []any{nil, 1, "", "_a%", "x/", "Å", strings.Repeat("x", 44)} {
		deny(users, map[string]any{"prefix": bad})
	}
	deny(users, map[string]any{"owner": n.target.Owner})
	deny(users, map[string]any{"Prefix": "a"})
	deny(devices, map[string]any{"owner": ""})
	deny(devices, map[string]any{"owner": n.target.Owner, "includeReportExpiry": false})
	deny(devices, map[string]any{"owner": n.target.Owner, "after": nil})
	scope := n.f.v.p.Scope
	n.f.v.p.Scope = "openid"
	deny(users, map[string]any{})
	deny(devices, map[string]any{"owner": n.target.Owner})
	n.f.v.p.Scope = scope
	for _, action := range []string{users, devices} {
		in := map[string]any{}
		if action == devices {
			in["owner"] = n.target.Owner
		}
		raw, token, _ := configurationCall(t, n, f.c, action, identity.Hash([]byte("bad inventory proof")), in)
		if _, err := f.c.Dispatch(t.Context(), token, "invalid-proof", raw, n.f.now); !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("read accepted without a bound proof", err)
		}
	}
	req := identity.Hash([]byte("cancelled inventory"))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := f.c.userInventory(ctx, n.actor.ID, "", "", req, n.f.now.Unix()+60, n.f.now); !errors.Is(err, enrollment.ErrUnavailable) {
		t.Fatal("cancelled read accepted", err)
	}
	if _, err := f.c.userInventory(t.Context(), n.actor.ID, "", "", req, n.f.now.Unix(), n.f.now); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("expired inventory authority accepted", err)
	}
	// Fail precisely these two inserts without broadening the API role's grants.
	f.exec(t, `ALTER TABLE catalog_audit ADD CONSTRAINT fixture_reject_inventory_read
		CHECK (action NOT IN ('configuration.users.list','configuration.devices.list')) NOT VALID`)
	defer f.exec(t, `ALTER TABLE catalog_audit DROP CONSTRAINT fixture_reject_inventory_read`)
	value, err := f.call(t, users, map[string]any{})
	page, ok := value.(UserInventory)
	if !errors.Is(err, enrollment.ErrUnavailable) || !ok || page.Users != nil || page.Next != "" || page.ObservedAtMs != 0 {
		t.Fatal("unaudited user results escaped", err)
	}
	value, err = f.call(t, devices, map[string]any{"owner": n.target.Owner})
	linked, ok := value.(DeviceInventory)
	if !errors.Is(err, enrollment.ErrUnavailable) || !ok || linked.Devices != nil || linked.Next != "" || linked.ObservedAtMs != 0 {
		t.Fatal("unaudited device results escaped", err)
	}
	var audits int
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_audit WHERE action IN ('configuration.users.list','configuration.devices.list')`).Scan(&audits); err != nil || audits != 0 {
		t.Fatal("denied requests recorded as successful inventory reads", err)
	}
}

func (f userInventoryProbe) expiryBoundary(t *testing.T, boundary string) int64 {
	t.Helper()
	lifetime := func(field string) int64 {
		if boundary == field {
			return 1
		}
		return 300
	}
	// Expire exactly one independent source of authority during both reads.
	f.grant(t, "user", "*", lifetime("user"))
	f.grant(t, "device", "*", lifetime("device"))
	f.exec(t, `UPDATE identity_accounts SET valid_until=$1 WHERE owner=$2`, f.n.f.now.Unix()+lifetime("account"), f.n.target.Owner)
	return f.n.f.now.Unix() + lifetime("session")
}

func TestUserInventoryPastGrantBeforeSelectionReturnsNoRows(t *testing.T) {
	f := newUserInventoryProbe(t)
	n := f.n
	f.exec(t, `DELETE FROM catalog_acl WHERE actor=$1`, n.actor.ID)
	for _, boundary := range []string{"user", "device"} {
		until := f.expiryBoundary(t, boundary)
		for _, elapsed := range []time.Duration{0, time.Second} {
			// Keep the initial request timestamp. Only the time of selection
			// advances, as when waiting for a connection before the SELECT.
			current := func() time.Time { return n.f.now.Add(elapsed) }
			userID := identity.Hash([]byte("users/" + boundary + elapsed.String()))
			deviceID := identity.Hash([]byte("devices/" + boundary + elapsed.String()))
			users, userErr := f.c.userInventoryAt(t.Context(), n.actor.ID, "", "", userID, until, n.f.now, current)
			devices, deviceErr := f.c.deviceInventoryForOwnerAt(t.Context(), n.actor.ID, "", "", n.target.Owner, deviceID, true, until, n.f.now, current)
			if userErr != nil || deviceErr != nil || users.Users == nil || devices.Devices == nil || users.Next != "" || devices.Next != "" ||
				users.ObservedAtMs != n.f.now.UnixMilli() || devices.ObservedAtMs != n.f.now.UnixMilli() || !devices.ReportExpiry {
				t.Fatal("expected complete authorized inventory envelopes", boundary, elapsed, userErr, deviceErr)
			}
			if elapsed == 0 {
				if len(users.Users) != 1 || users.Users[0].Owner != n.target.Owner || len(devices.Devices) != 1 || devices.Devices[0].Device != n.target.Device {
					t.Fatal("missing authorized inventory rows before grant expiry", boundary)
				}
			} else if len(users.Users) != 0 || len(devices.Devices) != 0 {
				t.Fatal("selection included an already expired grant", boundary)
			}
			var userAudits, deviceAudits int
			err := fixtureOwner.QueryRowContext(t.Context(), `SELECT
 count(*) FILTER (WHERE action='configuration.users.list' AND request_id=$2),
 count(*) FILTER (WHERE action='configuration.devices.list' AND request_id=$3)
 FROM catalog_audit WHERE actor=$1 AND outcome='read' AND observed_at=$4`, n.actor.ID, userID, deviceID, current().Unix()).
				Scan(&userAudits, &deviceAudits)
			if err != nil || userAudits != 1 || deviceAudits != 1 {
				t.Fatal("expected one audit for each successful read", boundary, elapsed, err)
			}
		}
	}
}

// The tracer belongs only to the fixture's restricted Control pool. Record the
// actual backend of each worker only after it has selected one authorized row.
type inventorySelectionTrace struct{}

func (inventorySelectionTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	return ctx
}

func (inventorySelectionTrace) TraceQueryEnd(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryEndData) {
	pid, _ := ctx.Value(inventorySelectionTrace{}).(*atomic.Uint32)
	if pid != nil && data.Err == nil && data.CommandTag.Select() && data.CommandTag.RowsAffected() == 1 {
		pid.Store(conn.PgConn().PID())
	}
}

func TestUserInventoryRechecksAuthorityAndBothGrantsAfterLockWait(t *testing.T) {
	f := newUserInventoryProbe(t)
	if fixtureControlDSN == "" {
		t.Fatal("missing restricted inventory fixture")
	}
	config, err := pgx.ParseConfig(fixtureControlDSN)
	if err != nil {
		t.Fatal("invalid restricted inventory fixture")
	}
	config.Tracer = inventorySelectionTrace{}
	store := *f.c.Store
	store.DB = stdlib.OpenDB(*config)
	defer store.DB.Close()
	f.c.Store = &store
	f.exec(t, `DELETE FROM catalog_acl WHERE actor=$1`, f.n.actor.ID)
	for _, boundary := range []string{"user", "device", "account", "session"} {
		f.waitForExpiry(t, f.expiryBoundary(t, boundary), boundary)
	}
}

func waitForInventoryAuditLocks(ctx context.Context, tx *sql.Tx, userPID, devicePID *atomic.Uint32) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
		user, device := userPID.Load(), devicePID.Load()
		if user == 0 || device == 0 || user == device {
			continue
		}
		var waiting int
		err := tx.QueryRowContext(ctx, `SELECT count(DISTINCT pid) FROM pg_locks
 WHERE relation='public.catalog_audit'::regclass AND pid IN ($1,$2)
 AND mode='RowExclusiveLock' AND NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid))`,
			int64(user), int64(device)).Scan(&waiting)
		if err != nil {
			return err
		}
		if waiting == 2 {
			return nil
		}
	}
}

func (f userInventoryProbe) waitForExpiry(t *testing.T, until int64, boundary string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 7*time.Second)
	defer cancel()
	tx, err := fixtureOwner.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal("inventory wait transaction unavailable", err)
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `LOCK TABLE catalog_audit IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal("inventory audit barrier unavailable", err)
	}
	n := f.n
	var expired atomic.Bool
	current := func() time.Time {
		if expired.Load() {
			return n.f.now.Add(time.Second)
		}
		return n.f.now
	}
	var userPID, devicePID atomic.Uint32
	var users UserInventory
	var devices DeviceInventory
	var userErr, deviceErr error
	var workers sync.WaitGroup
	workers.Go(func() {
		read := context.WithValue(ctx, inventorySelectionTrace{}, &userPID)
		users, userErr = f.c.userInventoryAt(read, n.actor.ID, "", "", identity.Hash([]byte("user wait "+boundary)), until, n.f.now, current)
	})
	workers.Go(func() {
		read := context.WithValue(ctx, inventorySelectionTrace{}, &devicePID)
		devices, deviceErr = f.c.deviceInventoryForOwnerAt(read, n.actor.ID, "", "", n.target.Owner, identity.Hash([]byte("device wait "+boundary)), true, until, n.f.now, current)
	})
	if err = waitForInventoryAuditLocks(ctx, tx, &userPID, &devicePID); err == nil {
		// Move to the exact exclusive cutoff while both INSERTs are blocked.
		expired.Store(true)
		err = tx.Commit()
	}
	if err != nil {
		cancel()
		tx.Rollback()
	}
	workers.Wait()
	if err != nil {
		t.Fatal("both authorized reads must reach the owned inventory audit barrier", boundary, err)
	}
	if !errors.Is(userErr, enrollment.ErrDenied) || users.Users != nil || users.Next != "" || users.ObservedAtMs != 0 {
		t.Error("expired user read did not return a denied, zero response", boundary, userErr)
	}
	if !errors.Is(deviceErr, enrollment.ErrDenied) || devices.Devices != nil || devices.Next != "" || devices.ObservedAtMs != 0 || devices.ReportExpiry {
		t.Error("expired device read did not return a denied, zero response", boundary, deviceErr)
	}
	var audits int
	if err = fixtureOwner.QueryRowContext(ctx, `SELECT count(*) FROM catalog_audit WHERE action IN ('configuration.users.list','configuration.devices.list')`).Scan(&audits); err != nil || audits != 0 {
		t.Fatal("expired inventory result committed a read audit", boundary, err)
	}
}
