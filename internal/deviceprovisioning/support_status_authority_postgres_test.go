//go:build postgres

package deviceprovisioning

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusstore"
)

const authorityDevice = "support-status-authority-test-device"

type statusAuthorityFixture struct {
	base  *fixture
	actor string
	key   string
	head  atomic.Int64
}

func newStatusAuthorityFixture(t *testing.T) *statusAuthorityFixture {
	t.Helper()
	base := newFixture(t)
	key, err := identity.PublicJWK(&base.phone.PublicKey).Thumbprint()
	if err != nil {
		t.Fatal("synthetic device key", err)
	}
	f := &statusAuthorityFixture{base: base, actor: identity.Hash([]byte("synthetic-status-request-actor")), key: key}
	if _, err := fixtureOwner.Exec(`TRUNCATE public.managed_support_status_epoch`); err != nil {
		t.Fatal("reset epoch fixture", err)
	}
	t.Cleanup(func() {
		if _, err := fixtureOwner.Exec(`TRUNCATE public.managed_support_status_epoch`); err != nil {
			t.Error("clear epoch fixture", err)
		}
	})
	if _, err := fixtureOwner.Exec(`INSERT INTO public.identity_devices(id,owner,jkt,request_body,receipt,approved)
	 VALUES($1,$2,$3,'synthetic','synthetic',true)`, authorityDevice, base.owner, key); err != nil {
		t.Fatal("seed approved device without VPN policy", err)
	}
	f.head.Store(7)
	return f
}

func (f *statusAuthorityFixture) grant(t *testing.T, expires time.Time) {
	t.Helper()
	if _, err := fixtureOwner.Exec(`INSERT INTO public.catalog_acl(actor,action,target_kind,target_id,expires)
	 VALUES($1,'support.status.request','device',$2,$3)`, f.actor, authorityDevice, expires.Unix()); err != nil {
		t.Fatal("insert exact support grant", err)
	}
}

func (f *statusAuthorityFixture) reader(t *testing.T) *supportstatusauthority.Reader {
	t.Helper()
	r, err := supportstatusauthority.New(func(context.Context) (int64, error) { return f.head.Load(), nil })
	if err != nil {
		t.Fatal("synthetic external head", err)
	}
	return r
}

func (f *statusAuthorityFixture) read(t *testing.T, r *supportstatusauthority.Reader, db *sql.DB,
	now time.Time) (supportstatusauthority.Current, error) {
	t.Helper()
	tx, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal("begin read transaction", err)
	}
	defer tx.Rollback()
	return r.Read(t.Context(), tx, authorityDevice, f.actor, now)
}

func (f *statusAuthorityFixture) command(t *testing.T, a supportstatusauthority.Current) supportstatus.Command {
	t.Helper()
	id, err := supportstatusstore.CommandID(f.actor, "status-authority-test-request")
	if err != nil {
		t.Fatal("synthetic command ID", err)
	}
	return supportstatus.Command{
		SchemaVersion: 1, Action: supportstatus.Action, CommandID: id, TargetDevice: authorityDevice,
		KeyThumbprint: a.KeyThumbprint, AuthorizationBinding: a.AuthorizationBinding,
		SecurityEpoch: a.SecurityEpoch, RevocationFloor: a.RevocationFloor,
		RequestedAtMs: f.base.now.UnixMilli(), ExpiresAtMs: f.base.now.Add(5 * time.Minute).UnixMilli(),
	}
}

func (f *statusAuthorityFixture) check(t *testing.T, r *supportstatusauthority.Reader, db *sql.DB,
	command supportstatus.Command, incarnation int64) error {
	t.Helper()
	tx, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal("begin check transaction", err)
	}
	defer tx.Rollback()
	_, err = r.Check(t.Context(), tx, command, f.actor, incarnation, f.base.now)
	return err
}

func supportStatusAuthorityEpoch(t *testing.T, db *sql.DB, epoch int64) {
	t.Helper()
	if _, err := db.Exec(`INSERT INTO public.managed_support_status_epoch(singleton,security_epoch)
	 VALUES(true,$1) ON CONFLICT(singleton) DO UPDATE SET security_epoch=EXCLUDED.security_epoch`, epoch); err != nil {
		t.Fatal("install synthetic epoch", err)
	}
}

func TestSupportStatusAuthorityOffRequiresExactLiveExternalEpoch(t *testing.T) {
	f := newStatusAuthorityFixture(t)
	r := f.reader(t)
	f.grant(t, f.base.now.Add(3*time.Minute))
	if _, err := supportstatusauthority.New(nil); !errors.Is(err, supportstatusauthority.ErrDenied) {
		t.Fatal("allowed missing head", err)
	}
	if _, err := f.read(t, r, fixtureOwner, f.base.now); !errors.Is(err, supportstatusauthority.ErrDenied) {
		t.Fatal("missing database epoch did not fence authority", err)
	}
	supportStatusAuthorityEpoch(t, fixtureOwner, 7)
	a, err := f.read(t, r, fixtureOwner, f.base.now)
	if err != nil || a.SecurityEpoch != 7 || a.RevocationFloor < 1 || a.RequestGrantIncarnation < 1 ||
		a.KeyThumbprint != f.key || a.AuthorizationBinding != identity.Hash([]byte(f.key+"\x00"+f.base.grant)) ||
		a.UntilMs != f.base.now.Add(3*time.Minute).UnixMilli() {
		t.Fatal("policy-less approved binding was not recognized", err)
	}
	c := f.command(t, a)
	if err := f.check(t, r, fixtureOwner, c, a.RequestGrantIncarnation); err != nil {
		t.Fatal("current command was denied", err)
	}
	if !a.AllowsUntil(a.UntilMs) || a.AllowsUntil(a.UntilMs+1) || a.AllowsUntil(f.base.now.UnixMilli()) {
		t.Fatal("effective lifetime escaped current authority")
	}
	if _, err := f.read(t, r, fixtureOwner, f.base.now.Add(3*time.Minute)); !errors.Is(err, supportstatusauthority.ErrDenied) {
		t.Fatal("expired exact grant was usable", err)
	}
	t.Run("authorityExpiresWhileGrantRowIsLocked", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
		defer cancel()
		lock, err := fixtureOwner.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Rollback()
		var lockedActor string
		if err := lock.QueryRowContext(ctx, `SELECT actor FROM public.catalog_acl
		 WHERE actor=$1 AND action='support.status.request' AND target_kind='device' AND target_id=$2 FOR UPDATE`,
			f.actor, authorityDevice).Scan(&lockedActor); err != nil {
			t.Fatal("lock active exact grant", err)
		}
		result := make(chan error, 1)
		const remaining = 40 * time.Millisecond
		logicalNow := f.base.now.Add(3*time.Minute - remaining)
		go func() {
			tx, err := fixtureOwner.BeginTx(ctx, nil)
			if err == nil {
				defer tx.Rollback()
				_, err = r.Read(ctx, tx, authorityDevice, f.actor, logicalNow)
			}
			result <- err
		}()
		timer := time.NewTicker(10 * time.Millisecond)
		defer timer.Stop()
		for {
			var waiting bool
			if err := fixtureOwner.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_stat_activity
			 WHERE wait_event_type='Lock' AND query LIKE 'SELECT expires FROM public.catalog_acl%')`).
				Scan(&waiting); err != nil {
				t.Fatal("read row lock fixture state", err)
			}
			if waiting {
				break
			}
			select {
			case err := <-result:
				t.Fatal("authority completed before its exact grant lock resolved", err)
			case <-ctx.Done():
				t.Fatal("authority did not wait at its exact grant lock")
			case <-timer.C:
			}
		}
		time.Sleep(2 * remaining)
		if err := lock.Rollback(); err != nil {
			t.Fatal("release exact grant lock", err)
		}
		select {
		case err := <-result:
			if !errors.Is(err, supportstatusauthority.ErrDenied) {
				t.Fatal("authority granted time spent waiting on the old row", err)
			}
		case <-ctx.Done():
			t.Fatal("authority did not complete after releasing its exact grant lock")
		}
	})
	f.head.Store(6)
	if _, err := f.read(t, r, fixtureOwner, f.base.now); !errors.Is(err, supportstatusauthority.ErrDenied) {
		t.Fatal("a newer database epoch overruled the trusted head", err)
	}
	f.head.Store(8)
	if _, err := f.read(t, r, fixtureOwner, f.base.now); !errors.Is(err, supportstatusauthority.ErrDenied) {
		t.Fatal("an older database epoch matched the later trusted head", err)
	}
	unavailable, err := supportstatusauthority.New(func(context.Context) (int64, error) { return 7, errors.New("synthetic bad head") })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.read(t, unavailable, fixtureOwner, f.base.now); !errors.Is(err, supportstatusauthority.ErrDenied) {
		t.Fatal("used a value from an unsuccessful head read", err)
	}
}

func TestSupportStatusAuthorityFloorAndIncarnationPreventRevival(t *testing.T) {
	f := newStatusAuthorityFixture(t)
	r := f.reader(t)
	expires := f.base.now.Add(time.Hour)
	supportStatusAuthorityEpoch(t, fixtureOwner, 7)
	if _, err := f.read(t, r, fixtureOwner, f.base.now); !errors.Is(err, supportstatusauthority.ErrDenied) {
		t.Fatal("ungranted request was accepted", err)
	}
	f.grant(t, expires)
	before, err := f.read(t, r, fixtureOwner, f.base.now)
	if err != nil {
		t.Fatal(err)
	}
	command := f.command(t, before)
	if _, err := fixtureOwner.Exec(`UPDATE public.identity_accounts SET lock_guard=lock_guard+1 WHERE owner=$1`, f.base.owner); err != nil {
		t.Fatal(err)
	}
	if _, err := fixtureSigner.Exec(`UPDATE public.identity_devices SET retry_after=2 WHERE id=$1`, authorityDevice); err != nil {
		t.Fatal("existing ordinary publisher update was denied", err)
	}
	if err := f.check(t, r, fixtureOwner, command, before.RequestGrantIncarnation); err != nil {
		t.Fatal("unrelated management updates changed authority", err)
	}
	for _, grant := range []string{identity.Hash([]byte("synthetic-changed-device-grant")), f.base.grant} {
		if _, err := fixtureOwner.Exec(`UPDATE public.identity_accounts SET grant_hash=$1 WHERE owner=$2`, grant, f.base.owner); err != nil {
			t.Fatal("change account grant", err)
		}
		if err := f.check(t, r, fixtureOwner, command, before.RequestGrantIncarnation); !errors.Is(err, supportstatusauthority.ErrDenied) {
			t.Fatal("old command survived grant rotation or rollback", err)
		}
	}
	rotated, err := f.read(t, r, fixtureOwner, f.base.now)
	if err != nil || rotated.RevocationFloor <= before.RevocationFloor || rotated.AuthorizationBinding != before.AuthorizationBinding {
		t.Fatal("restored grant fingerprint did not retain new floor", err)
	}
	command = f.command(t, rotated)
	if _, err := fixtureOwner.Exec(`DELETE FROM public.catalog_acl
	 WHERE actor=$1 AND action='support.status.request' AND target_kind='device' AND target_id=$2`, f.actor, authorityDevice); err != nil {
		t.Fatal("revoke exact operator grant", err)
	}
	if err := f.check(t, r, fixtureOwner, command, rotated.RequestGrantIncarnation); !errors.Is(err, supportstatusauthority.ErrDenied) {
		t.Fatal("revoked operator scope still usable", err)
	}
	f.grant(t, expires)
	regranted, err := f.read(t, r, fixtureOwner, f.base.now)
	if err != nil || regranted.RequestGrantIncarnation <= rotated.RequestGrantIncarnation {
		t.Fatal("exact revoke/regrant reused the original incarnation", err)
	}
	if err := f.check(t, r, fixtureOwner, command, rotated.RequestGrantIncarnation); !errors.Is(err, supportstatusauthority.ErrDenied) {
		t.Fatal("reissued operator grant revived old command", err)
	}
	if _, err := fixtureOwner.Exec(`UPDATE public.catalog_acl SET expires=$1
	 WHERE actor=$2 AND action='support.status.request' AND target_kind='device' AND target_id=$3`,
		expires.Add(time.Hour).Unix(), f.actor, authorityDevice); err != nil {
		t.Fatal("extend exact grant", err)
	}
	if err := f.check(t, r, fixtureOwner, command, regranted.RequestGrantIncarnation); !errors.Is(err, supportstatusauthority.ErrDenied) {
		t.Fatal("an operator lifetime extension kept the previous admission", err)
	}
	if _, err := fixtureDevice.Exec(`UPDATE public.identity_devices SET active=false WHERE id=$1`, authorityDevice); err != nil {
		t.Fatal("ordinary runtime revocation stopped working", err)
	}
	var updatedFloor int64
	if err := fixtureOwner.QueryRow(`SELECT floor FROM public.managed_support_status_device_floors WHERE device=$1`, authorityDevice).
		Scan(&updatedFloor); err != nil || updatedFloor <= regranted.RevocationFloor {
		t.Fatal("legitimate runtime revocation failed to advance its private floor", err)
	}
	if _, err := f.read(t, r, fixtureOwner, f.base.now); !errors.Is(err, supportstatusauthority.ErrDenied) {
		t.Fatal("inactive device retained authority", err)
	}
}

func TestSupportStatusAuthorityRestoreWithNewHeadPreservesIdentity(t *testing.T) {
	container := os.Getenv("SYN443_RESTORE_FIXTURE_CONTAINER")
	if container == "" && os.Getenv("GITHUB_ACTIONS") != "true" {
		t.Skip("requires the disposable PostgreSQL restore fixture")
	}
	if _, err := hex.DecodeString(container); err != nil || len(container) != 64 {
		t.Fatal("invalid PostgreSQL fixture container")
	}
	f := newStatusAuthorityFixture(t)
	epochFile := filepath.Join(t.TempDir(), "epoch")
	replaceEpoch := func(value string) {
		t.Helper()
		next := epochFile + ".new"
		if err := os.WriteFile(next, []byte(value), 0o600); err != nil {
			t.Fatal("write disposable epoch", err)
		}
		if err := os.Rename(next, epochFile); err != nil {
			t.Fatal("rotate disposable epoch", err)
		}
	}
	head, err := supportstatusauthority.FileEpochHead(epochFile)
	if err != nil {
		t.Fatal(err)
	}
	r, err := supportstatusauthority.New(head)
	if err != nil {
		t.Fatal(err)
	}
	replaceEpoch("7\n")
	f.grant(t, f.base.now.Add(time.Hour))
	supportStatusAuthorityEpoch(t, fixtureOwner, 7)
	original, err := f.read(t, r, fixtureOwner, f.base.now)
	if err != nil {
		t.Fatal(err)
	}
	oldCommand := f.command(t, original)
	var source string
	if err := fixtureOwner.QueryRow(`SELECT current_database()`).Scan(&source); err != nil {
		t.Fatal("get disposable source database", err)
	}
	const restored = "syn443_ci_status_authority_restored"
	if _, err := fixtureOwner.Exec(`CREATE DATABASE ` + restored + ` TEMPLATE template0`); err != nil {
		t.Fatal("create disposable restore database", err)
	}
	t.Cleanup(func() {
		if _, err := fixtureOwner.Exec(`DROP DATABASE ` + restored + ` WITH (FORCE)`); err != nil {
			t.Error("drop disposable restore database", err)
		}
	})
	const drill = `
umask 077
scratch=$(mktemp -d)
trap 'rm -f "$scratch/snapshot.dump"; rmdir "$scratch"' EXIT
pg_dump --username=postgres --format=custom --file="$scratch/snapshot.dump" --dbname="$1"
pg_restore --username=postgres --single-transaction --exit-on-error --dbname="$2" "$scratch/snapshot.dump"
`
	replaceEpoch("8\n")
	if err := exec.CommandContext(t.Context(), "docker", "exec", "--user", "postgres", container, "sh", "-ec",
		drill, "syn443-support-status-authority-restore", source, restored).Run(); err != nil {
		t.Fatal("synthetic status authority restore failed", err)
	}
	db := configurationRestoreDB(t, os.Getenv("SYN443_TEST_DATABASE"), restored)
	var restoredEpoch int64
	if err := db.QueryRow(`SELECT security_epoch FROM public.managed_support_status_epoch WHERE singleton`).Scan(&restoredEpoch); err != nil || restoredEpoch != 7 {
		t.Fatal("restored data did not retain the original epoch", err)
	}
	if err := f.check(t, r, db, oldCommand, original.RequestGrantIncarnation); !errors.Is(err, supportstatusauthority.ErrDenied) {
		t.Fatal("older restored database was admitted under later external head", err)
	}
	supportStatusAuthorityEpoch(t, db, 8)
	if _, err := db.Exec(`UPDATE public.managed_support_status_epoch SET security_epoch=7 WHERE singleton`); err == nil {
		t.Fatal("in-database epoch decrease was allowed")
	}
	if err := f.check(t, r, db, oldCommand, original.RequestGrantIncarnation); !errors.Is(err, supportstatusauthority.ErrDenied) {
		t.Fatal("rotating the restored epoch revived the original command", err)
	}
	fresh, err := f.read(t, r, db, f.base.now)
	if err != nil || fresh.SecurityEpoch != 8 || fresh.RevocationFloor != original.RevocationFloor ||
		fresh.RequestGrantIncarnation != original.RequestGrantIncarnation || fresh.KeyThumbprint != original.KeyThumbprint ||
		fresh.AuthorizationBinding != original.AuthorizationBinding {
		t.Fatal("new external era changed policy-less device identity or owner rights", err)
	}
	var unchanged bool
	if err := db.QueryRow(`SELECT owner=$2 AND jkt=$3 AND active AND approved AND publication IS NULL
	 FROM public.identity_devices WHERE id=$1`, authorityDevice, f.base.owner, f.key).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("restore changed registered ID, key or policy state", err)
	}
}

func TestSupportStatusAuthorityOwnerSchemaRetainsRuntimeDenials(t *testing.T) {
	f := newStatusAuthorityFixture(t)
	r := f.reader(t)
	f.grant(t, f.base.now.Add(time.Hour))
	supportStatusAuthorityEpoch(t, fixtureOwner, 7)
	a, err := f.read(t, r, fixtureOwner, f.base.now)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := fixtureOwner.Exec(ConfigurationSchema + "\n" + ConfigurationRoles); err != nil {
			t.Fatal("reapply owner authority schema and roles", err)
		}
	}
	if err := f.check(t, r, fixtureOwner, f.command(t, a), a.RequestGrantIncarnation); err != nil {
		t.Fatal("reapplying owner schema relabeled current authority", err)
	}
	for _, db := range []*sql.DB{fixtureControl, fixtureDevice, fixtureSigner, fixtureSourceWorker} {
		if _, err := f.read(t, r, db, f.base.now); !errors.Is(err, supportstatusauthority.ErrDenied) {
			t.Fatal("runtime identity reached owner-only reader", err)
		}
		for _, table := range []string{"managed_support_status_epoch", "managed_support_status_account_floors",
			"managed_support_status_device_floors", "managed_support_status_grant_incarnations"} {
			var accessible bool
			if err := db.QueryRow(`SELECT has_any_column_privilege(current_user,$1::text,'SELECT,INSERT,UPDATE,REFERENCES')
			 OR has_table_privilege(current_user,$1::text,'DELETE,TRUNCATE,TRIGGER')`, "public."+table).Scan(&accessible); err != nil || accessible {
				t.Fatal("runtime table scope widened", err)
			}
		}
		var callable bool
		if err := db.QueryRow(`SELECT has_sequence_privilege(current_user,'public.managed_support_status_authority_sequence','USAGE,SELECT,UPDATE')
		 OR has_function_privilege(current_user,'public.managed_support_status_keep_epoch()','EXECUTE')
		 OR has_function_privilege(current_user,'public.managed_support_status_account_floor()','EXECUTE')
		 OR has_function_privilege(current_user,'public.managed_support_status_device_floor()','EXECUTE')
		 OR has_function_privilege(current_user,'public.managed_support_status_grant_incarnation()','EXECUTE')`).
			Scan(&callable); err != nil || callable {
			t.Fatal("runtime can mutate authority sequence or execute private trigger", err)
		}
	}
}
