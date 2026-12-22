//go:build postgres

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"net/url"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
)

// Run only in the disposable Actions container, before the invitation suite
// creates its own roles. Exercise real logins with no inherited owner rights.
func newArchiveControlStartupDatabase(t *testing.T) (*sql.DB, *sql.DB, *sql.DB) {
	const database = "syn443_archive_control_status_ci"
	t.Helper()
	dsn, err := url.Parse(os.Getenv("SYN443_TEST_DATABASE"))
	if err != nil || dsn.Scheme != "postgres" || dsn.Hostname() != "127.0.0.1" ||
		os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("SYN443_RESTORE_FIXTURE_CONTAINER") == "" {
		t.Fatal("fresh disposable Actions PostgreSQL required")
	}
	admin, err := sql.Open("pgx", dsn.String())
	if err != nil {
		t.Fatal("fixture administrator connection")
	}
	t.Cleanup(func() { admin.Close() })
	const owner = "Syn443 Archive Read Startup CI"
	roles := []string{owner, "syn443_identity_api", "syn443_identity_publisher", "syn443_control_api", "syn443_source_worker"}
	var exists bool
	if err := admin.QueryRow(`SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=ANY($1::text[]))
 OR EXISTS(SELECT 1 FROM pg_catalog.pg_database WHERE datname=$2)`, roles, database).Scan(&exists); err != nil || exists {
		t.Fatal("startup fixture objects must be absent")
	}
	passwords := map[string]string{}
	created := []string{}
	t.Cleanup(func() {
		for n := len(created) - 1; n >= 0; n-- {
			if _, err := admin.Exec("DROP ROLE " + pgx.Identifier{created[n]}.Sanitize()); err != nil {
				t.Error("drop owned startup role", err)
			}
		}
	})
	for _, role := range roles {
		secret := make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			t.Fatal("synthetic role credential")
		}
		password := base64.RawURLEncoding.EncodeToString(secret)
		clear(secret)
		var statement string
		if err := admin.QueryRow(`SELECT format('CREATE ROLE %I LOGIN NOINHERIT NOBYPASSRLS NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD %L',$1::text,$2::text)`, role, password).Scan(&statement); err != nil {
			t.Fatal("fixture role statement")
		}
		if _, err := admin.Exec(statement); err != nil {
			t.Fatal("create owned startup role", err)
		}
		created = append(created, role)
		passwords[role] = password
	}
	if _, err := admin.Exec("CREATE DATABASE " + pgx.Identifier{database}.Sanitize() + " OWNER " + pgx.Identifier{owner}.Sanitize() + " TEMPLATE template0"); err != nil {
		t.Fatal("create owned startup database", err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec("DROP DATABASE " + pgx.Identifier{database}.Sanitize() + " WITH (FORCE)"); err != nil {
			t.Error("drop owned startup database", err)
		}
	})
	open := func(role string) *sql.DB {
		t.Helper()
		copy := *dsn
		copy.Path = "/" + database
		copy.User = url.UserPassword(role, passwords[role])
		db, err := sql.Open("pgx", copy.String())
		if err != nil {
			t.Fatal("actual role login")
		}
		db.SetMaxOpenConns(2)
		t.Cleanup(func() { db.Close() })
		var current, session string
		if err := db.QueryRow(`SELECT current_user,session_user`).Scan(&current, &session); err != nil || current != role || session != role {
			t.Fatal("fixture did not use actual expected login")
		}
		return db
	}
	ownerDB := open(owner)
	for _, schema := range []string{
		enrollment.Schema, catalog.Schema, invitation.Schema, deviceprovisioning.ConfigurationSchema,
		enrollment.Roles, catalog.Roles, invitation.Roles, deviceprovisioning.ConfigurationRoles,
	} {
		if _, err := ownerDB.ExecContext(t.Context(), schema); err != nil {
			t.Fatal("exported owner schema/roles", err)
		}
	}
	return ownerDB, open("syn443_control_api"), open("syn443_identity_api")
}

// Apply exactly the opt-in definitions in the owner upgrade order. The
// ordinary schema alone must never satisfy the archive startup gate.
func upgradeArchiveStartupSchema(t *testing.T, owner *sql.DB) {
	t.Helper()
	tx, err := owner.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal("archive owner fixture transaction", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(t.Context(), `SELECT pg_advisory_xact_lock(hashtextextended('syn443/control-plane-upgrade/v1',0))`); err != nil {
		t.Fatal("archive owner fixture lock", err)
	}
	for _, definition := range deviceprovisioning.SupportArchiveOwnerDefinitions() {
		if _, err := tx.ExecContext(t.Context(), definition); err != nil {
			t.Fatal("archive owner definition", err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal("archive owner fixture commit", err)
	}
}

func TestControlArchiveStartupRequiresStatusReadAuthorityPostgres(t *testing.T) {
	owner, db, device := newArchiveControlStartupDatabase(t)
	head := func(context.Context) (int64, error) { return 7, nil }
	controlFor := func(t *testing.T, db *sql.DB) *deviceprovisioning.ConfigurationControl {
		t.Helper()
		store, err := enrollment.NewStore(db, bytes.Repeat([]byte{65}, 32))
		if err != nil {
			t.Fatal("synthetic control store", err)
		}
		return &deviceprovisioning.ConfigurationControl{Store: store}
	}
	control := controlFor(t, db)
	if err := installControlSupportArchive(t.Context(), control, nil); err != nil || control.SupportArchive != nil {
		t.Fatal("ordinary database activated archive support")
	}
	if err := installControlSupportArchive(t.Context(), control, head); !errors.Is(err, identity.ErrInvalid) || control.SupportArchive != nil {
		t.Fatal("ordinary schema accepted as the archive schema")
	}
	upgradeArchiveStartupSchema(t, owner)
	for _, wrong := range []*sql.DB{owner, device} {
		service := controlFor(t, wrong)
		if err := installControlSupportArchive(t.Context(), service, head); !errors.Is(err, identity.ErrInvalid) || service.SupportArchive != nil {
			t.Fatal("wrong runtime role installed the operator backend")
		}
	}
	if err := installControlSupportArchive(t.Context(), control, head); err != nil || control.SupportArchive == nil {
		t.Fatal("restricted status reader failed to start", err)
	}
	const required = "public.managed_support_archive_control_get(text,text,text,text,text,bigint,bigint,bigint,bigint)"
	const foreign = "public.managed_support_archive_device_authority(text,text,text,text,bigint,bigint,bigint)"
	for _, change := range []struct{ name, statement string }{
		{"missing function", "DROP FUNCTION " + required},
		{"missing execute", "REVOKE EXECUTE ON FUNCTION " + required + " FROM syn443_control_api"},
		{"public execute", "GRANT EXECUTE ON FUNCTION " + required + " TO PUBLIC"},
		{"delegable execute", "GRANT EXECUTE ON FUNCTION " + required + " TO syn443_control_api WITH GRANT OPTION"},
		{"unrelated worker", "GRANT EXECUTE ON FUNCTION " + required + " TO syn443_source_worker"},
		{"cross role", "GRANT EXECUTE ON FUNCTION " + foreign + " TO syn443_control_api"},
		{"wrong execution context", "ALTER FUNCTION " + required + " SECURITY INVOKER"},
		{"unsafe search path", "ALTER FUNCTION " + required + " SET search_path TO public, pg_temp"},
	} {
		if !t.Run(change.name, func(t *testing.T) {
			if _, err := owner.ExecContext(t.Context(), change.statement); err != nil {
				t.Fatal("disposable archive status drift", err)
			}
			service := controlFor(t, db)
			if err := installControlSupportArchive(t.Context(), service, nil); err != nil || service.SupportArchive != nil {
				t.Fatal("disabled archive path consulted authority")
			}
			if err := installControlSupportArchive(t.Context(), service, head); !errors.Is(err, identity.ErrInvalid) || service.SupportArchive != nil {
				t.Fatal("drift installed operator archive backend")
			}
			upgradeArchiveStartupSchema(t, owner)
			if err := installControlSupportArchive(t.Context(), service, head); err != nil || service.SupportArchive == nil {
				t.Fatal("owner upgrade did not restore restricted status reader", err)
			}
		}) {
			return
		}
	}
}
