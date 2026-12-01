//go:build postgres

package main

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/supportarchive"
)

type archiveStartupDatabase struct {
	owner  *sql.DB
	roles  map[string]*sql.DB
	files  archiveStartupFiles
	config *archiveStartup
}

// This package runs FIRST in the existing Actions-only disposable container.
// Refuse pre-existing roles/databases instead of changing another suite's
// passwords. Each root creates and removes only its own fresh fixture objects.
func newArchiveStartupDatabase(t *testing.T, database string) *archiveStartupDatabase {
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
	const owner = "Syn443 Archive Startup CI"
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
	f := &archiveStartupDatabase{owner: open(owner), roles: map[string]*sql.DB{}, files: newArchiveStartupFiles(t)}
	for _, schema := range []string{
		enrollment.Schema, catalog.Schema, invitation.Schema, deviceprovisioning.ConfigurationSchema,
		enrollment.Roles, catalog.Roles, invitation.Roles, deviceprovisioning.ConfigurationRoles,
		supportarchive.OwnerStorageSchema, deviceprovisioning.ArchiveAdmissionSchema, deviceprovisioning.ArchiveControlSchema,
		deviceprovisioning.ArchiveConfigurationSchema, deviceprovisioning.ArchivePolicySchema,
		deviceprovisioning.SupportArchiveDeviceStorageSchema, deviceprovisioning.SupportArchiveDeviceSchema,
		deviceprovisioning.SupportArchiveDeviceRoles, deviceprovisioning.SupportArchiveDeviceStoreSchema,
	} {
		if _, err := f.owner.Exec(schema); err != nil {
			t.Fatal("exported owner schema/roles", err)
		}
	}
	for _, role := range roles[1:] {
		f.roles[role] = open(role)
	}
	f.config, err = loadEnrollmentSupportArchive(t.Context(), f.files.path, f.files.epoch, f.files.identity, enrollment.PrivateFile)
	if err != nil {
		t.Fatal("synthetic startup config rejected")
	}
	return f
}

func (f *archiveStartupDatabase) api(t *testing.T, db *sql.DB) *enrollment.API {
	t.Helper()
	store, err := enrollment.NewStore(db, bytes.Repeat([]byte{61}, 32))
	if err != nil {
		t.Fatal("restricted store", err)
	}
	roots, err := enrollment.PublicRoots(f.files.identity)
	if err != nil {
		t.Fatal("synthetic policy roots", err)
	}
	api, err := enrollment.NewAPI(store, nil, "https://archive-startup.example.invalid", roots, false)
	if err != nil {
		t.Fatal("ordinary API constructor", err)
	}
	return api
}

func archiveStartupOfferStatus(api *enrollment.API) int {
	r := httptest.NewRequest(http.MethodPost, "https://archive-startup.example.invalid/v1/device/support-archive/offer", bytes.NewReader([]byte("{}")))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	api.ServeHTTP(w, r)
	return w.Code
}

func TestEnrollmentArchiveStartupInstallsOnlyRestrictedRuntimePostgres(t *testing.T) {
	f := newArchiveStartupDatabase(t, "syn443_archive_startup_allowed")
	db := f.roles["syn443_identity_api"]
	api := f.api(t, db)
	if err := installEnrollmentSupportArchive(t.Context(), api, nil); err != nil || archiveStartupOfferStatus(api) != http.StatusNotFound {
		t.Fatal("absent startup enabled archive path")
	}
	if err := installEnrollmentSupportArchive(t.Context(), api, f.config); err != nil {
		t.Fatal("exact restricted startup rejected", err)
	}
	if archiveStartupOfferStatus(api) != http.StatusUnauthorized {
		t.Fatal("installed path bypassed device authentication or stayed absent")
	}
	if !errors.Is(installEnrollmentSupportArchive(t.Context(), api, f.config), identity.ErrInvalid) {
		t.Fatal("second installation replaced first immutable backend")
	}
	for _, table := range []string{"managed_support_archive_incarnations", "managed_support_archive_commands", "managed_support_archive_admissions", "managed_support_archive_admission_proofs", "managed_support_archive_approvals", "managed_support_archive_permits", "managed_support_archive_receipts", "managed_support_archive_ciphertexts", "managed_support_archive_upload_receipts"} {
		_, err := db.Exec("SELECT * FROM public." + pgx.Identifier{table}.Sanitize() + " LIMIT 0")
		var denied *pgconn.PgError
		if !errors.As(err, &denied) || denied.Code != "42501" {
			t.Fatal("raw archive read was not denied", table)
		}
	}
	for _, statement := range []string{
		`SELECT public.managed_support_archive_device_scope('d','k','g','s',7,1,900000)`,
		`SELECT * FROM public.managed_support_archive_device_lock('d','k','g','s','c',7,1,900000)`,
		`SELECT public.managed_support_status_device_session('d','k','g','s',7,1)`,
		`SELECT * FROM public.managed_support_archive_control_authority('a','d',7,1)`,
		`SELECT nextval('public.managed_support_archive_incarnation_sequence')`,
	} {
		_, err := db.Exec(statement)
		var denied *pgconn.PgError
		if !errors.As(err, &denied) || denied.Code != "42501" {
			t.Fatal("private archive capability was not denied")
		}
	}
}

func TestEnrollmentArchiveStartupRejectsPrivilegeDriftPostgres(t *testing.T) {
	f := newArchiveStartupDatabase(t, "syn443_archive_startup_denied")
	db := f.roles["syn443_identity_api"]
	for role, connection := range f.roles {
		if role == "syn443_identity_api" {
			continue
		}
		if err := installEnrollmentSupportArchive(t.Context(), f.api(t, connection), f.config); !errors.Is(err, identity.ErrInvalid) {
			t.Fatal("foreign runtime role installed backend", role)
		}
	}
	if err := installEnrollmentSupportArchive(t.Context(), f.api(t, f.owner), f.config); !errors.Is(err, identity.ErrInvalid) {
		t.Fatal("owner runtime installed backend")
	}
	changes := []struct{ name, apply, undo string }{
		{"missing offer", `REVOKE EXECUTE ON FUNCTION public.managed_support_archive_device_offer(text,text,text,text,bigint,bigint,bigint) FROM syn443_identity_api`, `GRANT EXECUTE ON FUNCTION public.managed_support_archive_device_offer(text,text,text,text,bigint,bigint,bigint) TO syn443_identity_api`},
		{"missing load", `REVOKE EXECUTE ON FUNCTION public.managed_support_archive_device_load(text,text,text,text,text,bigint,bigint,bigint) FROM syn443_identity_api`, `GRANT EXECUTE ON FUNCTION public.managed_support_archive_device_load(text,text,text,text,text,bigint,bigint,bigint) TO syn443_identity_api`},
		{"missing store", `REVOKE EXECUTE ON FUNCTION public.managed_support_archive_device_store(text,text,text,text,text,bigint,bigint,bigint,bytea,bytea,bytea,bigint) FROM syn443_identity_api`, `GRANT EXECUTE ON FUNCTION public.managed_support_archive_device_store(text,text,text,text,text,bigint,bigint,bigint,bytea,bytea,bytea,bigint) TO syn443_identity_api`},
		{"raw proof column", `GRANT SELECT(receipt) ON public.managed_support_archive_admission_proofs TO syn443_identity_api`, `REVOKE SELECT(receipt) ON public.managed_support_archive_admission_proofs FROM syn443_identity_api`},
		{"raw ciphertext", `GRANT SELECT ON public.managed_support_archive_ciphertexts TO syn443_identity_api`, `REVOKE SELECT ON public.managed_support_archive_ciphertexts FROM syn443_identity_api`},
		{"raw receipt write", `GRANT INSERT ON public.managed_support_archive_upload_receipts TO syn443_identity_api`, `REVOKE INSERT ON public.managed_support_archive_upload_receipts FROM syn443_identity_api`},
		{"raw incarnation write", `GRANT UPDATE(incarnation) ON public.managed_support_archive_incarnations TO syn443_identity_api`, `REVOKE UPDATE(incarnation) ON public.managed_support_archive_incarnations FROM syn443_identity_api`},
		{"raw incarnation sequence", `GRANT USAGE ON SEQUENCE public.managed_support_archive_incarnation_sequence TO syn443_identity_api`, `REVOKE USAGE ON SEQUENCE public.managed_support_archive_incarnation_sequence FROM syn443_identity_api`},
		{"private device helper", `GRANT EXECUTE ON FUNCTION public.managed_support_archive_device_lock(text,text,text,text,text,bigint,bigint,bigint) TO syn443_identity_api`, `REVOKE EXECUTE ON FUNCTION public.managed_support_archive_device_lock(text,text,text,text,text,bigint,bigint,bigint) FROM syn443_identity_api`},
		{"private original helper", `GRANT EXECUTE ON FUNCTION public.managed_support_archive_control_authority(text,text,bigint,bigint) TO syn443_identity_api`, `REVOKE EXECUTE ON FUNCTION public.managed_support_archive_control_authority(text,text,bigint,bigint) FROM syn443_identity_api`},
	}
	for _, change := range changes {
		t.Run(change.name, func(t *testing.T) {
			if _, err := f.owner.Exec(change.apply); err != nil {
				t.Fatal("disposable permission drift", err)
			}
			t.Cleanup(func() {
				if _, err := f.owner.Exec(change.undo); err != nil {
					t.Error("restore disposable permission", err)
				}
			})
			api := f.api(t, db)
			if err := installEnrollmentSupportArchive(t.Context(), api, f.config); !errors.Is(err, identity.ErrInvalid) || archiveStartupOfferStatus(api) != http.StatusNotFound {
				t.Fatal("incomplete/broadened privileges reached install")
			}
		})
	}
	if err := installEnrollmentSupportArchive(t.Context(), f.api(t, db), f.config); err != nil {
		t.Fatal("restored exact fixture rights were rejected", err)
	}
}
