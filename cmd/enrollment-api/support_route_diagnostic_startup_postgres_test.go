//go:build postgres

package main

import (
	"errors"
	"net/http"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func newRouteStartupDatabase(t *testing.T, name string) (*archiveStartupDatabase, *routeDiagnosticStartup) {
	t.Helper()
	f := newArchiveStartupDatabase(t, name)
	tx, err := f.owner.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`SELECT pg_advisory_xact_lock(hashtextextended('syn443/control-plane-upgrade/v1',0))`); err != nil {
		t.Fatal(err)
	}
	for _, definition := range deviceprovisioning.SupportRouteDiagnosticOwnerDefinitions() {
		if _, err = tx.ExecContext(t.Context(), definition); err != nil {
			t.Fatal("explicit owner route definitions", err)
		}
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	files := newRouteStartupFiles(t)
	files.config.ConfigRoots = f.files.config.ConfigRoots
	files.identity = f.files.identity
	files.write(t)
	config, err := loadEnrollmentRouteDiagnostic(t.Context(), files.path, files.epoch, files.identity, enrollment.PrivateFile)
	if err != nil {
		t.Fatal(err)
	}
	return f, config
}

func TestEnrollmentRouteDiagnosticStartupInstallsOnlyExactDeviceRolePostgres(t *testing.T) {
	f, config := newRouteStartupDatabase(t, "syn443_route_startup_allowed")
	db := f.roles["syn443_identity_api"]
	for _, reader := range []bool{true, false} {
		if !reader {
			if _, err := f.owner.Exec(`REVOKE EXECUTE ON FUNCTION public.managed_support_route_activation_read(text,text,bigint,bigint,bigint) FROM syn443_identity_api`); err != nil {
				t.Fatal(err)
			}
		}
		api := f.api(t, db)
		if err := installEnrollmentRouteDiagnostic(t.Context(), api, nil); err != nil || routeStartupStatus(api) != http.StatusNotFound {
			t.Fatal("default registered DEVICE")
		}
		if err := installEnrollmentRouteDiagnostic(t.Context(), api, config); err != nil || routeStartupStatus(api) != http.StatusUnauthorized {
			t.Fatal("exact restricted DEVICE did not require session authentication", err)
		}
		if archiveStartupOfferStatus(api) != http.StatusNotFound {
			t.Fatal("DEVICE enabled unrelated archive handler")
		}
		if err := installEnrollmentRouteDiagnostic(t.Context(), api, config); !errors.Is(err, identity.ErrInvalid) {
			t.Fatal("second install replaced first backend")
		}
	}
	for _, statement := range []string{`SELECT command FROM managed_support_route_diagnostic_commands`, `SELECT receipt FROM managed_support_route_diagnostic_proofs`,
		`SELECT nextval('public.managed_support_route_diagnostic_incarnation_sequence')`, `SELECT public.managed_support_route_device_session('d','k','g','s',1,1,1)`,
		`SELECT * FROM public.managed_support_route_control_authority('a','d',1,1,1)`} {
		_, err := db.Exec(statement)
		var denied *pgconn.PgError
		if !errors.As(err, &denied) || denied.Code != "42501" {
			t.Fatal("raw/private route access not denied", err)
		}
	}
	var commands, sessions, results int
	if err := f.owner.QueryRow(`SELECT(SELECT count(*) FROM managed_support_route_diagnostic_commands),(SELECT count(*) FROM identity_sessions),(SELECT count(*) FROM managed_support_route_diagnostic_results)`).Scan(&commands, &sessions, &results); err != nil || commands != 0 || sessions != 0 || results != 0 {
		t.Fatal("startup mutated device identity/state", err)
	}
}

func TestEnrollmentRouteDiagnosticStartupRejectsPrivilegeDriftPostgres(t *testing.T) {
	f, config := newRouteStartupDatabase(t, "syn443_route_startup_denied")
	db := f.roles["syn443_identity_api"]
	for role, connection := range f.roles {
		if role != "syn443_identity_api" {
			if err := installEnrollmentRouteDiagnostic(t.Context(), f.api(t, connection), config); !errors.Is(err, identity.ErrInvalid) {
				t.Fatal("foreign role installed DEVICE", role)
			}
		}
	}
	if err := installEnrollmentRouteDiagnostic(t.Context(), f.api(t, f.owner), config); !errors.Is(err, identity.ErrInvalid) {
		t.Fatal("owner runtime installed DEVICE")
	}
	changes := []struct{ name, apply, undo string }{
		{"missing candidate", `REVOKE EXECUTE ON FUNCTION public.managed_support_route_device_candidate(text,text,text,text,bigint,bigint,bigint,boolean) FROM syn443_identity_api`, `GRANT EXECUTE ON FUNCTION public.managed_support_route_device_candidate(text,text,text,text,bigint,bigint,bigint,boolean) TO syn443_identity_api`},
		{"missing lock", `REVOKE EXECUTE ON FUNCTION public.managed_support_route_device_lock(text,text,text,text,bigint,bigint,bigint,text,boolean) FROM syn443_identity_api`, `GRANT EXECUTE ON FUNCTION public.managed_support_route_device_lock(text,text,text,text,bigint,bigint,bigint,text,boolean) TO syn443_identity_api`},
		{"missing deliver", `REVOKE EXECUTE ON FUNCTION public.managed_support_route_device_deliver(text,text,text,text,bigint,bigint,bigint,text,bigint) FROM syn443_identity_api`, `GRANT EXECUTE ON FUNCTION public.managed_support_route_device_deliver(text,text,text,text,bigint,bigint,bigint,text,bigint) TO syn443_identity_api`},
		{"missing complete", `REVOKE EXECUTE ON FUNCTION public.managed_support_route_device_complete(text,text,text,text,bigint,bigint,bigint,text,bigint,bytea) FROM syn443_identity_api`, `GRANT EXECUTE ON FUNCTION public.managed_support_route_device_complete(text,text,text,text,bigint,bigint,bigint,text,bigint,bytea) TO syn443_identity_api`},
		{"raw command", `GRANT SELECT(command) ON managed_support_route_diagnostic_commands TO syn443_identity_api`, `REVOKE SELECT(command) ON managed_support_route_diagnostic_commands FROM syn443_identity_api`},
		{"raw proof", `GRANT SELECT(receipt) ON managed_support_route_diagnostic_proofs TO syn443_identity_api`, `REVOKE SELECT(receipt) ON managed_support_route_diagnostic_proofs FROM syn443_identity_api`},
		{"sequence", `GRANT USAGE ON SEQUENCE managed_support_route_diagnostic_incarnation_sequence TO syn443_identity_api`, `REVOKE USAGE ON SEQUENCE managed_support_route_diagnostic_incarnation_sequence FROM syn443_identity_api`},
		{"private session", `GRANT EXECUTE ON FUNCTION public.managed_support_route_device_session(text,text,text,text,bigint,bigint,bigint) TO syn443_identity_api`, `REVOKE EXECUTE ON FUNCTION public.managed_support_route_device_session(text,text,text,text,bigint,bigint,bigint) FROM syn443_identity_api`},
		{"wrong search path", `ALTER FUNCTION public.managed_support_route_device_candidate(text,text,text,text,bigint,bigint,bigint,boolean) SET search_path=public`, `ALTER FUNCTION public.managed_support_route_device_candidate(text,text,text,text,bigint,bigint,bigint,boolean) SET search_path=pg_catalog,pg_temp`},
		{"reader overload", `CREATE FUNCTION public.managed_support_route_activation_read(text) RETURNS integer LANGUAGE sql AS 'SELECT 1';GRANT EXECUTE ON FUNCTION public.managed_support_route_activation_read(text) TO syn443_identity_api`, `DROP FUNCTION public.managed_support_route_activation_read(text)`},
	}
	for _, change := range changes {
		t.Run(change.name, func(t *testing.T) {
			if _, err := f.owner.Exec(change.apply); err != nil {
				t.Fatal("disposable privilege drift", err)
			}
			t.Cleanup(func() {
				if _, err := f.owner.Exec(change.undo); err != nil {
					t.Error("restore disposable privilege", err)
				}
			})
			api := f.api(t, db)
			if err := installEnrollmentRouteDiagnostic(t.Context(), api, config); !errors.Is(err, identity.ErrInvalid) || routeStartupStatus(api) != http.StatusNotFound {
				t.Fatal("incomplete/broadened rights reached DEVICE install")
			}
		})
	}
	if err := installEnrollmentRouteDiagnostic(t.Context(), f.api(t, db), config); err != nil {
		t.Fatal("restored exact privileges denied", err)
	}
}
