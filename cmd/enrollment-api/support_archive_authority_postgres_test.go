//go:build postgres

package main

import (
	"database/sql"
	"errors"
	"net/http"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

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

func TestEnrollmentArchiveStartupRequiresDeviceSessionAuthorityPostgres(t *testing.T) {
	f := newArchiveStartupDatabase(t, "syn443_archive_session_authority_ci")
	db := f.roles["syn443_identity_api"]
	const required = "public.managed_support_archive_device_authority(text,text,text,text,bigint,bigint,bigint)"
	const foreign = "public.managed_support_archive_control_get(text,text,text,text,text,bigint,bigint,bigint,bigint)"
	for _, change := range []struct{ name, statement string }{
		{"missing function", "DROP FUNCTION " + required},
		{"missing execute", "REVOKE EXECUTE ON FUNCTION " + required + " FROM syn443_identity_api"},
		{"public execute", "GRANT EXECUTE ON FUNCTION " + required + " TO PUBLIC"},
		{"delegable execute", "GRANT EXECUTE ON FUNCTION " + required + " TO syn443_identity_api WITH GRANT OPTION"},
		{"unrelated worker", "GRANT EXECUTE ON FUNCTION " + required + " TO syn443_source_worker"},
		{"cross role", "GRANT EXECUTE ON FUNCTION " + foreign + " TO syn443_identity_api"},
		{"wrong execution context", "ALTER FUNCTION " + required + " SECURITY INVOKER"},
		{"unsafe search path", "ALTER FUNCTION " + required + " SET search_path TO public, pg_temp"},
	} {
		if !t.Run(change.name, func(t *testing.T) {
			if _, err := f.owner.ExecContext(t.Context(), change.statement); err != nil {
				t.Fatal("disposable archive authority drift", err)
			}
			api := f.api(t, db)
			if err := installEnrollmentSupportArchive(t.Context(), api, nil); err != nil || archiveStartupOfferStatus(api) != http.StatusNotFound {
				t.Fatal("disabled archive path consulted authority")
			}
			if err := installEnrollmentSupportArchive(t.Context(), api, f.config); !errors.Is(err, identity.ErrInvalid) || archiveStartupOfferStatus(api) != http.StatusNotFound {
				t.Fatal("drift installed device archive backend")
			}
			upgradeArchiveStartupSchema(t, f.owner)
			if err := installEnrollmentSupportArchive(t.Context(), api, f.config); err != nil || archiveStartupOfferStatus(api) != http.StatusUnauthorized {
				t.Fatal("owner upgrade did not restore authenticated device archive startup", err)
			}
		}) {
			return
		}
	}
}
