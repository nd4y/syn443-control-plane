//go:build postgres

package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func localTrialWitnessStartupStatus(api *enrollment.API) int {
	request := httptest.NewRequest(http.MethodPost, api.Origin+"/v1/device/local-trial/witness", strings.NewReader("{}"))
	request.Header.Set("Content-Type", "application/json")
	reply := httptest.NewRecorder()
	api.ServeHTTP(reply, request)
	return reply.Code
}

func TestEnrollmentLocalTrialWitnessStartupPostgres(t *testing.T) {
	f := newArchiveStartupDatabase(t, "syn443_local_trial_startup")
	ctx := t.Context()
	db := f.roles["syn443_identity_api"]
	epochPath := filepath.Join(t.TempDir(), "trial-epoch")
	if err := os.WriteFile(epochPath, []byte("7\n"), 0o600); err != nil {
		t.Fatal("write disposable deployment epoch", err)
	}
	requireDenied := func(api *enrollment.API, path string) {
		t.Helper()
		if err := installEnrollmentLocalTrialWitness(ctx, api, path); !errors.Is(err, identity.ErrInvalid) ||
			localTrialWitnessStartupStatus(api) != http.StatusNotFound {
			t.Fatal("invalid input exposed the witness route", err)
		}
	}

	// Explicit startup must fail without the prior owner-installed schema.
	requireDenied(f.api(t, db), epochPath)
	var created bool
	if err := f.owner.QueryRow(`SELECT to_regclass('public.managed_local_trial_witnesses') IS NOT NULL`).Scan(&created); err != nil || created {
		t.Fatal("startup applied DDL", err)
	}
	tx, err := f.owner.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for _, definition := range deviceprovisioning.LocalTrialAdmissionOwnerDefinitions() {
		if _, err := tx.ExecContext(ctx, definition); err != nil {
			t.Fatal("explicit owner migration", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO managed_support_status_epoch VALUES(true,7)`); err != nil {
		t.Fatal("set disposable database epoch", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	api := f.api(t, db)
	if err := installEnrollmentLocalTrialWitness(ctx, api, ""); err != nil || localTrialWitnessStartupStatus(api) != http.StatusNotFound {
		t.Fatal("default startup exposed the witness route", err)
	}
	requireDenied(api, "relative-epoch")
	requireDenied(api, filepath.Join(t.TempDir(), "missing-epoch"))
	badEpoch := filepath.Join(t.TempDir(), "invalid-epoch")
	if err := os.WriteFile(badEpoch, []byte("07\n"), 0o600); err != nil {
		t.Fatal("write disposable invalid epoch", err)
	}
	requireDenied(api, badEpoch)
	requireDenied(f.api(t, f.owner), epochPath)
	requireDenied(f.api(t, f.roles["syn443_control_api"]), epochPath)

	if _, err := f.owner.Exec(`REVOKE EXECUTE ON FUNCTION public.managed_local_trial_bootstrap_read(text,text,bigint,bigint) FROM syn443_identity_api`); err != nil {
		t.Fatal("remove one disposable prerequisite", err)
	}
	requireDenied(api, epochPath)
	if _, err := f.owner.Exec(`GRANT EXECUTE ON FUNCTION public.managed_local_trial_bootstrap_read(text,text,bigint,bigint) TO syn443_identity_api;
 GRANT SELECT(profile_hash) ON public.managed_local_trial_expected_bootstraps TO syn443_identity_api`); err != nil {
		t.Fatal("stage excessive disposable privilege", err)
	}
	requireDenied(api, epochPath)
	if _, err := f.owner.Exec(`REVOKE SELECT(profile_hash) ON public.managed_local_trial_expected_bootstraps FROM syn443_identity_api`); err != nil {
		t.Fatal("restore restricted disposable role", err)
	}

	if err := installEnrollmentLocalTrialWitness(ctx, api, epochPath); err != nil || localTrialWitnessStartupStatus(api) != http.StatusUnauthorized {
		t.Fatal("exact restricted startup did not register the authenticated route", err)
	}
	if err := installEnrollmentLocalTrialWitness(ctx, api, epochPath); !errors.Is(err, identity.ErrInvalid) {
		t.Fatal("startup replaced the installed witness runtime", err)
	}
	if archiveStartupOfferStatus(api) != http.StatusNotFound {
		t.Fatal("witness startup enabled an unrelated route")
	}
	var rows int
	if err := f.owner.QueryRow(`SELECT (SELECT count(*) FROM identity_devices)+(SELECT count(*) FROM managed_local_trial_witnesses)+
 (SELECT count(*) FROM managed_local_trial_bootstrap_witnesses)+(SELECT count(*) FROM managed_local_trial_expected_bootstraps)`).Scan(&rows); err != nil || rows != 0 {
		t.Fatal("startup changed trial or enrollment data", err)
	}
}
