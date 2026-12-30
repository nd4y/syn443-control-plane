//go:build postgres

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"database/sql"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

type trialStartupPGVerifier struct{ calls int }

func (v *trialStartupPGVerifier) Verify(context.Context, string, time.Time) (identity.Principal, error) {
	v.calls++
	return identity.Principal{}, identity.ErrInvalid
}

type trialStartupPGSource struct{ calls int }

func (s *trialStartupPGSource) DeliverLocalTrial(context.Context, enrollment.LocalTrialDeliveryRequest, time.Time) (enrollment.LocalTrialDeliveryResult, error) {
	s.calls++
	return enrollment.LocalTrialDeliveryResult{}, enrollment.ErrDenied
}

type trialStartupPG struct {
	*archiveStartupDatabase
	device    *enrollment.Store
	settings  enrollment.Config
	roots     map[string]*ecdsa.PublicKey
	trial     enrollmentTrialStartup
	verifier  trialStartupPGVerifier
	source    trialStartupPGSource
	headReads int
	upgraded  bool
}

func trialStartupPGStore(t *testing.T, db *sql.DB) *enrollment.Store {
	t.Helper()
	store, err := enrollment.NewStore(db, bytes.Repeat([]byte{61}, 32))
	if err != nil {
		t.Fatal("create synthetic enrollment store", err)
	}
	return store
}

func newTrialStartupPG(t *testing.T, name string) *trialStartupPG {
	t.Helper()
	db := newArchiveStartupDatabase(t, name)
	c := db.files.identity
	c.Origin, c.Issuer = "https://api.example.invalid", "https://identity.example.invalid/realms/synthetic"
	roots, err := enrollment.PublicRoots(c)
	if err != nil {
		t.Fatal("synthetic enrollment roots", err)
	}
	f := &trialStartupPG{archiveStartupDatabase: db, device: trialStartupPGStore(t, db.roles["syn443_identity_api"]),
		settings: c, roots: roots}
	f.trial = enrollmentTrialStartup{origin: c.Origin, issuer: c.Issuer, source: &f.source,
		head: func(context.Context) (int64, error) {
			f.headReads++
			return 7, nil
		}}
	return f
}

// Apply the explicit admission upgrade only. No signing owner or device is provisioned.
func (f *trialStartupPG) upgrade(t *testing.T) {
	t.Helper()
	tx, err := f.owner.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal("open admission upgrade", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(t.Context(), `SELECT pg_advisory_xact_lock(hashtextextended('syn443/control-plane-upgrade/v1',0))`); err != nil {
		t.Fatal("lock admission upgrade", err)
	}
	for _, definition := range deviceprovisioning.LocalTrialAdmissionOwnerDefinitions() {
		if _, err := tx.ExecContext(t.Context(), definition); err != nil {
			t.Fatal("apply explicit admission definitions", err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal("commit admission upgrade", err)
	}
	f.upgraded = true
}

// Observe the actual roles and grants, including column grants. HTTP requests
// may advance the ordinary identity clock, but even that is forbidden at startup.
type trialStartupPGState struct {
	digest string
	second int64
}

func (f *trialStartupPG) state(t *testing.T) trialStartupPGState {
	t.Helper()
	var state trialStartupPGState
	err := f.owner.QueryRowContext(t.Context(), `SELECT encode(sha256(convert_to(jsonb_build_array(
 (SELECT nspacl::text FROM pg_namespace WHERE nspname='public'),
 (SELECT jsonb_agg(jsonb_build_array(oid,relowner,relacl::text) ORDER BY oid) FROM pg_class WHERE relnamespace='public'::regnamespace),
 (SELECT jsonb_agg(jsonb_build_array(oid,proowner,proacl::text) ORDER BY oid) FROM pg_proc WHERE pronamespace='public'::regnamespace),
 (SELECT jsonb_agg(jsonb_build_array(a.attrelid,a.attnum,a.attacl::text) ORDER BY a.attrelid,a.attnum)
   FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid WHERE c.relnamespace='public'::regnamespace AND a.attacl IS NOT NULL),
 (SELECT jsonb_agg(jsonb_build_array(oid,rolsuper,rolinherit,rolbypassrls,rolcreatedb,rolcreaterole) ORDER BY oid)
   FROM pg_roles WHERE left(rolname,7)='syn443_'),
 (SELECT count(*) FROM catalog_acl),(SELECT count(*) FROM catalog_audit),
 (SELECT count(*) FROM identity_accounts),(SELECT count(*) FROM identity_devices),
 (SELECT count(*) FROM identity_sessions),(SELECT count(*) FROM identity_replays)
 )::text,'UTF8')),'hex'),(SELECT second FROM identity_clock WHERE id)`).Scan(&state.digest, &state.second)
	if err != nil || state.digest == "" {
		t.Fatal("snapshot permissions and enrollment rows", err)
	}
	if f.upgraded {
		var empty bool
		err := f.owner.QueryRowContext(t.Context(), `SELECT NOT EXISTS(SELECT 1 FROM managed_local_trial_expected_bootstraps)
 AND NOT EXISTS(SELECT 1 FROM managed_local_trial_bootstrap_witnesses)
 AND NOT EXISTS(SELECT 1 FROM managed_local_trial_witnesses)
 AND NOT EXISTS(SELECT 1 FROM managed_local_trial_admissions)
 AND NOT EXISTS(SELECT 1 FROM managed_local_trial_admission_proofs)
 AND NOT EXISTS(SELECT 1 FROM managed_local_trial_clocks)`).Scan(&empty)
		if err != nil || !empty {
			t.Fatal("startup registered a device or created trial evidence", err)
		}
	}
	return state
}

func (f *trialStartupPG) start(t *testing.T, store *enrollment.Store, opt *enrollmentTrialStartup, accepted bool) *enrollment.API {
	t.Helper()
	before, reads := f.state(t), f.headReads
	api, err := newEnrollmentAPIWithLocalTrial(t.Context(), store, &f.verifier, f.settings, f.roots, opt)
	if f.state(t) != before || f.verifier.calls != 0 || f.source.calls != 0 {
		t.Fatal("startup changed permissions or state, verified an identity or requested delivery")
	}
	if !accepted {
		if err != identity.ErrInvalid || api != nil {
			t.Fatal("refusal exposed an API or unexpected error")
		}
		return nil
	}
	if err != nil || api == nil || api.Store != store || api.Origin != f.settings.Origin ||
		api.Verifier != &f.verifier || (f.headReads != reads) != (opt != nil) {
		t.Fatal("unexpected startup binding or epoch access", err)
	}
	return api
}

func (f *trialStartupPG) routes(t *testing.T, api *enrollment.API, enabled bool) {
	t.Helper()
	before, reads := f.state(t), f.headReads
	const second int64 = 1_800_000_000
	api.Clock = func() time.Time { return time.Unix(second, 0).UTC() }
	probe := func(method, path string, want int) {
		t.Helper()
		request := httptest.NewRequest(method, f.settings.Origin+path, bytes.NewBufferString("{}"))
		request.Header.Set("Content-Type", "application/json")
		reply := httptest.NewRecorder()
		api.ServeHTTP(reply, request)
		header := reply.Header()
		if reply.Code != want || header.Get("Cache-Control") != "no-store" ||
			header.Get("X-Content-Type-Options") != "nosniff" || header.Get("DPoP-Nonce") != "" {
			t.Fatal("unexpected unauthenticated route or response metadata", method, path, reply.Code)
		}
		if want == http.StatusUnauthorized {
			if header.Get("Content-Type") != "application/json" || header.Get("Date") != api.Clock().Format(http.TimeFormat) ||
				reply.Body.String() != "{\"code\":\"identity_invalid\"}\n" {
				t.Fatal("expected only the ordinary device authentication error", path)
			}
		} else if reply.Body.String() != "404 page not found\n" {
			t.Fatal("unexpected disabled route body", path)
		}
	}
	status := http.StatusNotFound
	if enabled {
		status = http.StatusUnauthorized
	}
	for _, path := range []string{"/v1/device/local-trial/witness", "/v1/device/local-trial/review", "/v1/device/local-trial/delivery"} {
		probe(http.MethodPost, path, status)
		probe(http.MethodGet, path, http.StatusNotFound)
		probe(http.MethodPost, path+"?extra=1", http.StatusNotFound)
	}
	probe(http.MethodPost, "/v1/device/support-archive/offer", http.StatusNotFound)
	after := f.state(t)
	if enabled {
		before.second = second
	}
	if after != before || f.headReads != reads || f.source.calls != 0 || f.verifier.calls != 0 {
		t.Fatal("unauthenticated requests changed state or reached an owner")
	}
}

func TestEnrollmentLocalTrialStartupRequiresExplicitUpgradePostgres(t *testing.T) {
	f := newTrialStartupPG(t, "syn443_trial_startup_upgrade")
	f.routes(t, f.start(t, f.device, nil, true), false)
	f.start(t, f.device, &f.trial, false)
	var absent bool
	if err := f.owner.QueryRowContext(t.Context(), `SELECT to_regclass('public.managed_local_trial_expected_bootstraps') IS NULL
 AND to_regclass('public.managed_local_trial_witnesses') IS NULL`).Scan(&absent); err != nil || !absent {
		t.Fatal("startup installed owner definitions", err)
	}
	f.upgrade(t)
	f.start(t, f.device, &f.trial, true)
}

func TestEnrollmentLocalTrialStartupExposesOnlyAuthenticatedRoutesPostgres(t *testing.T) {
	f := newTrialStartupPG(t, "syn443_trial_startup_routes")
	f.upgrade(t)
	disabled := f.start(t, f.device, nil, true)
	enabled := f.start(t, f.device, &f.trial, true)
	// Opt-in belongs to exactly one server even on the same enrollment store.
	f.routes(t, disabled, false)
	f.routes(t, enabled, true)
	f.routes(t, f.start(t, f.device, nil, true), false)
	for _, statement := range []string{
		`SELECT descriptor FROM public.managed_local_trial_expected_bootstraps LIMIT 0`,
		`SELECT body_hash FROM public.managed_local_trial_bootstrap_witnesses LIMIT 0`,
		`SELECT body_hash FROM public.managed_local_trial_admissions LIMIT 0`,
	} {
		var denied *pgconn.PgError
		if _, err := f.device.DB.ExecContext(t.Context(), statement); !errors.As(err, &denied) || denied.Code != "42501" {
			t.Fatal("enabled device role could inspect private trial records", err)
		}
	}
}

func TestEnrollmentLocalTrialStartupDiscardsPartialInstallationPostgres(t *testing.T) {
	f := newTrialStartupPG(t, "syn443_trial_startup_partial")
	f.upgrade(t)
	before := f.headReads
	bad := f.trial
	// An interface containing a nil pointer reaches the second installer.
	bad.source = (*trialStartupPGSource)(nil)
	f.start(t, f.device, &bad, false)
	if f.headReads <= before {
		t.Fatal("did not reach the witness installation before delivery refused the source")
	}
	f.routes(t, f.start(t, f.device, nil, true), false)
	f.routes(t, f.start(t, f.device, &f.trial, true), true)
}

func TestEnrollmentLocalTrialStartupRejectsPrivilegeDriftPostgres(t *testing.T) {
	f := newTrialStartupPG(t, "syn443_trial_startup_roles")
	f.upgrade(t)
	f.start(t, f.device, &f.trial, true)
	f.start(t, trialStartupPGStore(t, f.owner), &f.trial, false)
	for _, name := range slices.Sorted(maps.Keys(f.roles)) {
		if name != "syn443_identity_api" {
			f.start(t, trialStartupPGStore(t, f.roles[name]), &f.trial, false)
		}
	}
	// All changes are local to the disposable owner fixture. Restore each
	// permission independently so a preceding rejection cannot mask the next.
	for _, change := range []struct{ name, apply, undo string }{
		{"missing-witness-fence",
			`REVOKE EXECUTE ON FUNCTION public.managed_local_trial_witness_fence(text,text,text,bigint,bigint) FROM syn443_identity_api`,
			`GRANT EXECUTE ON FUNCTION public.managed_local_trial_witness_fence(text,text,text,bigint,bigint) TO syn443_identity_api`},
		{"missing-bootstrap-read",
			`REVOKE EXECUTE ON FUNCTION public.managed_local_trial_bootstrap_read(text,text,bigint,bigint) FROM syn443_identity_api`,
			`GRANT EXECUTE ON FUNCTION public.managed_local_trial_bootstrap_read(text,text,bigint,bigint) TO syn443_identity_api`},
		{"missing-bootstrap-witness",
			`REVOKE EXECUTE ON FUNCTION public.managed_local_trial_bootstrap_witness(text,bigint,text,bigint,bigint,boolean) FROM syn443_identity_api`,
			`GRANT EXECUTE ON FUNCTION public.managed_local_trial_bootstrap_witness(text,bigint,text,bigint,bigint,boolean) TO syn443_identity_api`},
		{"raw-descriptor",
			`GRANT SELECT(descriptor) ON public.managed_local_trial_expected_bootstraps TO syn443_identity_api`,
			`REVOKE SELECT(descriptor) ON public.managed_local_trial_expected_bootstraps FROM syn443_identity_api`},
		{"control-authority",
			`GRANT EXECUTE ON FUNCTION public.managed_local_trial_admission_record(bytea,bigint) TO syn443_identity_api`,
			`REVOKE EXECUTE ON FUNCTION public.managed_local_trial_admission_record(bytea,bigint) FROM syn443_identity_api`},
	} {
		t.Run(change.name, func(t *testing.T) {
			if _, err := f.owner.ExecContext(t.Context(), change.apply); err != nil {
				t.Fatal("apply fixture privilege drift", err)
			}
			defer func() {
				if _, err := f.owner.ExecContext(t.Context(), change.undo); err != nil {
					t.Fatal("restore fixture permission", err)
				}
				f.start(t, f.device, &f.trial, true)
			}()
			f.start(t, f.device, &f.trial, false)
		})
	}
}
