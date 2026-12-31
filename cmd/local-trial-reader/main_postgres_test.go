//go:build postgres

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/base64"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nd4y/syn443-control-plane/internal/bootstrap"
	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
)

// This suite owns its database and login roles only while the disposable
// Actions cluster is still empty. Never reuse a pre-existing role or grant.
func readerPGDatabase(t *testing.T) (*sql.DB, *sql.DB, *sql.DB, *sql.DB) {
	t.Helper()
	const database = "syn443_trial_reader_startup_ci"
	const owner = "syn443_trial_reader_ci"
	const publisher = "syn443_identity_publisher"
	const control = "syn443_control_api"
	dsn, err := url.Parse(os.Getenv("SYN443_TEST_DATABASE"))
	if err != nil || dsn.Scheme != "postgres" || dsn.Hostname() != "127.0.0.1" || dsn.Path != "/postgres" ||
		os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("SYN443_RESTORE_FIXTURE_CONTAINER") == "" {
		t.Fatal("fresh disposable Actions PostgreSQL required")
	}
	admin, err := sql.Open("pgx", dsn.String())
	if err != nil {
		t.Fatal("fixture administrator connection")
	}
	t.Cleanup(func() { admin.Close() })
	roles := []string{owner, publisher, control, "syn443_identity_api", "syn443_source_worker"}
	var exists bool
	if err := admin.QueryRowContext(t.Context(), `SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=ANY($1::text[]))
 OR EXISTS(SELECT 1 FROM pg_database WHERE datname=$2)`, roles, database).Scan(&exists); err != nil || exists {
		t.Fatal("reader fixture must have exclusive ownership")
	}
	passwords := map[string]string{}
	for _, role := range roles {
		password := rand.Text()
		var statement string
		if err := admin.QueryRowContext(t.Context(), `SELECT format('CREATE ROLE %I LOGIN NOINHERIT NOBYPASSRLS NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD %L',$1::text,$2::text)`, role, password).Scan(&statement); err != nil {
			t.Fatal("fixture role statement")
		}
		if _, err := admin.ExecContext(t.Context(), statement); err != nil {
			t.Fatal("create owned fixture role")
		}
		t.Cleanup(func() {
			if _, err := admin.Exec("DROP ROLE " + pgx.Identifier{role}.Sanitize()); err != nil {
				t.Error("drop owned fixture role", err)
			}
		})
		passwords[role] = password
	}
	if _, err := admin.ExecContext(t.Context(), "CREATE DATABASE "+database+" OWNER "+owner+" TEMPLATE template0"); err != nil {
		t.Fatal("create owned trial database", err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec("DROP DATABASE " + database); err != nil {
			t.Error("drop owned trial database", err)
		}
	})
	open := func(role string) *sql.DB {
		t.Helper()
		address := *dsn
		address.Path, address.User = "/"+database, url.UserPassword(role, passwords[role])
		db, err := sql.Open("pgx", address.String())
		if err != nil {
			t.Fatal("fixture role connection")
		}
		t.Cleanup(func() { db.Close() })
		db.SetMaxOpenConns(2)
		var current, session string
		if err := db.QueryRowContext(t.Context(), "SELECT current_user,session_user").Scan(&current, &session); err != nil || current != role || session != role {
			t.Fatal("fixture requires independent logins")
		}
		return db
	}
	db := open(owner)
	for _, ddl := range []string{
		enrollment.Schema, catalog.Schema, invitation.Schema, deviceprovisioning.ConfigurationSchema,
		enrollment.Roles, catalog.Roles, invitation.Roles, deviceprovisioning.ConfigurationRoles,
	} {
		if _, err := db.ExecContext(t.Context(), ddl); err != nil {
			t.Fatal("install base database", err)
		}
	}
	// Two control pools let the negative case rule out a pointer-only check.
	return db, open(publisher), open(control), open(control)
}

func readerPGUpgrade(t *testing.T, db *sql.DB, groups ...[]string) {
	t.Helper()
	tx, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal("open owner upgrade", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(t.Context(), `SELECT pg_advisory_xact_lock(hashtextextended('syn443/control-plane-upgrade/v1',0))`); err != nil {
		t.Fatal("lock owner upgrade", err)
	}
	for _, group := range groups {
		for _, ddl := range group {
			if _, err := tx.ExecContext(t.Context(), ddl); err != nil {
				t.Fatal("install explicit local trial definitions", err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal("commit owner upgrade", err)
	}
}

func readerPGKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("generate synthetic key", err)
	}
	return key
}

type readerPGVerifier struct{ calls int }

func (v *readerPGVerifier) Verify(context.Context, string, time.Time) (identity.Principal, error) {
	v.calls++
	return identity.Principal{}, identity.ErrInvalid
}

type readerPG struct {
	owner, otherControl *sql.DB
	cc                  deviceprovisioning.ConfigurationRuntimeConfig
	layers              *enrollment.Store
	in                  deviceprovisioning.LocalTrialOwnerInputs
	verifier            readerPGVerifier
	now                 time.Time
	clocks, heads       int
	roots               *x509.CertPool
	server              tls.Certificate
	peer, other         tls.ConnectionState
	pin                 [sha256.Size]byte
}

func (f *readerPG) clock(context.Context) (time.Time, error) {
	f.clocks++
	return f.now, nil
}

func newReaderPG(t *testing.T, complete bool) *readerPG {
	t.Helper()
	owner, publisher, control, otherControl := readerPGDatabase(t)
	if complete {
		readerPGUpgrade(t, owner, deviceprovisioning.LocalTrialAdmissionOwnerDefinitions(),
			deviceprovisioning.LocalTrialConfigBootstrapFenceOwnerDefinitions(), deviceprovisioning.LocalTrialProjectionOwnerDefinitions(),
			deviceprovisioning.LocalTrialPolicyStoreOwnerDefinitions(), deviceprovisioning.LocalTrialPolicyClockOwnerDefinitions())
	}
	f := &readerPG{owner: owner, otherControl: otherControl, now: time.Unix(1_800_000_000, 0).UTC(), roots: x509.NewCertPool()}
	// Verify synthetic peer chains in memory. An independently issued, valid
	// client must still miss the pinned Enrollment key. No listener is opened.
	caKey := readerPGKey(t)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic trial CA"},
		NotBefore: f.now.Add(-time.Hour), NotAfter: f.now.Add(time.Hour), BasicConstraintsValid: true,
		IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	issue := func(template *x509.Certificate, key *ecdsa.PrivateKey) tls.Certificate {
		t.Helper()
		raw, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal("issue synthetic certificate", err)
		}
		leaf, err := x509.ParseCertificate(raw)
		if err != nil {
			t.Fatal("parse synthetic certificate", err)
		}
		return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: key, Leaf: leaf}
	}
	ca = issue(ca, caKey).Leaf
	f.roots.AddCert(ca)
	leaf := func(serial int64, usage x509.ExtKeyUsage) tls.Certificate {
		return issue(&x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "synthetic trial peer"},
			DNSNames: []string{"trial.example.invalid"}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}, readerPGKey(t))
	}
	peer := func(serial int64) tls.ConnectionState {
		t.Helper()
		cert := leaf(serial, x509.ExtKeyUsageClientAuth).Leaf
		chains, err := cert.Verify(x509.VerifyOptions{Roots: f.roots, CurrentTime: f.now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
		if err != nil {
			t.Fatal("verify synthetic peer", err)
		}
		return tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: chains}
	}
	f.server, f.peer, f.other = leaf(2, x509.ExtKeyUsageServerAuth), peer(3), peer(4)
	f.pin = sha256.Sum256(f.peer.PeerCertificates[0].RawSubjectPublicKeyInfo)
	baseline, err := deviceprovisioning.NewLocalTrialBaselineClient("https://trial.example.invalid", f.roots,
		leaf(5, x509.ExtKeyUsageClientAuth), sha256.Sum256(leaf(6, x509.ExtKeyUsageServerAuth).Leaf.RawSubjectPublicKeyInfo))
	if err != nil {
		t.Fatal("install synthetic baseline verifier", err)
	}
	admission, err := bootstrap.Public(&readerPGKey(t).PublicKey)
	if err != nil {
		t.Fatal("encode synthetic admission root")
	}
	f.cc = deviceprovisioning.ConfigurationRuntimeConfig{
		ConfigurationRequestVersion: 2, ControlOrigin: "https://control.example.invalid", Issuer: "https://identity.example.invalid/realms/control",
		Audience: identity.ControlAudience, ClientIDs: []string{"syn443-control-web"}, AssuranceACR: "urn:syn443:loa:2",
		LayerEncryptionKey:  base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{41}, 32)),
		SourceEncryptionKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{42}, 32)),
		Roots:               map[string]string{"joined-admission": admission},
	}
	f.layers, err = f.cc.LayerStore(t.Context(), control, false)
	if err != nil {
		t.Fatal("open restricted control pool", err)
	}
	store, err := f.cc.LayerStore(t.Context(), publisher, true)
	if err != nil {
		t.Fatal("open restricted publisher pool", err)
	}
	sources, err := f.cc.SourceStore(t.Context(), publisher)
	if err != nil {
		t.Fatal("open publisher catalog reader", err)
	}
	roots, err := f.cc.PublicRoots()
	if err != nil {
		t.Fatal("decode admission roots", err)
	}
	f.in = deviceprovisioning.LocalTrialOwnerInputs{
		Store: store, Sources: sources, Verifier: &f.verifier, Baseline: baseline,
		Epoch:  func(context.Context) (int64, error) { f.heads++; return 7, nil },
		Origin: f.cc.ControlOrigin, AssuranceACR: f.cc.AssuranceACR,
		Scope: deviceprovisioning.LocalTrialConfigScope{ServiceAuthority: identity.Hash([]byte("synthetic service")),
			ClockPolicyHash: identity.Hash([]byte(`{"reserveMs":60000,"trialMs":30000,"version":1}`)),
			ClockVersion:    1, TrialMs: 30000, ReserveMs: 60000},
		AdmissionRoots: roots,
		ConfigRoots:    map[string]*ecdsa.PublicKey{"joined-config": &readerPGKey(t).PublicKey},
		PolicyRoots:    map[string]*ecdsa.PublicKey{"joined-policy": &readerPGKey(t).PublicKey},
	}
	return f
}

func (f *readerPG) state(t *testing.T) string {
	t.Helper()
	var digest string
	err := f.owner.QueryRowContext(t.Context(), `SELECT encode(sha256(convert_to(jsonb_build_array(
 (SELECT nspacl::text FROM pg_namespace WHERE nspname='public'),
 (SELECT jsonb_agg(jsonb_build_array(oid,relowner,relacl::text) ORDER BY oid) FROM pg_class WHERE relnamespace='public'::regnamespace),
 (SELECT jsonb_agg(jsonb_build_array(oid,proowner,proacl::text) ORDER BY oid) FROM pg_proc WHERE pronamespace='public'::regnamespace),
 (SELECT jsonb_agg(jsonb_build_array(a.attrelid,a.attnum,a.attacl::text) ORDER BY a.attrelid,a.attnum)
   FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid WHERE c.relnamespace='public'::regnamespace AND a.attacl IS NOT NULL),
 (SELECT count(*) FROM catalog_acl),(SELECT count(*) FROM catalog_audit),(SELECT count(*) FROM catalog_proofs),
 (SELECT count(*) FROM managed_configuration_operations),(SELECT count(*) FROM managed_configuration_requests),
 (SELECT count(*) FROM identity_devices),(SELECT count(*) FROM identity_replays),
 (SELECT count(*) FROM managed_configuration_heads),(SELECT count(*) FROM managed_configuration_versions),
 (SELECT count(*) FROM identity_policy_activation),(SELECT is_called FROM catalog_audit_id_seq)
 )::text,'UTF8')),'hex')`).Scan(&digest)
	if err != nil || digest == "" {
		t.Fatal("read startup permissions and effects", err)
	}

	return digest
}

// With no admission installed, neither startup nor a request may allocate
// a CONFIG incarnation, sign, publish, or append business audit records.
func (f *readerPG) untouched(t *testing.T) {
	t.Helper()
	var empty bool
	err := f.owner.QueryRowContext(t.Context(), `SELECT NOT is_called
 AND NOT EXISTS(SELECT 1 FROM managed_local_trial_config_incarnations)
 AND NOT EXISTS(SELECT 1 FROM managed_local_trial_config_retentions)
 AND NOT EXISTS(SELECT 1 FROM managed_local_trial_config_approvals)
 AND NOT EXISTS(SELECT 1 FROM managed_local_trial_approval_projections)
 AND NOT EXISTS(SELECT 1 FROM managed_local_trial_policy_permits)
 AND NOT EXISTS(SELECT 1 FROM managed_local_trial_clocks)
 AND NOT EXISTS(SELECT 1 FROM managed_local_trial_expected_bootstraps)
 AND NOT EXISTS(SELECT 1 FROM managed_local_trial_bootstrap_witnesses)
 AND NOT EXISTS(SELECT 1 FROM managed_local_trial_witnesses)
 AND NOT EXISTS(SELECT 1 FROM managed_local_trial_admissions)
 AND NOT EXISTS(SELECT 1 FROM managed_local_trial_admission_proofs)
 AND NOT EXISTS(SELECT 1 FROM managed_configuration_heads)
 AND NOT EXISTS(SELECT 1 FROM managed_configuration_versions)
 AND NOT EXISTS(SELECT 1 FROM managed_configuration_requests)
 AND NOT EXISTS(SELECT 1 FROM managed_configuration_operations)
 AND NOT EXISTS(SELECT 1 FROM catalog_audit)
 FROM managed_local_trial_config_incarnation_sequence`).Scan(&empty)
	if err != nil || !empty || f.verifier.calls != 0 {
		t.Fatal("startup touched trial, publication or verification state", err)
	}
}

func (f *readerPG) start(t *testing.T, cc deviceprovisioning.ConfigurationRuntimeConfig, layers *enrollment.Store, in deviceprovisioning.LocalTrialOwnerInputs, accepted bool) *http.Server {
	t.Helper()
	before, clocks, heads := f.state(t), f.clocks, f.heads
	server, err := newReaderServer(t.Context(), cc, layers, in, f.clock, f.roots, f.server, f.pin)
	if f.clocks != clocks || f.verifier.calls != 0 || f.state(t) != before {
		t.Fatal("reader startup changed storage, permissions or consulted request authority")
	}
	if accepted {
		if err != nil || server == nil || server.Handler == nil || server.TLSConfig == nil || f.heads <= heads {
			t.Fatal("complete reader installation failed", err)
		}
	} else if err != enrollment.ErrDenied || server != nil {
		t.Fatal("incomplete reader installation returned a server")
	}
	return server
}

func TestLocalTrialReaderStartupRequiresBothRolesPostgres(t *testing.T) {
	f := newReaderPG(t, false)
	start := func(accepted bool) { t.Helper(); f.start(t, f.cc, f.layers, f.in, accepted) }
	start(false)
	readerPGUpgrade(t, f.owner, deviceprovisioning.LocalTrialAdmissionOwnerDefinitions(),
		deviceprovisioning.LocalTrialConfigBootstrapFenceOwnerDefinitions(), deviceprovisioning.LocalTrialProjectionOwnerDefinitions(),
		deviceprovisioning.LocalTrialPolicyStoreOwnerDefinitions())
	start(false)
	readerPGUpgrade(t, f.owner, deviceprovisioning.LocalTrialPolicyClockOwnerDefinitions())
	start(true)
	for _, grant := range []struct{ privilege, role string }{
		{"EXECUTE ON FUNCTION public.managed_local_trial_admission_fence(text,text,bigint,bigint)", "syn443_control_api"},
		{"SELECT ON public.catalog_audit", "syn443_control_api"},
		{"EXECUTE ON FUNCTION public.managed_local_trial_admission_proof(text,bigint,bigint)", "syn443_identity_publisher"},
		{"EXECUTE ON FUNCTION public.managed_local_trial_policy_clock(text,bigint,bigint,text,text,bigint)", "syn443_identity_publisher"},
		{"EXECUTE ON FUNCTION public.managed_local_trial_policy_permit(bytea,bigint,text,text)", "syn443_identity_publisher"},
	} {
		if _, err := f.owner.ExecContext(t.Context(), "REVOKE "+grant.privilege+" FROM "+grant.role); err != nil {
			t.Fatal("revoke isolated reader grant", err)
		}
		start(false)
		if _, err := f.owner.ExecContext(t.Context(), "GRANT "+grant.privilege+" TO "+grant.role); err != nil {
			t.Fatal("restore isolated reader grant", err)
		}
		start(true)
	}
	// The reader verifies an existing clock. It never needs permission to start one.
	if _, err := f.owner.ExecContext(t.Context(), `REVOKE EXECUTE ON FUNCTION public.managed_local_trial_clock_first(bytea,bytea,text,bigint,bigint) FROM syn443_identity_publisher`); err != nil {
		t.Fatal("restrict publisher to existing clocks", err)
	}
	start(true)
	f.untouched(t)
}

func TestLocalTrialReaderStartupRejectsReboundInstallationPostgres(t *testing.T) {
	f := newReaderPG(t, true)
	f.start(t, f.cc, f.layers, f.in, true)
	f.start(t, f.cc, f.in.Store, f.in, false)
	// A second connection to the same control role must not impersonate a
	// publisher, even with separate, initialized stores and the correct keys.
	second, err := f.cc.LayerStore(t.Context(), f.otherControl, false)
	if err != nil {
		t.Fatal("second restricted control pool", err)
	}
	wrongSources, err := catalog.NewStore(f.otherControl, bytes.Repeat([]byte{42}, 32))
	if err != nil {
		t.Fatal("initialize mismatched source reader", err)
	}
	in := f.in
	in.Sources = wrongSources
	f.start(t, f.cc, f.layers, in, false)
	in.Store = second
	f.start(t, f.cc, f.layers, in, false)
	cc := f.cc
	cc.ConfigurationRequestVersion = 1
	f.start(t, cc, f.layers, f.in, false)
	cc = f.cc
	cc.ControlOrigin = "https://other.example.invalid"
	f.start(t, cc, f.layers, f.in, false)
	cc = f.cc
	cc.AssuranceACR = "urn:syn443:loa:3"
	f.start(t, cc, f.layers, f.in, false)

	// Same key ID with a different key, same key with a different ID and an
	// additional trusted root are all changes of the declared admission set.
	original := f.in.AdmissionRoots["joined-admission"]
	foreign := &readerPGKey(t).PublicKey
	for _, roots := range []map[string]*ecdsa.PublicKey{
		{"joined-admission": foreign},
		{"other-admission": original},
		{"joined-admission": original, "other-admission": foreign},
	} {
		in = f.in
		in.AdmissionRoots = roots
		f.start(t, f.cc, f.layers, in, false)
	}
	in = f.in
	in.ConfigRoots = map[string]*ecdsa.PublicKey{"joined-config": original}
	f.start(t, f.cc, f.layers, in, false)
	in = f.in
	in.PolicyRoots = map[string]*ecdsa.PublicKey{"joined-policy": f.in.ConfigRoots["joined-config"]}
	f.start(t, f.cc, f.layers, in, false)
	in = f.in
	in.Scope.AdmissionID = identity.Hash([]byte("forbidden preselection"))
	f.start(t, f.cc, f.layers, in, false)
	in = f.in
	in.Epoch = func(context.Context) (int64, error) { return 0, enrollment.ErrUnavailable }
	f.start(t, f.cc, f.layers, in, false)
	in = f.in
	in.Baseline = nil
	f.start(t, f.cc, f.layers, in, false)
	in = f.in
	in.Verifier = nil
	f.start(t, f.cc, f.layers, in, false)
	f.start(t, f.cc, f.layers, f.in, true)
	f.untouched(t)
}

func TestLocalTrialReaderStartupServesOnlyPrivateReadsPostgres(t *testing.T) {
	f := newReaderPG(t, true)
	before := f.state(t)
	s := f.start(t, f.cc, f.layers, f.in, true)
	f.untouched(t)
	c := s.TLSConfig
	if c.MinVersion != tls.VersionTLS13 || c.ClientAuth != tls.RequireAndVerifyClientCert || c.ClientCAs == nil ||
		c.VerifyConnection == nil || !c.SessionTicketsDisabled || len(c.Certificates) != 1 || len(c.Certificates[0].Certificate) == 0 ||
		!bytes.Equal(c.Certificates[0].Certificate[0], f.server.Certificate[0]) {
		t.Fatal("reader listener did not require a separate mTLS identity")
	}
	const path = "/internal/local-trial/v1/read"
	call := func(method, path, body string, peer *tls.ConnectionState, want int) {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.TLS = peer
		rec := httptest.NewRecorder()
		s.Handler.ServeHTTP(rec, req)
		if rec.Code != want || rec.Body.Len() != 0 || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("unexpected restricted reader response: got %d, want %d", rec.Code, want)
		}
	}
	clocks, heads := f.clocks, f.heads
	unverified, old := f.peer, f.peer
	unverified.VerifiedChains = nil
	old.Version = tls.VersionTLS12
	for _, peer := range []*tls.ConnectionState{nil, &unverified, &old, &f.other} {
		call(http.MethodPost, path, "{}", peer, http.StatusNotFound)
	}
	for _, other := range []string{path + "?retry=1", "/internal/local-trial/v1/prepare-config", "/internal/local-trial/v1/prepare-policy",
		"/v1/device/local-trial/review", "/v1/device/local-trial/delivery", "/v1/control/action"} {
		call(http.MethodPost, other, "{}", &f.peer, http.StatusNotFound)
	}
	call(http.MethodGet, path, "{}", &f.peer, http.StatusNotFound)
	call(http.MethodPost, path, "{}", &f.peer, http.StatusBadRequest)
	if f.clocks != clocks || f.heads != heads {
		t.Fatal("rejected input reached the trusted clock or route lookup")
	}
	// A canonical, in-scope read reaches the real control locator exactly
	// once. There is deliberately no admission, and no fallback to issuance.
	digest := func(s string) string { return identity.Hash([]byte(s)) }
	body := fmt.Sprintf(`{"version":1,"witness":"%s","trial":"%s","target":"%s","owner":"%s","thumbprint":"%s","grant":"%s","service":"%s","envelope":"%s","content":"%s","intent":"%s","epoch":7,"session":0,"revision":1,"activation":2,"untilMs":%d}`,
		digest("witness"), digest("trial"), digest("target"), digest("owner"), digest("thumbprint"), digest("grant"),
		f.in.Scope.ServiceAuthority, digest("envelope"), strings.Repeat("c", 64), digest("intent"), f.now.Add(8*time.Second).UnixMilli())
	call(http.MethodPost, path, body, &f.peer, http.StatusServiceUnavailable)
	if f.clocks != clocks+1 || f.heads != heads+1 || f.state(t) != before {
		t.Fatal("missing admission changed state or did not reach exactly one lookup")
	}
	f.untouched(t)
}
