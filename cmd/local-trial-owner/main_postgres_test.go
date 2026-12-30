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
	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
)

// This suite owns its database and login roles only while the disposable
// Actions cluster is still empty. Never reuse a pre-existing role or grant.
func ownerPGDatabase(t *testing.T) (*sql.DB, *sql.DB, *sql.DB) {
	t.Helper()
	const database = "syn443_trial_owner_startup_ci"
	const owner = "syn443_trial_owner_ci"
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
		t.Fatal("trial owner fixture must have exclusive ownership")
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
		if _, err := admin.Exec("DROP DATABASE " + database + " WITH (FORCE)"); err != nil {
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
	return db, open(publisher), open(control)
}

func ownerPGUpgrade(t *testing.T, db *sql.DB, groups ...[]string) {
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

func ownerPGKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("generate synthetic key", err)
	}
	return key
}

type ownerPGVerifier struct{ calls int }

func (v *ownerPGVerifier) Verify(context.Context, string, time.Time) (identity.Principal, error) {
	v.calls++
	return identity.Principal{}, identity.ErrInvalid
}

type ownerPG struct {
	owner, control *sql.DB
	in             deviceprovisioning.LocalTrialOwnerInputs
	config, policy *ecdsa.PrivateKey
	verifier       ownerPGVerifier
	now            time.Time
	clocks, heads  int
	roots          *x509.CertPool
	server         tls.Certificate
	peer, other    tls.ConnectionState
	pin            [sha256.Size]byte
}

func (f *ownerPG) clock(context.Context) (time.Time, error) {
	f.clocks++
	return f.now, nil
}

func newOwnerPG(t *testing.T, complete bool) *ownerPG {
	t.Helper()
	owner, publisher, control := ownerPGDatabase(t)
	if complete {
		ownerPGUpgrade(t, owner, deviceprovisioning.LocalTrialAdmissionOwnerDefinitions(),
			deviceprovisioning.LocalTrialProjectionOwnerDefinitions(), deviceprovisioning.LocalTrialConfigBootstrapFenceOwnerDefinitions(),
			deviceprovisioning.LocalTrialPolicyStoreOwnerDefinitions(), deviceprovisioning.LocalTrialPolicyClockOwnerDefinitions())
	}
	f := &ownerPG{owner: owner, control: control, config: ownerPGKey(t), policy: ownerPGKey(t),
		now: time.Unix(1_800_000_000, 0).UTC(), roots: x509.NewCertPool()}
	// Verify synthetic peer chains in memory. An independently issued, valid
	// client must still miss the pinned control key. No listener is opened.
	caKey := ownerPGKey(t)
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
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}, ownerPGKey(t))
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
	store, err := enrollment.NewStore(publisher, bytes.Repeat([]byte{41}, 32))
	if err != nil {
		t.Fatal("create publisher store", err)
	}
	sources, err := catalog.NewStore(publisher, bytes.Repeat([]byte{42}, 32))
	if err != nil {
		t.Fatal("create publisher source reader", err)
	}
	f.in = deviceprovisioning.LocalTrialOwnerInputs{
		Store: store, Sources: sources, Verifier: &f.verifier, Baseline: baseline,
		Epoch: func(context.Context) (int64, error) {
			f.heads++
			return 7, nil
		},
		Origin: "https://control.example.invalid", AssuranceACR: "urn:syn443:loa:2",
		Scope: deviceprovisioning.LocalTrialConfigScope{ServiceAuthority: identity.Hash([]byte("synthetic service")),
			ClockPolicyHash: identity.Hash([]byte(`{"reserveMs":30000,"trialMs":60000,"version":1}`)),
			ClockVersion:    1, TrialMs: 60000, ReserveMs: 30000},
		AdmissionRoots: map[string]*ecdsa.PublicKey{"joined-admission": &ownerPGKey(t).PublicKey},
		ConfigRoots:    map[string]*ecdsa.PublicKey{"joined-config": &f.config.PublicKey},
		PolicyRoots:    map[string]*ecdsa.PublicKey{"joined-policy": &f.policy.PublicKey},
	}
	return f
}

// With no admission installed, neither startup nor a request may allocate
// a CONFIG incarnation, sign, publish, or append business audit records.
func (f *ownerPG) untouched(t *testing.T) {
	t.Helper()
	var empty bool
	err := f.owner.QueryRowContext(t.Context(), `SELECT NOT is_called
 AND NOT EXISTS(SELECT 1 FROM managed_local_trial_config_incarnations)
 AND NOT EXISTS(SELECT 1 FROM managed_local_trial_config_retentions)
 AND NOT EXISTS(SELECT 1 FROM managed_local_trial_config_approvals)
 AND NOT EXISTS(SELECT 1 FROM managed_local_trial_approval_projections)
 AND NOT EXISTS(SELECT 1 FROM managed_local_trial_policy_permits)
 AND NOT EXISTS(SELECT 1 FROM managed_local_trial_clocks)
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

func (f *ownerPG) start(t *testing.T, role string, accepted bool) *http.Server {
	t.Helper()
	key := f.config
	if role == "policy" {
		key = f.policy
	}
	before := f.clocks
	server, err := newOwnerServer(t.Context(), role, "joined-"+role, key, f.in, f.clock, f.roots, f.server, f.pin)
	if f.clocks != before {
		t.Fatal("startup attempted preparation")
	}
	if accepted {
		if err != nil || server == nil || server.Handler == nil || server.TLSConfig == nil {
			t.Fatal("explicit role startup failed", role, err)
		}
	} else if err != enrollment.ErrDenied || server != nil {
		t.Fatal("incomplete installation returned a listener", role)
	}
	return server
}

func TestLocalTrialOwnerStartupRequiresExplicitUpgradePostgres(t *testing.T) {
	f := newOwnerPG(t, false)
	f.start(t, "config", false)
	f.start(t, "policy", false)
	ownerPGUpgrade(t, f.owner, deviceprovisioning.LocalTrialAdmissionOwnerDefinitions(),
		deviceprovisioning.LocalTrialConfigBootstrapFenceOwnerDefinitions())
	f.start(t, "config", false) // no projection
	ownerPGUpgrade(t, f.owner, deviceprovisioning.LocalTrialProjectionOwnerDefinitions())
	f.start(t, "config", true) // CONFIG has no dependency on POLICY custody.
	f.start(t, "policy", false)
	ownerPGUpgrade(t, f.owner, deviceprovisioning.LocalTrialPolicyStoreOwnerDefinitions())
	f.start(t, "policy", false) // permit storage alone does not establish a clock
	ownerPGUpgrade(t, f.owner, deviceprovisioning.LocalTrialPolicyClockOwnerDefinitions())
	f.start(t, "policy", true)
	f.untouched(t)

	// Effective EXECUTE is insufficient when it comes from PUBLIC instead of
	// the owner's direct, non-delegable grant to the restricted publisher.
	for _, test := range []struct{ role, signature string }{
		{"config", "public.managed_local_trial_project(bytea,text,text,text,text,bigint,boolean,bigint)"},
		{"policy", "public.managed_local_trial_policy_clock(text,bigint,bigint,text,text,bigint)"},
	} {
		if _, err := f.owner.ExecContext(t.Context(), "REVOKE EXECUTE ON FUNCTION "+test.signature+" FROM syn443_identity_publisher; GRANT EXECUTE ON FUNCTION "+test.signature+" TO PUBLIC"); err != nil {
			t.Fatal("replace fixture grant", err)
		}
		var effective bool
		if err := f.in.Store.DB.QueryRowContext(t.Context(), `SELECT has_function_privilege(current_user,$1::text,'EXECUTE')`, test.signature).Scan(&effective); err != nil || !effective {
			t.Fatal("fixture lost effective execution privilege", err)
		}
		f.start(t, test.role, false)
		if _, err := f.owner.ExecContext(t.Context(), "REVOKE EXECUTE ON FUNCTION "+test.signature+" FROM PUBLIC; GRANT EXECUTE ON FUNCTION "+test.signature+" TO syn443_identity_publisher"); err != nil {
			t.Fatal("restore direct fixture grant", err)
		}
		f.start(t, test.role, true)
	}
	f.untouched(t)
}

func TestLocalTrialOwnerStartupBindsPrivateRolesPostgres(t *testing.T) {
	f := newOwnerPG(t, true)
	const base = "/internal/local-trial/v1/prepare-"
	for _, role := range []string{"config", "policy"} {
		s := f.start(t, role, true)
		f.untouched(t)
		c := s.TLSConfig
		if c.MinVersion != tls.VersionTLS13 || c.ClientAuth != tls.RequireAndVerifyClientCert || c.ClientCAs == nil ||
			c.VerifyConnection == nil || !c.SessionTicketsDisabled || len(c.Certificates) != 1 || len(c.Certificates[0].Certificate) == 0 ||
			!bytes.Equal(c.Certificates[0].Certificate[0], f.server.Certificate[0]) {
			t.Fatal("owner did not require the private TLS listener", role)
		}
		path, opposite := base+role, base+"policy"
		approval := ""
		if role == "policy" {
			opposite = base + "config"
			approval = identity.Hash([]byte("absent approval"))
		}
		call := func(method, path, body string, peer *tls.ConnectionState, want int) {
			t.Helper()
			req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.TLS = peer
			rec := httptest.NewRecorder()
			s.Handler.ServeHTTP(rec, req)
			if rec.Code != want || rec.Body.Len() != 0 || rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("unexpected %s listener response: got %d, want %d", role, rec.Code, want)
			}
		}
		before, heads := f.clocks, f.heads
		unverified, old := f.peer, f.peer
		unverified.VerifiedChains = nil
		old.Version = tls.VersionTLS12
		for _, peer := range []*tls.ConnectionState{nil, &unverified, &old, &f.other} {
			call(http.MethodPost, path, "{}", peer, http.StatusNotFound)
		}
		call(http.MethodGet, path, "{}", &f.peer, http.StatusNotFound)
		call(http.MethodPost, opposite, "{}", &f.peer, http.StatusNotFound)
		call(http.MethodPost, path+"?retry=1", "{}", &f.peer, http.StatusNotFound)
		call(http.MethodPost, "/v1/control/action", "{}", &f.peer, http.StatusNotFound)
		call(http.MethodPost, path, "{}", &f.peer, http.StatusBadRequest)
		if f.clocks != before || f.heads != heads {
			t.Fatal("unaccepted input reached the trusted clock or owner")
		}
		// A well-framed request must reach this role's real preparation stage,
		// but the empty database cannot authenticate the named admission.
		body := fmt.Sprintf(`{"version":1,"admissionId":"%s","epoch":7,"untilMs":%d,"approvalHash":"%s","permitHash":""}`,
			identity.Hash([]byte("absent admission")), f.now.UnixMilli()+8_000, approval)
		call(http.MethodPost, path, body, &f.peer, http.StatusServiceUnavailable)
		if f.clocks != before+1 || f.heads <= heads {
			t.Fatal("missing admission did not reach exactly one preparation attempt")
		}
		f.untouched(t)
	}
}

func TestLocalTrialOwnerStartupRejectsInvalidInputsPostgres(t *testing.T) {
	f := newOwnerPG(t, true)
	reject := func(role, kid string, key *ecdsa.PrivateKey, in deviceprovisioning.LocalTrialOwnerInputs) {
		t.Helper()
		if got, err := newOwnerServer(t.Context(), role, kid, key, in, f.clock, f.roots, f.server, f.pin); err != enrollment.ErrDenied || got != nil {
			t.Fatal("invalid owner installation returned a listener", role)
		}
	}
	for _, role := range []string{"", "CONFIG", "reader", "config,policy"} {
		reject(role, "joined-config", f.config, f.in)
		reject(role, "joined-policy", f.policy, f.in)
	}
	for _, role := range []string{"config", "policy"} {
		kid, key, other := "joined-"+role, f.config, f.policy
		if role == "policy" {
			key, other = other, key
		}
		reject(role, kid, nil, f.in)
		reject(role, kid, other, f.in)
		reject(role, "unknown-key", key, f.in)
		missing := f.in
		missing.Store = nil
		reject(role, kid, key, missing)
		unavailable := f.in
		unavailable.Epoch = func(context.Context) (int64, error) { return 7, enrollment.ErrUnavailable }
		reject(role, kid, key, unavailable)
		for _, db := range []*sql.DB{f.owner, f.control} {
			in := f.in
			store, sources := *in.Store, *in.Sources
			store.DB, sources.DB = db, db
			in.Store, in.Sources = &store, &sources
			reject(role, kid, key, in)
		}
		if got, err := newOwnerServer(t.Context(), role, kid, key, f.in, f.clock, f.roots, f.server, [sha256.Size]byte{}); err != enrollment.ErrDenied || got != nil {
			t.Fatal("missing peer pin returned a partial listener")
		}
		if got, err := newOwnerServer(t.Context(), role, kid, key, f.in, nil, f.roots, f.server, f.pin); err != enrollment.ErrDenied || got != nil {
			t.Fatal("missing clock returned a partial listener")
		}
		f.start(t, role, true)
	}
	f.untouched(t)
}
