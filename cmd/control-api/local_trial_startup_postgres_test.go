//go:build postgres

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/bootstrap"
	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
)

type controlTrialPGStage struct{ calls int }

func (s *controlTrialPGStage) PrepareLocalTrial(context.Context, deviceprovisioning.LocalTrialPreparation, time.Time) error {
	s.calls++
	return enrollment.ErrDenied
}

type controlTrialPGVerifier struct {
	principal identity.Principal
	calls     int
}

func (v *controlTrialPGVerifier) Verify(_ context.Context, token string, _ time.Time) (identity.Principal, error) {
	v.calls++
	if token != identity.Hash([]byte(v.principal.Thumbprint)) {
		return identity.Principal{}, identity.ErrInvalid
	}
	return v.principal, nil
}

type controlTrialPG struct {
	owner, device  *sql.DB
	layers         *enrollment.Store
	settings       catalog.RuntimeConfig
	cc             deviceprovisioning.ConfigurationRuntimeConfig
	trial          controlTrialStartup
	config, policy controlTrialPGStage
	verifier       controlTrialPGVerifier
	operator       *ecdsa.PrivateKey
	now            time.Time
	reads          int
	upgraded       bool
}

func newControlTrialPG(t *testing.T) *controlTrialPG {
	t.Helper()
	owner, db, device := newArchiveControlStartupDatabase(t)
	key := func() *ecdsa.PrivateKey {
		t.Helper()
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal("synthetic startup key", err)
		}
		return k
	}
	public, err := bootstrap.Public(&key().PublicKey)
	if err != nil {
		t.Fatal("synthetic public root", err)
	}
	c := catalog.RuntimeConfig{Origin: "https://control.example.invalid", Issuer: "https://identity.example.invalid/realms/control",
		Audience: identity.ControlAudience, ClientIDs: []string{"syn443-control-web"}, AssuranceACR: "urn:syn443:loa:2",
		EncryptionKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{41}, 32))}
	cc := deviceprovisioning.ConfigurationRuntimeConfig{ControlOrigin: c.Origin, Issuer: c.Issuer, Audience: c.Audience,
		ClientIDs: c.ClientIDs, AssuranceACR: c.AssuranceACR, SourceEncryptionKey: c.EncryptionKey,
		LayerEncryptionKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{42}, 32)),
		Roots:              map[string]string{"fixture-root": public}, ConfigurationRequestVersion: 2}
	layers, err := cc.LayerStore(t.Context(), db, false)
	if err != nil {
		t.Fatal("open restricted configuration store", err)
	}
	f := &controlTrialPG{owner: owner, device: device, layers: layers, settings: c, cc: cc, operator: key(), now: time.Unix(1_800_000_000, 0).UTC()}
	thumb, err := identity.PublicJWK(&f.operator.PublicKey).Thumbprint()
	if err != nil {
		t.Fatal("synthetic operator thumbprint", err)
	}
	f.verifier.principal = identity.Principal{Issuer: c.Issuer, Subject: "synthetic-admin", Thumbprint: thumb,
		Expires: f.now.Unix() + 300, Scope: "syn443.control"}
	f.trial = controlTrialStartup{origin: c.Origin, issuer: c.Issuer, config: &f.config, policy: &f.policy,
		head: func(context.Context) (int64, error) { f.reads++; return 7, nil }}
	return f
}

// Install only the existing admission definitions, before attaching any trial owner.
func (f *controlTrialPG) upgrade(t *testing.T) {
	t.Helper()
	tx, err := f.owner.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal("open admission upgrade", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(t.Context(), `SELECT pg_advisory_xact_lock(hashtextextended('syn443/control-plane-upgrade/v1',0))`); err != nil {
		t.Fatal("lock admission upgrade", err)
	}
	for _, def := range deviceprovisioning.LocalTrialAdmissionOwnerDefinitions() {
		if _, err := tx.ExecContext(t.Context(), def); err != nil {
			t.Fatal("apply explicit admission definitions", err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal("commit admission upgrade", err)
	}
	f.upgraded = true
}

// Snapshot grants and business effects without reading any row contents.
func (f *controlTrialPG) state(t *testing.T) string {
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
 (SELECT count(*) FROM identity_devices),(SELECT count(*) FROM identity_replays)
 )::text,'UTF8')),'hex')`).Scan(&digest)
	if err != nil || digest == "" {
		t.Fatal("read startup permissions and effects", err)
	}
	if f.upgraded {
		var empty bool
		err = f.owner.QueryRowContext(t.Context(), `SELECT NOT EXISTS(SELECT 1 FROM managed_local_trial_config_incarnations)
 AND NOT EXISTS(SELECT 1 FROM managed_local_trial_config_retentions)
 AND NOT EXISTS(SELECT 1 FROM managed_local_trial_config_approvals)
 AND NOT EXISTS(SELECT 1 FROM managed_local_trial_expected_bootstraps)
 AND NOT EXISTS(SELECT 1 FROM managed_local_trial_bootstrap_witnesses)
 AND NOT EXISTS(SELECT 1 FROM managed_local_trial_witnesses)
 AND NOT EXISTS(SELECT 1 FROM managed_local_trial_admissions)
 AND NOT EXISTS(SELECT 1 FROM managed_local_trial_admission_proofs)
 AND NOT EXISTS(SELECT 1 FROM managed_local_trial_clocks)`).Scan(&empty)
		if err != nil || !empty {
			t.Fatal("startup or protocol read created trial authority", err)
		}
	}
	return digest
}

func (f *controlTrialPG) start(t *testing.T, layers *enrollment.Store, opt *controlTrialStartup, accepted bool) *deviceprovisioning.ConfigurationControl {
	t.Helper()
	before, calls, reads := f.state(t), f.verifier.calls, f.reads
	providers := catalog.VerifierGroup{&f.verifier}
	service, err := newConfigurationWithLocalTrial(t.Context(), layers, providers, f.settings, f.cc, opt)
	if f.state(t) != before || f.verifier.calls != calls || f.config.calls != 0 || f.policy.calls != 0 {
		t.Fatal("startup changed permissions or state, verified an operator or invoked an owner")
	}
	if !accepted {
		if service != nil || !errors.Is(err, identity.ErrInvalid) {
			t.Fatal("failed startup exposed a partial control or unexpected error")
		}
		return nil
	}
	if err != nil || service == nil || service.Store != layers || service.Origin != f.settings.Origin ||
		service.AssuranceACR != f.settings.AssuranceACR || service.ConfigurationRequestVersion != f.cc.ConfigurationRequestVersion ||
		(service.LocalTrialAdmission != nil) != (opt != nil) {
		t.Fatal("unexpected configuration owner", err)
	}
	group, ok := service.Verifier.(catalog.VerifierGroup)
	if !ok || len(group) != 1 || group[0] != &f.verifier {
		t.Fatal("startup replaced the pinned control verifier")
	}
	if opt == nil && f.reads != reads || opt != nil && f.reads != reads+2 {
		t.Fatal("admission and preflight must independently verify the epoch only on opt-in")
	}
	return service
}

// Use the public dispatch path and a fresh proof for this exact body. The
// discovery surface is independent of permission to request an admission.
func (f *controlTrialPG) protocol(t *testing.T, service *deviceprovisioning.ConfigurationControl, request, enabled bool) {
	t.Helper()
	payload := json.RawMessage(`{}`)
	if request {
		payload = json.RawMessage(`{"includeLocalTrialPreflight":true}`)
	}
	want := `{"version":1,"configurationRequestVersion":2}`
	if enabled && request {
		want = `{"version":1,"configurationRequestVersion":2,"localTrialPreflight":{"version":1,"witnessVersion":2,"admissionVersion":1,"reviewVersion":1,"deliveryVersion":1,"targetKind":"ownDevice","mode":"checkOnly"}}`
	}
	f.expectProtocol(t, service, payload, want)
}

func (f *controlTrialPG) expectProtocol(t *testing.T, service *deviceprovisioning.ConfigurationControl, payload json.RawMessage, want string) {
	t.Helper()
	before, calls, reads := f.state(t), f.verifier.calls, f.reads
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal("synthetic discovery id", err)
	}
	raw, err := json.Marshal(invitation.Envelope{Version: 1, Action: "configuration.protocol.get", RequestID: identity.Hash(nonce[:]), Payload: payload})
	if err != nil {
		t.Fatal("serialize protocol request", err)
	}
	token := identity.Hash([]byte(f.verifier.principal.Thumbprint))
	encode := base64.RawURLEncoding.EncodeToString
	part := func(value any) string {
		t.Helper()
		b, err := json.Marshal(value)
		if err != nil {
			t.Fatal("serialize synthetic discovery proof", err)
		}
		return encode(b)
	}
	header := part(map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": identity.PublicJWK(&f.operator.PublicKey)})
	claims := part(identity.ProofClaims{Htm: "POST", Htu: f.settings.Origin + "/v1/control/action", Iat: f.now.Unix(),
		Jti: encode(nonce[:]), Ath: identity.Hash([]byte(token)), RequestHash: identity.Hash(raw)})
	input := header + "." + claims
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, f.operator, digest[:])
	if err != nil {
		t.Fatal("synthetic discovery signature", err)
	}
	var signature [64]byte
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	proof := input + "." + encode(signature[:])
	if _, err = service.Dispatch(t.Context(), token, proof, append(bytes.Clone(raw), ' '), f.now); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("protocol discovery accepted a different body")
	}
	result, err := service.Dispatch(t.Context(), token, proof, raw, f.now)
	declaration, ok := result.(deviceprovisioning.ConfigurationProtocol)
	wire, marshalErr := json.Marshal(declaration)
	if err != nil || !ok || marshalErr != nil || string(wire) != want || f.verifier.calls <= calls {
		t.Fatal("unexpected authenticated protocol declaration", err)
	}
	if f.state(t) != before || f.reads != reads || f.config.calls != 0 || f.policy.calls != 0 {
		t.Fatal("discovery changed permissions or state or invoked an owner")
	}
}

func TestControlLocalTrialStartupRequiresExplicitUpgradePostgres(t *testing.T) {
	f := newControlTrialPG(t)
	f.protocol(t, f.start(t, f.layers, nil, true), true, false)
	f.start(t, f.layers, &f.trial, false)
	var absent bool
	if err := f.owner.QueryRowContext(t.Context(), `SELECT to_regclass('public.managed_local_trial_admissions') IS NULL
 AND to_regclass('public.managed_local_trial_witnesses') IS NULL`).Scan(&absent); err != nil || !absent || f.reads != 0 {
		t.Fatal("startup installed the trial schema or consulted the head before checking the schema", err)
	}
	f.upgrade(t)
	for _, db := range []*sql.DB{f.owner, f.device} {
		wrong, err := enrollment.NewStore(db, bytes.Repeat([]byte{42}, 32))
		if err != nil {
			t.Fatal("open wrong-role store", err)
		}
		f.start(t, wrong, &f.trial, false)
	}
	f.start(t, f.layers, &f.trial, true)
	// Remove one required capability only in this disposable database. A
	// restart may not repair it or affect ordinary v2 configuration access.
	if _, err := f.owner.ExecContext(t.Context(), `REVOKE EXECUTE ON FUNCTION public.managed_local_trial_admission_record_custodied(bytea,bigint,bytea) FROM syn443_control_api`); err != nil {
		t.Fatal("withdraw fixture admission capability", err)
	}
	f.start(t, f.layers, &f.trial, false)
	f.protocol(t, f.start(t, f.layers, nil, true), true, false)
}

func TestControlLocalTrialStartupAdvertisesOnlyInstalledPairPostgres(t *testing.T) {
	f := newControlTrialPG(t)
	f.upgrade(t)
	disabled := f.start(t, f.layers, nil, true)
	active := f.start(t, f.layers, &f.trial, true)
	f.protocol(t, disabled, true, false)
	f.protocol(t, active, false, true)
	f.protocol(t, active, true, true)
	if !errors.Is(active.InstallLocalTrialPreparation(&controlTrialPGStage{}, &controlTrialPGStage{}), enrollment.ErrDenied) {
		t.Fatal("startup omitted preparation or allowed owner replacement")
	}
	f.protocol(t, active, true, true)
	f.protocol(t, disabled, true, false)
}

func TestControlLocalTrialStartupRejectsPartialInstallationPostgres(t *testing.T) {
	f := newControlTrialPG(t)
	f.upgrade(t)
	for _, change := range []string{"origin", "issuer", "version", "policy", "roots", "http", "loopback"} {
		t.Run(change, func(t *testing.T) {
			c, cc, trial := f.settings, f.cc, f.trial
			defer func() { f.settings, f.cc = c, cc }()
			switch change {
			case "origin":
				trial.origin = "https://other.example.invalid"
			case "issuer":
				trial.issuer += "/other"
			case "version":
				f.cc.ConfigurationRequestVersion = 1
			case "policy":
				f.cc.AssuranceACR = "other"
			case "roots":
				f.cc.Roots = map[string]string{"fixture-root": "invalid"}
			case "http":
				f.settings.FixtureHTTP = true
			case "loopback":
				f.settings.FixtureLoopback = true
			}
			f.start(t, f.layers, &trial, false)
			if f.reads != 0 {
				t.Fatal("invalid configuration reached admission")
			}
		})
	}
	// Admission succeeds. Preflight loses the independent head before
	// declaring support, so no partly initialized control may escape.
	lost := f.trial
	lost.head = func(context.Context) (int64, error) {
		f.reads++
		if f.reads == 1 {
			return 7, nil
		}
		return 0, identity.ErrInvalid
	}
	f.start(t, f.layers, &lost, false)
	if f.reads != 2 {
		t.Fatal("did not exercise preflight failure after admission")
	}
	// A typed nil passes the outer interface check and fails at the last
	// installation step, after successful admission and preflight.
	partial := f.trial
	partial.policy = (*controlTrialPGStage)(nil)
	f.start(t, f.layers, &partial, false)
	if f.reads != 4 {
		t.Fatal("did not reach preparation installation")
	}
	f.protocol(t, f.start(t, f.layers, nil, true), true, false)
	f.protocol(t, f.start(t, f.layers, &f.trial, true), true, true)
}

func TestControlLocalTrialStartupAdvertisesLaunchOnlyAfterOptInPostgres(t *testing.T) {
	f := newControlTrialPG(t)
	f.upgrade(t)
	payload := json.RawMessage(`{"includeLocalTrialLaunch":true}`)
	const base = `{"version":1,"configurationRequestVersion":2}`
	const launch = `{"version":1,"configurationRequestVersion":2,"localTrialLaunch":{"version":1,"witnessVersion":2,"admissionVersion":1,"reviewVersion":1,"deliveryVersion":1,"targetKind":"ownDevice","mode":"confirmAfterReview"}}`
	disabled := f.start(t, f.layers, nil, true)
	legacy := f.start(t, f.layers, &f.trial, true)
	f.expectProtocol(t, disabled, payload, base)
	f.expectProtocol(t, legacy, payload, base)
	f.protocol(t, legacy, true, true)

	files := newControlStartupFixture(t, nil)
	files.fields["apiOrigin"], files.fields["issuer"] = f.settings.Origin, f.settings.Issuer
	files.fields["enableLocalTrialLaunch"] = true
	files.save(t)
	trial, err := loadControlTrial(t.Context(), files.path, files.configurationPath, f.settings, enrollment.PrivateFile, files.now)
	if err != nil || trial == nil || !trial.launch {
		t.Fatal("explicit launch configuration rejected")
	}
	// Keep the real file-backed epoch, and account for every owner call without
	// using a live preparation endpoint.
	head := trial.head
	trial.head = func(ctx context.Context) (int64, error) { f.reads++; return head(ctx) }
	trial.config, trial.policy = &f.config, &f.policy
	partial := *trial
	partial.policy = (*controlTrialPGStage)(nil)
	f.start(t, f.layers, &partial, false)
	active := f.start(t, f.layers, trial, true)
	f.protocol(t, active, false, true)
	f.protocol(t, active, true, true)
	f.expectProtocol(t, active, payload, launch)
	f.expectProtocol(t, legacy, payload, base)
	f.expectProtocol(t, disabled, payload, base)
}
