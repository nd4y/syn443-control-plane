//go:build postgres

package enrollment

import (
	"context"
	"crypto/ecdsa"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

type statusPolicyFixture struct {
	f         *fixture
	key       *ecdsa.PrivateKey
	session   Session
	published policy.Payload
	report    ActivationReport
}

func newStatusPolicyFixture(t *testing.T, stage string) *statusPolicyFixture {
	t.Helper()
	f := newFixture(t, 1)
	k := key(t)
	session, _, _ := f.register(t, k)
	s := &statusPolicyFixture{f: f, key: k, session: session}
	if stage == "pending" {
		return s
	}
	if f.publisher().RunOnce(context.Background(), f.now) != nil {
		t.Fatal("synthetic signed policy publication")
	}
	response := f.call(t, k, "GET", "/v1/device/policy", session.AccessToken, session.Nonce, nil)
	expect(t, response, http.StatusOK)
	jkt, _ := identity.PublicJWK(&k.PublicKey).Thumbprint()
	var err error
	s.published, err = policy.VerifyBound(response.Body.String(), f.api.Roots, session.DeviceID, jkt, f.now)
	if err != nil {
		t.Fatal("synthetic trusted policy")
	}
	s.report = ActivationReport{Version: 1, PolicyRevision: s.published.Revision, EnvelopeHash: identity.Hash(response.Body.Bytes()),
		ActivationGeneration: 1, Outcome: stage, ActivePolicyRevision: s.published.Revision}
	if stage != "published" {
		expect(t, f.call(t, k, "POST", activationStatusPath, session.AccessToken, session.Nonce, activationBody(t, s.report)), http.StatusNoContent)
	}
	return s
}

func statusPolicyOnline() supportstatus.Snapshot {
	return supportstatus.Snapshot{Build: 1, Phase: "online", PolicyRevision: 1, EngineKnown: true, EngineActive: true, Network: "wifi"}
}

func (s *statusPolicyFixture) check(t *testing.T, snapshot supportstatus.Snapshot, roots map[string]*ecdsa.PublicKey, now time.Time,
	change func(*DeviceAuthority)) (int64, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	binding, err := s.f.store.Lookup(ctx, s.session.AccessToken, false)
	if err != nil {
		t.Fatal("synthetic current device binding")
	}
	raw := []byte("{}")
	proof, err := identity.VerifyProof(signed(t, s.key, "POST", s.f.origin+supportStatusResultPath,
		s.session.AccessToken, s.session.Nonce, raw, now), identity.ProofContext{Method: "POST", URI: s.f.origin + supportStatusResultPath,
		Token: s.session.AccessToken, Nonce: s.session.Nonce, BodyHash: identity.Hash(raw), Now: now})
	if err != nil {
		t.Fatal("synthetic actual DPoP signature/body verification")
	}
	value, err := s.f.store.WithDeviceSession(ctx, binding, s.session.AccessToken, proof, now,
		func(ctx context.Context, tx *sql.Tx, a DeviceAuthority) (DeviceResult, error) {
			var role string
			if tx.QueryRowContext(ctx, `SELECT current_user`).Scan(&role) != nil || role != "syn443_identity_api" {
				t.Fatal("policy validator escaped the existing restricted device role")
			}
			if change != nil {
				change(&a)
			}
			until, err := s.f.store.VerifySupportStatusPolicy(ctx, tx, a, snapshot, roots, now)
			return DeviceResult{Value: until, UntilMs: until}, err
		})
	if err != nil {
		return 0, err
	}
	until, ok := value.(int64)
	if !ok {
		t.Fatal("policy validator returned a nondeadline result")
	}
	return until, nil
}

func (s *statusPolicyFixture) activation(t *testing.T, change func(*ActivationReport), received int64) {
	t.Helper()
	r := s.report
	if change != nil {
		change(&r)
	}
	tx, err := fixtureOwner.Begin()
	if err != nil {
		t.Fatal("synthetic activation replacement transaction")
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`DELETE FROM identity_policy_activation WHERE device=$1`, s.session.DeviceID); err != nil {
		t.Fatal("synthetic previous activation removal")
	}
	if _, err = tx.Exec(`INSERT INTO identity_policy_activation(device,policy_revision,envelope_hash,activation_generation,outcome,active_policy_revision,received_at_ms)
	 VALUES($1,$2,$3,$4,$5,$6,$7)`, s.session.DeviceID, r.PolicyRevision, r.EnvelopeHash, r.ActivationGeneration, r.Outcome, r.ActivePolicyRevision, received); err != nil {
		t.Fatal("synthetic activation evidence replacement")
	}
	if tx.Commit() != nil {
		t.Fatal("synthetic activation replacement commit")
	}
}

func (s *statusPolicyFixture) publication(t *testing.T, p policy.Payload, signer *ecdsa.PrivateKey) {
	t.Helper()
	raw, _ := json.Marshal(p)
	envelope, err := policy.Sign(raw, "fixture-root", signer, p.TargetDevice, p.Revision, s.f.now)
	if err != nil {
		t.Fatal("synthetic adversarial signed publication")
	}
	encrypted := s.f.worker.Seal([]byte(envelope), "publication/v1/"+s.session.DeviceID+"/1")
	if _, err = fixturePublisher.Exec(`UPDATE identity_devices SET publication=$2,offline_until=$3 WHERE id=$1`, s.session.DeviceID, encrypted, p.OfflineUntilMs/1000); err != nil {
		t.Fatal("synthetic publication evidence replacement")
	}
	s.activation(t, func(r *ActivationReport) { r.EnvelopeHash = identity.Hash([]byte(envelope)) }, s.f.now.UnixMilli())
}

func statusPolicyVersions(t *testing.T, s *statusPolicyFixture) (string, string) {
	t.Helper()
	var device, report string
	if fixtureOwner.QueryRow(`SELECT d.xmin::text,r.xmin::text FROM identity_devices d JOIN identity_policy_activation r ON r.device=d.id WHERE d.id=$1`, s.session.DeviceID).Scan(&device, &report) != nil {
		t.Fatal("synthetic evidence row versions")
	}
	return device, report
}

func TestSupportStatusPolicyRequiresExactConfirmedPublicationWithoutWritingEvidence(t *testing.T) {
	for _, stage := range []string{"pending", "published", "committed", "degraded"} {
		t.Run(stage, func(t *testing.T) {
			s := newStatusPolicyFixture(t, stage)
			if stage == "pending" || stage == "published" {
				if until, err := s.check(t, statusPolicyOnline(), s.f.api.Roots, s.f.now, nil); !errors.Is(err, ErrDenied) || until != 0 {
					t.Fatal("unconfirmed publication became active-policy authority")
				}
				return
			}
			d, r := statusPolicyVersions(t, s)
			until, err := s.check(t, statusPolicyOnline(), s.f.api.Roots, s.f.now, nil)
			if err != nil || until != s.published.OfflineUntilMs/1000*1000 {
				t.Fatal("confirmed exact signed policy was not accepted under existing restricted rights")
			}
			afterD, afterR := statusPolicyVersions(t, s)
			if d != afterD || r != afterR {
				t.Fatal("read-only policy validation wrote publication or activation evidence")
			}
		})
	}
}

func TestSupportStatusPolicyRejectsForeignScopeAndUnconfirmedActivation(t *testing.T) {
	for _, kind := range []string{"owner", "device", "key", "grant", "inactive-authority", "revision", "activation-hash", "rollback", "old-revision", "future-report", "prepublication-report"} {
		t.Run(kind, func(t *testing.T) {
			s := newStatusPolicyFixture(t, "committed")
			var change func(*DeviceAuthority)
			snapshot := statusPolicyOnline()
			switch kind {
			case "owner":
				change = func(a *DeviceAuthority) { a.Binding.Owner = random() }
			case "device":
				change = func(a *DeviceAuthority) { a.Binding.Device = random() }
			case "key":
				change = func(a *DeviceAuthority) { a.Binding.Jkt = random() }
			case "grant":
				change = func(a *DeviceAuthority) { a.GrantHash = random() }
			case "inactive-authority":
				change = func(a *DeviceAuthority) { a.Binding.Active = false }
			case "revision":
				snapshot.PolicyRevision++
			case "activation-hash":
				s.activation(t, func(r *ActivationReport) { r.EnvelopeHash = random() }, s.f.now.UnixMilli())
			case "rollback":
				s.activation(t, func(r *ActivationReport) { r.Outcome = "rolled_back"; r.ActivePolicyRevision = 0 }, s.f.now.UnixMilli())
			case "old-revision":
				s.activation(t, func(r *ActivationReport) { r.PolicyRevision = 2; r.ActivePolicyRevision = 2 }, s.f.now.UnixMilli())
			case "future-report":
				s.activation(t, nil, s.f.now.Add(time.Hour).UnixMilli())
			case "prepublication-report":
				s.activation(t, nil, s.f.now.Add(-time.Millisecond).UnixMilli())
			}
			if until, err := s.check(t, snapshot, s.f.api.Roots, s.f.now, change); !errors.Is(err, ErrDenied) || until != 0 {
				t.Fatal("foreign, rolled-back or mismatched confirmation became active-policy scope")
			}
		})
	}
}

func TestSupportStatusPolicyVerifiesSignatureOperationAndPreciseLeaseBounds(t *testing.T) {
	for _, kind := range []string{"wrong-root", "wrong-signature", "foreign-key", "foreign-target", "signed-revision", "release", "expired", "db-shorter", "db-longer", "oversize", "bad-ciphertext", "fractional-expiry", "account-cap"} {
		t.Run(kind, func(t *testing.T) {
			s := newStatusPolicyFixture(t, "committed")
			p, signer, roots, at := s.published, s.f.key, s.f.api.Roots, s.f.now
			replace := true
			switch kind {
			case "wrong-root":
				roots = map[string]*ecdsa.PublicKey{"fixture-root": &key(t).PublicKey}
				replace = false
			case "wrong-signature":
				signer = key(t)
			case "foreign-key":
				p.KeyThumbprint = random()
			case "foreign-target":
				p.TargetDevice = random()
			case "signed-revision":
				p.Revision++
			case "release":
				p.Operation = "release"
			case "expired":
				p.OfflineUntilMs, p.RefreshAfterMs = s.f.now.Add(time.Second).UnixMilli(), s.f.now.Add(500*time.Millisecond).UnixMilli()
				at = time.UnixMilli(p.OfflineUntilMs)
			case "fractional-expiry":
				p.OfflineUntilMs += 999
			case "db-shorter", "db-longer", "oversize", "bad-ciphertext", "account-cap":
				replace = false
			}
			if replace {
				s.publication(t, p, signer)
			}
			switch kind {
			case "db-shorter", "db-longer":
				delta := int64(1)
				if kind == "db-shorter" {
					delta = -1
				}
				if _, err := fixturePublisher.Exec(`UPDATE identity_devices SET offline_until=offline_until+$2 WHERE id=$1`, s.session.DeviceID, delta); err != nil {
					t.Fatal("synthetic inconsistent stored lease")
				}
			case "oversize", "bad-ciphertext":
				blob := []byte("synthetic invalid ciphertext")
				if kind == "oversize" {
					blob = make([]byte, policy.MaxBundle+s.f.store.box.NonceSize()+s.f.store.box.Overhead()+1)
				}
				if _, err := fixturePublisher.Exec(`UPDATE identity_devices SET publication=$2 WHERE id=$1`, s.session.DeviceID, blob); err != nil {
					t.Fatal("synthetic bounded ciphertext rejection")
				}
			case "account-cap":
				if _, err := fixtureOwner.Exec(`UPDATE identity_accounts SET valid_until=$1`, s.f.now.Add(30*time.Second).Unix()); err != nil {
					t.Fatal("synthetic shorter current account")
				}
			}
			until, err := s.check(t, statusPolicyOnline(), roots, at, nil)
			if kind == "fractional-expiry" || kind == "account-cap" {
				want := p.OfflineUntilMs / 1000 * 1000
				if kind == "account-cap" {
					want = s.f.now.Add(30 * time.Second).UnixMilli()
				}
				if err != nil || until != want {
					t.Fatal("policy deadline exceeded precise database/account bounds")
				}
			} else if err == nil || until != 0 {
				t.Fatal("invalid signed publication or lease became active-policy authority")
			}
		})
	}
}

func TestSupportStatusPolicyLocksConfirmedEvidenceThroughTheCallerTransaction(t *testing.T) {
	s := newStatusPolicyFixture(t, "committed")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	binding, err := s.f.store.Lookup(ctx, s.session.AccessToken, false)
	if err != nil {
		t.Fatal("synthetic current binding")
	}
	proof := identity.Proof{Thumbprint: binding.Jkt, Claims: identity.ProofClaims{Jti: random(), Nonce: binding.Nonce}}
	held, release, checked := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	released := false
	defer func() {
		if !released {
			close(release)
		}
	}()
	go func() {
		_, err := s.f.store.WithDeviceSession(ctx, binding, s.session.AccessToken, proof, s.f.now,
			func(ctx context.Context, tx *sql.Tx, a DeviceAuthority) (DeviceResult, error) {
				until, err := s.f.store.VerifySupportStatusPolicy(ctx, tx, a, statusPolicyOnline(), s.f.api.Roots, s.f.now)
				if err != nil {
					return DeviceResult{}, err
				}
				close(held)
				select {
				case <-release:
					return DeviceResult{UntilMs: until}, nil
				case <-ctx.Done():
					return DeviceResult{}, ctx.Err()
				}
			})
		checked <- err
	}()
	select {
	case <-held:
	case err := <-checked:
		t.Fatal("same-transaction policy validation failed before lock observation", err)
	case <-ctx.Done():
		t.Fatal("same-transaction policy validation timed out")
	}
	deleted := make(chan error, 1)
	go func() {
		_, err := fixtureOwner.ExecContext(ctx, `DELETE FROM identity_policy_activation WHERE device=$1`, s.session.DeviceID)
		deleted <- err
	}()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting bool
		if fixtureOwner.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid<>pg_backend_pid()
		 AND state='active' AND wait_event_type='Lock' AND query LIKE 'DELETE FROM identity_policy_activation WHERE device=%')`).Scan(&waiting) != nil {
			t.Fatal("synthetic evidence lock observation")
		}
		if waiting {
			break
		}
		select {
		case err := <-deleted:
			t.Fatal("activation evidence deletion did not wait on the caller's transaction", err)
		case <-ctx.Done():
			t.Fatal("confirmed activation row lock was not observed")
		case <-ticker.C:
		}
	}
	close(release)
	released = true
	for _, result := range []<-chan error{checked, deleted} {
		select {
		case err := <-result:
			if err != nil {
				t.Fatal("caller commit did not release the verified activation evidence")
			}
		case <-ctx.Done():
			t.Fatal("caller transaction failed to release its evidence locks")
		}
	}
}

func TestSupportStatusPolicyInactiveAndUnknownSnapshotsNeedNoPublication(t *testing.T) {
	s := newStatusPolicyFixture(t, "pending")
	for _, snapshot := range []supportstatus.Snapshot{
		{Build: 1, Phase: "off", EngineKnown: true, Network: "none"},
		{Build: 1, Phase: "unknown", Network: "unknown"},
	} {
		if until, err := s.check(t, snapshot, nil, s.f.now, nil); err != nil || until != s.f.grant.Until*1000 {
			t.Fatal("declared inactive policy-less status required publication/activation evidence")
		}
	}
	invalid := statusPolicyOnline()
	invalid.EngineKnown = false
	if until, err := s.check(t, invalid, nil, s.f.now, nil); !errors.Is(err, identity.ErrInvalid) || until != 0 {
		t.Fatal("contradictory active status bypassed its closed model")
	}
}
