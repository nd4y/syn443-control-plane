//go:build postgres

package enrollment

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

type localTrialWitnessFixture struct {
	f       *fixture
	key     *ecdsa.PrivateKey
	session Session
	policy  policy.Payload
	input   localTrialDeviceWitnessInput
}

func newLocalTrialWitnessFixture(t *testing.T) localTrialWitnessFixture {
	t.Helper()
	f := newFixture(t, 1)
	k := key(t)
	session, _, _ := f.register(t, k)
	if err := f.publisher().RunOnce(context.Background(), f.now); err != nil {
		t.Fatal("fixture publication failed")
	}
	response := f.call(t, k, "GET", "/v1/device/policy", session.AccessToken, session.Nonce, nil)
	expect(t, response, http.StatusOK)
	binding, err := f.store.Lookup(context.Background(), session.AccessToken, false)
	if err != nil {
		t.Fatal("fixture device session missing")
	}
	published, err := policy.VerifyBound(response.Body.String(), f.api.Roots, session.DeviceID, binding.Jkt, f.now)
	if err != nil || published.SchemaVersion != 2 {
		t.Fatal("fixture v2 publication verification failed")
	}
	return localTrialWitnessFixture{f: f, key: k, session: session, policy: published, input: localTrialDeviceWitnessInput{
		SchemaVersion: 1, TrialID: identity.Hash([]byte("synthetic trial")), TargetDevice: session.DeviceID,
		AdminIntentHash: identity.Hash([]byte("synthetic admin intent")), BaselinePolicyRevision: published.Revision,
		BaselineEnvelopeHash: identity.Hash(response.Body.Bytes()), BaselineActivationGeneration: 11,
	}}
}

func (f localTrialWitnessFixture) acknowledge(t *testing.T) {
	t.Helper()
	report := ActivationReport{Version: 1, PolicyRevision: f.input.BaselinePolicyRevision,
		EnvelopeHash: f.input.BaselineEnvelopeHash, ActivationGeneration: f.input.BaselineActivationGeneration,
		Outcome: "committed", ActivePolicyRevision: f.input.BaselinePolicyRevision}
	expect(t, f.f.call(t, f.key, "POST", activationStatusPath, f.session.AccessToken, f.session.Nonce, activationBody(t, report)), http.StatusNoContent)
}

func localTrialWitnessBody(t *testing.T, input localTrialDeviceWitnessInput) []byte {
	t.Helper()
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal("fixture witness cannot be encoded")
	}
	return raw
}

func (f localTrialWitnessFixture) proof(t *testing.T, path string, signer *ecdsa.PrivateKey, raw []byte) string {
	t.Helper()
	return signed(t, signer, "POST", f.f.origin+path, f.session.AccessToken, f.session.Nonce, raw, f.f.now)
}

func (f localTrialWitnessFixture) capture(compact string, raw []byte) (localTrialDeviceWitness, error) {
	return f.f.store.captureLocalTrialDeviceWitness(context.Background(), f.f.origin, f.session.AccessToken, compact, raw, f.f.api.Roots, f.f.now)
}

func TestLocalTrialDeviceWitnessUsesCurrentAcknowledgedEnrollment(t *testing.T) {
	f := newLocalTrialWitnessFixture(t)
	f.acknowledge(t)
	raw := localTrialWitnessBody(t, f.input)
	expect(t, f.f.call(t, f.key, "POST", localTrialDeviceWitnessPath, f.session.AccessToken, f.session.Nonce, raw), http.StatusNotFound)
	proof := f.proof(t, localTrialDeviceWitnessPath, f.key, raw)
	got, err := f.capture(proof, raw)
	binding, bindErr := f.f.store.Lookup(context.Background(), f.session.AccessToken, false)
	if err != nil || bindErr != nil || got.input != f.input || got.bodyHash != identity.Hash(raw) ||
		got.owner != binding.Owner || got.keyThumbprint != binding.Jkt || got.session != binding.Session ||
		got.sessionGeneration != binding.Generation || !overlayDigest(got.grantHash) ||
		got.baselineContentHash != f.policy.ContentHash || got.baselineNotBeforeMs != f.policy.NotBeforeMs ||
		got.baselineOfflineUntilMs != f.policy.OfflineUntilMs || got.untilMs <= f.f.now.UnixMilli() ||
		got.untilMs > f.f.now.Add(3*time.Minute).UnixMilli() {
		t.Fatal("proof was not bound to the exact acknowledged device state")
	}
	if repeated, err := f.capture(proof, raw); err == nil || repeated != (localTrialDeviceWitness{}) {
		t.Fatal("replayed proof returned a witness")
	}
}

func TestLocalTrialDeviceWitnessRejectsForeignProofPurposeAndSubstitution(t *testing.T) {
	f := newLocalTrialWitnessFixture(t)
	f.acknowledge(t)
	raw := localTrialWitnessBody(t, f.input)
	changed := f.input
	changed.AdminIntentHash = identity.Hash([]byte("different synthetic intent"))
	foreign := f.input
	foreign.TargetDevice = "synthetic-foreign-device"
	foreignRaw := localTrialWitnessBody(t, foreign)
	originalProof := f.proof(t, localTrialDeviceWitnessPath, f.key, raw)
	for _, tc := range []struct {
		name, compact string
		raw           []byte
	}{
		{"ordinary-activation-purpose", f.proof(t, activationStatusPath, f.key, raw), raw},
		{"foreign-device-key", f.proof(t, localTrialDeviceWitnessPath, key(t), raw), raw},
		{"body-substitution", originalProof, localTrialWitnessBody(t, changed)},
		{"foreign-target", f.proof(t, localTrialDeviceWitnessPath, f.key, foreignRaw), foreignRaw},
		{"unexpected-field", originalProof, append(append([]byte(nil), raw[:len(raw)-1]...), []byte(`,"extra":true}`)...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := f.capture(tc.compact, tc.raw); err == nil || got != (localTrialDeviceWitness{}) {
				t.Fatal("invalid proof returned a device witness")
			}
		})
	}
	if _, err := f.capture(originalProof, raw); err != nil {
		t.Fatal("foreign attempts consumed a valid unspent proof")
	}
}

func TestLocalTrialDeviceWitnessRejectsUnreportedAndChangedBaseline(t *testing.T) {
	f := newLocalTrialWitnessFixture(t)
	attempt := func(input localTrialDeviceWitnessInput) error {
		raw := localTrialWitnessBody(t, input)
		_, err := f.capture(f.proof(t, localTrialDeviceWitnessPath, f.key, raw), raw)
		return err
	}
	if err := attempt(f.input); err == nil {
		t.Fatal("unacknowledged publication authorized a witness")
	}
	f.acknowledge(t)
	generation := f.input
	generation.BaselineActivationGeneration++
	envelope := f.input
	envelope.BaselineEnvelopeHash = identity.Hash([]byte("different synthetic envelope"))
	if attempt(generation) == nil || attempt(envelope) == nil || attempt(f.input) != nil {
		t.Fatal("witness did not require the observed generation and envelope")
	}
	if _, err := fixturePublisher.Exec(`UPDATE identity_devices SET refresh_after=0 WHERE id=$1`, f.session.DeviceID); err != nil {
		t.Fatal("could not prepare newer fixture policy")
	}
	f.f.now = f.f.now.Add(time.Second)
	if err := f.f.publisher().RunOnce(context.Background(), f.f.now); err != nil || attempt(f.input) == nil {
		t.Fatal("newer issue did not invalidate the old witness baseline")
	}
}

func TestLocalTrialDeviceWitnessRejectsExpiredOrDisabledEnrollment(t *testing.T) {
	f := newLocalTrialWitnessFixture(t)
	f.acknowledge(t)
	raw := localTrialWitnessBody(t, f.input)
	now := f.f.now
	f.f.now = now.Add(11 * time.Minute)
	expiredProof := f.proof(t, localTrialDeviceWitnessPath, f.key, raw)
	if got, err := f.capture(expiredProof, raw); err == nil || got != (localTrialDeviceWitness{}) {
		t.Fatal("expired session still returned a device witness")
	}
	f.f.now = now
	proof := f.proof(t, localTrialDeviceWitnessPath, f.key, raw)
	if _, err := fixtureOwner.Exec(`UPDATE identity_devices SET active=false WHERE id=$1`, f.session.DeviceID); err != nil {
		t.Fatal("could not disable the fixture device")
	}
	if got, err := f.capture(proof, raw); err == nil || got != (localTrialDeviceWitness{}) {
		t.Fatal("disabled enrollment still returned a device witness")
	}
}
