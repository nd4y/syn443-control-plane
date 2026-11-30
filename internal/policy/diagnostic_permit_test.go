package policy

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestDiagnosticPermitBindsCurrentPolicyAndPreservesLeaseOnlyRenewal(t *testing.T) {
	const kid = "synthetic-policy-key"
	key, otherKey := measurementScopeTestKey(t), measurementScopeTestKey(t)
	roots := map[string]*ecdsa.PublicKey{kid: &key.PublicKey}
	_, p, now := sample(t)
	p.SchemaVersion = 2
	p.KeyThumbprint = identity.Hash([]byte("synthetic device proof key"))
	p.RequiredCapabilities = append(p.RequiredCapabilities, "policy.keybound.v2")
	p.SecurityEpoch = 2
	signPolicy := func(policyPayload Payload) string {
		t.Helper()
		raw, err := json.Marshal(policyPayload)
		if err != nil {
			t.Fatal(err)
		}
		bundle, err := Sign(raw, kid, key, policyPayload.TargetDevice, policyPayload.Revision, now)
		if err != nil {
			t.Fatal(err)
		}
		return bundle
	}
	bundle := signPolicy(p)
	approval := DiagnosticApproval{
		SchemaVersion: 1, Audience: diagnosticApprovalAudience, TargetDevice: p.TargetDevice,
		WindowID: identity.Hash([]byte("synthetic diagnostic window")), BindingHash: identity.Hash([]byte("synthetic binding")),
		RequestedBy: identity.Hash([]byte("synthetic admin")), RequestedAtMs: now.Add(-2 * time.Second).UnixMilli(),
		ApprovedAtMs: now.Add(-time.Second).UnixMilli(), ExpiresAtMs: now.Add(5 * time.Minute).UnixMilli(),
	}
	expiry := now.Add(time.Minute).UnixMilli()
	signed, permit, err := IssueDiagnosticPermit(bundle, approval, p.KeyThumbprint, kid, key, expiry, now)
	if err != nil || permit.ExpiresAtMs != expiry || permit.IssuedAtMs != now.UnixMilli() ||
		permit.SecurityEpoch != p.SecurityEpoch || permit.RevocationFloor != p.RevocationFloor || permit.PolicyContentHash != p.ContentHash {
		t.Fatal("incorrect policy-backed permit", err)
	}
	if actual, err := VerifyDiagnosticPermit(signed, bundle, p, roots, now); err != nil || actual != permit {
		t.Fatal("matching permit did not verify", err)
	}
	if _, err := VerifyBound(signed, roots, p.TargetDevice, p.KeyThumbprint, now); err == nil {
		t.Fatal("permit conferred VPN policy authority")
	}
	if _, _, err := IssueDiagnosticPermit(bundle, approval, p.KeyThumbprint, kid, otherKey, expiry, now); err == nil {
		t.Fatal("permit was signed using a different key")
	}
	for _, check := range []struct {
		name    string
		change  func(*Payload)
		allowed bool
	}{
		{"lease only", func(p *Payload) { p.Revision++; p.OfflineUntilMs++ }, true},
		{"epoch", func(p *Payload) { p.SecurityEpoch++ }, false},
		{"floor", func(p *Payload) { p.RevocationFloor++ }, false},
		{"key", func(p *Payload) { p.KeyThumbprint = identity.Hash([]byte("new synthetic device key")) }, false},
		{"device", func(p *Payload) { p.TargetDevice = "device-sibling" }, false},
		{"content", func(p *Payload) {
			raw := []byte(`{"outbounds":[{"type":"direct","tag":"next"}],"route":{"final":"next"}}`)
			sum := sha256.Sum256(raw)
			p.EngineConfigB64 = base64.RawURLEncoding.EncodeToString(raw)
			p.ContentHash = hex.EncodeToString(sum[:])
		}, false},
	} {
		t.Run(check.name, func(t *testing.T) {
			changed := p
			check.change(&changed)
			newBundle := signPolicy(changed)
			_, err := VerifyDiagnosticPermit(signed, newBundle, changed, roots, now)
			if (err == nil) != check.allowed {
				t.Fatal("incorrect acceptance for changed active policy", err)
			}
		})
	}
	if _, err := VerifyDiagnosticPermit(signed, bundle, p, roots, time.UnixMilli(expiry)); err == nil {
		t.Fatal("permit accepted at its absolute expiry")
	}
}
