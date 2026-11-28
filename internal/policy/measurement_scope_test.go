package policy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

func measurementScopeTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func measurementScopeTestPolicy(t *testing.T, key *ecdsa.PrivateKey, kid string) (Payload, time.Time) {
	t.Helper()
	_, p, now := sample(t)
	engine := []byte(`{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"},"route_failover":{}}`)
	digest := sha256.Sum256(engine)
	p.EngineConfigB64 = base64.RawURLEncoding.EncodeToString(engine)
	p.ContentHash = hex.EncodeToString(digest[:])
	p.SchemaVersion = 2
	p.KeyThumbprint = base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	p.AlgorithmRevision = ConfirmedFailoverAlgorithm
	p.RequiredCapabilities = append(p.RequiredCapabilities, "policy.keybound.v2", "route.health.v1",
		"route.failover.v1", RouteDecision, DecisionBundleCapability)
	var err error
	p.DecisionBundle, err = IssueFailoverProgram(p, FailoverProgram{Revision: 7, Confirmations: 4, MinSwitchIntervalMs: 120000}, kid, key)
	if err != nil {
		t.Fatal(err)
	}
	return p, now
}

func signMeasurementScopeTestPolicy(t *testing.T, p Payload, kid string, key *ecdsa.PrivateKey, now time.Time) string {
	t.Helper()
	encoded, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := Sign(encoded, kid, key, p.TargetDevice, p.Revision, now)
	if err != nil {
		t.Fatal(err)
	}
	return bundle
}

func TestMeasurementScopeBindsExactPolicyAndSameTrustedSigner(t *testing.T) {
	const kid = "test-root"
	const otherKid = "other-root"
	key, otherKey := measurementScopeTestKey(t), measurementScopeTestKey(t)
	roots := map[string]*ecdsa.PublicKey{kid: &key.PublicKey, otherKid: &otherKey.PublicKey}
	p, now := measurementScopeTestPolicy(t, key, kid)
	bundle := signMeasurementScopeTestPolicy(t, p, kid, key, now)
	p, err := VerifyBound(bundle, roots, p.TargetDevice, p.KeyThumbprint, now)
	if err != nil {
		t.Fatal(err)
	}
	scope := strings.Repeat("ab", 32)
	receipt, err := IssueMeasurementScope(bundle, p, scope, kid, key)
	if err != nil || len(receipt) > maxMeasurementScopeDocument || !ascii(receipt) {
		t.Fatal("valid measurement scope was not issued", err)
	}
	if got, err := VerifyMeasurementScope(receipt, bundle, p, roots, now); err != nil || got != scope {
		t.Fatal("valid measurement scope was not verified", err)
	}
	digest := sha256.Sum256([]byte(bundle))
	raw, err := verifiedDocument(receipt, roots, measurementScopeDocumentType, maxMeasurementScopeDocument)
	if err != nil {
		t.Fatal(err)
	}
	var doc measurementScopeDocument
	if err := json.Unmarshal(raw, &doc); err != nil || doc.PolicySHA256 != hex.EncodeToString(digest[:]) ||
		doc.TargetDevice != p.TargetDevice || doc.KeyThumbprint != p.KeyThumbprint || doc.PolicyRevision != p.Revision ||
		doc.NotBeforeMs != p.NotBeforeMs || doc.ExpiresMs != p.OfflineUntilMs {
		t.Fatal("measurement wire coordinates", err)
	}
	if _, err := VerifyBound(receipt, roots, p.TargetDevice, p.KeyThumbprint, now); err == nil {
		t.Fatal("measurement receipt granted policy authority")
	}

	// All explicit receipt coordinates stay the same. Only the original JWS bytes differ.
	alternate := p
	alternate.IssuedAtMs--
	otherBundle := signMeasurementScopeTestPolicy(t, alternate, kid, key, now)
	if _, err := VerifyMeasurementScope(receipt, otherBundle, alternate, roots, now); err == nil {
		t.Fatal("receipt moved to changed policy bytes")
	}
	if _, err := IssueMeasurementScope(bundle, alternate, scope, kid, key); err == nil {
		t.Fatal("publisher accepted a Payload different from the exact signed policy")
	}
	if _, err := IssueMeasurementScope(bundle, p, scope, kid, otherKey); err == nil {
		t.Fatal("publisher accepted the wrong private key under the right key ID")
	}
	if _, err := IssueMeasurementScope(bundle, p, scope, otherKid, otherKey); err == nil {
		t.Fatal("publisher accepted the wrong key ID")
	}
	foreign, err := signDocument(raw, otherKid, measurementScopeDocumentType, otherKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyMeasurementScope(foreign, bundle, p, roots, now); err == nil {
		t.Fatal("a different trusted root endorsed the receipt")
	}
	if _, err := VerifyMeasurementScope(receipt, bundle, p, nil, now); err == nil {
		t.Fatal("receipt used a root outside the active trust set")
	}
}

func TestMeasurementScopeRejectsChangedFieldsPurposeShapeAndLease(t *testing.T) {
	const kid = "test-root"
	key := measurementScopeTestKey(t)
	roots := map[string]*ecdsa.PublicKey{kid: &key.PublicKey}
	p, now := measurementScopeTestPolicy(t, key, kid)
	bundle := signMeasurementScopeTestPolicy(t, p, kid, key, now)
	scope := strings.Repeat("ab", 32)
	doc, err := scopeForMeasurement(bundle, p, scope)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(t *testing.T, payload []byte, purpose string) string {
		t.Helper()
		receipt, err := signDocument(payload, kid, purpose, key)
		if err != nil {
			t.Fatal(err)
		}
		return receipt
	}
	reject := func(t *testing.T, raw string, at time.Time) {
		t.Helper()
		if _, err := VerifyMeasurementScope(raw, bundle, p, roots, at); err == nil {
			t.Fatal("invalid receipt accepted")
		}
	}
	for name, mutate := range map[string]func(*measurementScopeDocument){
		"version": func(d *measurementScopeDocument) { d.SchemaVersion++ },
		"digest":  func(d *measurementScopeDocument) { d.PolicySHA256 = strings.Repeat("0", 64) },
		"scope":   func(d *measurementScopeDocument) { d.Scope = strings.ToUpper(d.Scope) },
		"device":  func(d *measurementScopeDocument) { d.TargetDevice = "other-device" },
		"key":     func(d *measurementScopeDocument) { d.KeyThumbprint = strings.Repeat("B", 43) },
		"rev":     func(d *measurementScopeDocument) { d.PolicyRevision++ },
		"start":   func(d *measurementScopeDocument) { d.NotBeforeMs-- },
		"expiry":  func(d *measurementScopeDocument) { d.ExpiresMs++ },
	} {
		t.Run(name, func(t *testing.T) {
			modified := doc
			mutate(&modified)
			payload, err := canonicalMeasurementScope(modified)
			if err != nil {
				t.Fatal(err)
			}
			reject(t, sign(t, payload, measurementScopeDocumentType), now)
		})
	}
	payload, err := canonicalMeasurementScope(doc)
	if err != nil {
		t.Fatal(err)
	}
	extra, err := Canonical(append([]byte(`{"extra":true,`), payload[1:]...))
	if err != nil {
		t.Fatal(err)
	}
	receipt := sign(t, payload, measurementScopeDocumentType)
	tampered := receipt[:len(receipt)-2] + "!!"
	for _, bad := range []string{"", strings.Repeat("a", maxMeasurementScopeDocument+1), tampered,
		sign(t, payload, decisionDocumentType), sign(t, extra, measurementScopeDocumentType),
		sign(t, append([]byte(" "), payload...), measurementScopeDocumentType),
		sign(t, append([]byte(`{"schemaVersion":0,`), payload[1:]...), measurementScopeDocumentType)} {
		reject(t, bad, now)
	}
	reject(t, receipt, time.UnixMilli(p.NotBeforeMs-1))
	reject(t, receipt, time.UnixMilli(p.OfflineUntilMs))
	if _, err := VerifyMeasurementScope(receipt, bundle, p, roots, time.UnixMilli(p.NotBeforeMs)); err != nil {
		t.Fatal("receipt rejected at the inclusive lease start", err)
	}
}

func TestMeasurementScopeRejectsIneligiblePolicyAndUnboundedInputs(t *testing.T) {
	const kid = "test-root"
	key := measurementScopeTestKey(t)
	roots := map[string]*ecdsa.PublicKey{kid: &key.PublicKey}
	p, now := measurementScopeTestPolicy(t, key, kid)
	bundle := signMeasurementScopeTestPolicy(t, p, kid, key, now)
	scope := strings.Repeat("ab", 32)
	receipt, err := IssueMeasurementScope(bundle, p, scope, kid, key)
	if err != nil {
		t.Fatal(err)
	}
	unbound := p
	unbound.SchemaVersion = 1
	withoutProgram := p
	withoutProgram.DecisionBundle = ""
	withoutDecision := p
	withoutDecision.RequiredCapabilities = slices.DeleteFunc(slices.Clone(p.RequiredCapabilities), func(capability string) bool {
		return capability == RouteDecision
	})
	adaptive := p
	adaptive.AlgorithmRevision = AdaptiveTCPAlgorithm
	withOverlay := p
	withOverlay.RequiredCapabilities = append(slices.Clone(p.RequiredCapabilities), "overlay.credentials.v1")
	for name, candidate := range map[string]Payload{
		"legacy": unbound, "program absent": withoutProgram, "decision absent": withoutDecision,
		"adaptive": adaptive, "overlay": withOverlay,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := IssueMeasurementScope(bundle, candidate, scope, kid, key); err == nil {
				t.Fatal("ineligible policy issued a scope")
			}
			if _, err := VerifyMeasurementScope(receipt, bundle, candidate, roots, now); err == nil {
				t.Fatal("ineligible policy accepted a scope")
			}
		})
	}
	for _, bad := range []string{"", "a.b.c", strings.Repeat("a", MaxBundle+1)} {
		if _, err := IssueMeasurementScope(bad, p, scope, kid, key); err == nil {
			t.Fatal("invalid envelope issued a scope")
		}
		if _, err := VerifyMeasurementScope(receipt, bad, p, roots, now); err == nil {
			t.Fatal("invalid envelope accepted a scope")
		}
	}
	for _, badScope := range []string{"", strings.ToUpper(scope), strings.Repeat("a", 65)} {
		if _, err := IssueMeasurementScope(bundle, p, badScope, kid, key); err == nil {
			t.Fatal("invalid scope was signed")
		}
	}
}
