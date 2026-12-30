package policy

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const subscriptionExpiryTestKID = "fixture-policy"

func subscriptionExpiryFixture(t *testing.T) (Payload, time.Time, *ecdsa.PrivateKey, string) {
	t.Helper()
	_, p, now := sample(t)
	p.SchemaVersion = 2
	p.KeyThumbprint = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	p.RequiredCapabilities = append(p.RequiredCapabilities, "policy.keybound.v2")
	key := measurementScopeTestKey(t)
	bundle := signMeasurementScopeTestPolicy(t, p, subscriptionExpiryTestKID, key, now)
	roots := map[string]*ecdsa.PublicKey{subscriptionExpiryTestKID: &key.PublicKey}
	bound, err := VerifyBound(bundle, roots, p.TargetDevice, p.KeyThumbprint, now)
	if err != nil {
		t.Fatal("invalid synthetic subscription policy")
	}
	return bound, now, key, bundle
}

func subscriptionExpiryTestSign(t *testing.T, body []byte, kid, kind string, key *ecdsa.PrivateKey) string {
	t.Helper()
	compact, err := signDocument(body, kid, kind, key)
	if err != nil {
		t.Fatal("could not sign synthetic document")
	}
	return compact
}

func subscriptionExpiryTestJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	body, err := Canonical(raw)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func TestSubscriptionExpiryBindsExactPolicyWithoutExtendingLease(t *testing.T) {
	const kid = subscriptionExpiryTestKID
	p, now, key, bundle := subscriptionExpiryFixture(t)
	roots := map[string]*ecdsa.PublicKey{kid: &key.PublicKey}
	receipt, err := IssueSubscriptionExpiry(bundle, p, p.OfflineUntilMs, kid, key)
	if err != nil || len(receipt) > 2048 || !ascii(receipt) {
		t.Fatal("subscription expiry issuance failed")
	}
	raw, err := verifiedDocument(receipt, roots, "syn443-subscription-expiry+jws", 2048)
	digest := sha256.Sum256([]byte(bundle))
	expected := subscriptionExpiryTestJSON(t, map[string]any{
		"schemaVersion": 1, "policySha256": hex.EncodeToString(digest[:]),
		"targetDevice": p.TargetDevice, "keyThumbprint": p.KeyThumbprint,
		"policyRevision": p.Revision, "expiresAtMs": p.OfflineUntilMs,
	})
	if err != nil || !bytes.Equal(raw, expected) {
		t.Fatal("unexpected subscription expiry wire fields")
	}
	for _, at := range []int64{p.NotBeforeMs, now.UnixMilli(), p.OfflineUntilMs - 1} {
		if VerifySubscriptionExpiry(receipt, bundle, p, roots, time.UnixMilli(at)) != nil {
			t.Fatal("receipt rejected inside the policy window")
		}
	}
	for _, at := range []int64{p.NotBeforeMs - 1, p.OfflineUntilMs, p.OfflineUntilMs + 1} {
		if VerifySubscriptionExpiry(receipt, bundle, p, roots, time.UnixMilli(at)) == nil {
			t.Fatal("receipt accepted outside the policy window")
		}
	}
	if _, err := VerifyBound(receipt, roots, p.TargetDevice, p.KeyThumbprint, now); err == nil {
		t.Fatal("informational receipt granted policy authority")
	}
	changed := p
	changed.IssuedAtMs-- // Only the compact digest changes in the receipt.
	other := signMeasurementScopeTestPolicy(t, changed, kid, key, now)
	if VerifySubscriptionExpiry(receipt, other, changed, roots, now) == nil {
		t.Fatal("receipt reused for a different compact policy")
	}
	if _, err := IssueSubscriptionExpiry(bundle, changed, changed.OfflineUntilMs, kid, key); err == nil {
		t.Fatal("issued against a substituted policy payload")
	}
}

func TestSubscriptionExpiryRequiresSamePolicyKeyAndPurpose(t *testing.T) {
	const kid = subscriptionExpiryTestKID
	p, now, key, bundle := subscriptionExpiryFixture(t)
	other := measurementScopeTestKey(t)
	roots := map[string]*ecdsa.PublicKey{kid: &key.PublicKey, "alias": &key.PublicKey, "foreign": &other.PublicKey}
	receipt, err := IssueSubscriptionExpiry(bundle, p, p.OfflineUntilMs, kid, key)
	if err != nil {
		t.Fatal(err)
	}
	body, err := verifiedDocument(receipt, roots, subscriptionExpiryDocumentType, maxSubscriptionExpiryDocument)
	if err != nil {
		t.Fatal(err)
	}
	for _, signer := range []struct {
		id  string
		key *ecdsa.PrivateKey
	}{{"alias", key}, {"foreign", other}, {kid, other}, {kid, nil}, {kid, &ecdsa.PrivateKey{}}} {
		if _, err := IssueSubscriptionExpiry(bundle, p, p.OfflineUntilMs, signer.id, signer.key); err == nil {
			t.Fatal("issued with the wrong signer")
		}
	}
	for _, bad := range []string{
		"", strings.Repeat("x", 2049), bundle, receipt + ".",
		subscriptionExpiryTestSign(t, body, "alias", subscriptionExpiryDocumentType, key),
		subscriptionExpiryTestSign(t, body, "foreign", subscriptionExpiryDocumentType, other),
		subscriptionExpiryTestSign(t, body, kid, subscriptionExpiryDocumentType, other),
		subscriptionExpiryTestSign(t, body, kid, measurementScopeDocumentType, key),
	} {
		if VerifySubscriptionExpiry(bad, bundle, p, roots, now) == nil {
			t.Fatal("invalid signer, purpose or compact accepted")
		}
	}
	for _, keys := range []map[string]*ecdsa.PublicKey{nil, {kid: {}}, {kid: &other.PublicKey}, {"alias": &key.PublicKey}} {
		if VerifySubscriptionExpiry(receipt, bundle, p, keys, now) == nil {
			t.Fatal("missing or invalid policy authority accepted")
		}
	}
	for _, bad := range []string{"", strings.Repeat("x", MaxBundle+1), receipt, bundle + "."} {
		if _, err := IssueSubscriptionExpiry(bad, p, p.OfflineUntilMs, kid, key); err == nil ||
			VerifySubscriptionExpiry(receipt, bad, p, roots, now) == nil {
			t.Fatal("invalid outer policy accepted")
		}
	}
}

func TestSubscriptionExpiryRejectsIneligiblePolicyOrProviderDeadline(t *testing.T) {
	const kid = subscriptionExpiryTestKID
	p, now, key, bundle := subscriptionExpiryFixture(t)
	roots := map[string]*ecdsa.PublicKey{kid: &key.PublicKey}
	for _, deadline := range []int64{-1000, 0, p.OfflineUntilMs - 1000, p.OfflineUntilMs + 1000, p.OfflineUntilMs + 1} {
		if _, err := IssueSubscriptionExpiry(bundle, p, deadline, kid, key); err == nil {
			t.Fatal("unrelated provider deadline accepted")
		}
	}
	for name, change := range map[string]func(*Payload){
		"legacy": func(v *Payload) {
			v.SchemaVersion, v.KeyThumbprint = 1, ""
			v.RequiredCapabilities = v.RequiredCapabilities[:2]
		},
		"release":       func(v *Payload) { v.Operation = "release" },
		"fraction":      func(v *Payload) { v.OfflineUntilMs++ },
		"empty binding": func(v *Payload) { v.KeyThumbprint = "" },
		"bad binding":   func(v *Payload) { v.KeyThumbprint = strings.Repeat("x", 43) },
		"bad content":   func(v *Payload) { v.ContentHash = strings.Repeat("0", 64) },
		"bad lease":     func(v *Payload) { v.RefreshAfterMs = v.OfflineUntilMs + 1 },
	} {
		t.Run(name, func(t *testing.T) {
			v := p
			change(&v)
			// A genuine signature alone cannot make an ineligible policy valid.
			signed := subscriptionExpiryTestSign(t, subscriptionExpiryTestJSON(t, v), kid, "syn443-policy+jws", key)
			if _, err := IssueSubscriptionExpiry(signed, v, v.OfflineUntilMs, kid, key); err == nil {
				t.Fatal("ineligible signed policy accepted")
			}
			if name == "fraction" || name == "release" {
				bound, err := VerifyBound(signed, roots, v.TargetDevice, v.KeyThumbprint, now)
				if err != nil {
					t.Fatal("expected a valid policy without a subscription expiry label")
				}
				digest := sha256.Sum256([]byte(signed))
				doc := subscriptionExpiryDocument{1, hex.EncodeToString(digest[:]), v.TargetDevice, v.KeyThumbprint, v.Revision, v.OfflineUntilMs}
				raw := subscriptionExpiryTestSign(t, subscriptionExpiryTestJSON(t, doc), kid, subscriptionExpiryDocumentType, key)
				if VerifySubscriptionExpiry(raw, signed, bound, roots, now) == nil {
					t.Fatal("receipt accepted for an ineligible publication")
				}
			}
		})
	}
	withProgram, clock := measurementScopeTestPolicy(t, key, kid)
	signed := signMeasurementScopeTestPolicy(t, withProgram, kid, key, clock)
	if _, err := IssueSubscriptionExpiry(signed, withProgram, withProgram.OfflineUntilMs, kid, key); err != nil {
		t.Fatal("valid signed decision program excluded")
	}
	withProgram.DecisionBundle = bundle
	broken := subscriptionExpiryTestSign(t, subscriptionExpiryTestJSON(t, withProgram), kid, "syn443-policy+jws", key)
	if _, err := IssueSubscriptionExpiry(broken, withProgram, withProgram.OfflineUntilMs, kid, key); err == nil {
		t.Fatal("invalid nested decision program accepted")
	}
}

func TestSubscriptionExpiryRejectsNoncanonicalOrChangedClaims(t *testing.T) {
	const kid = subscriptionExpiryTestKID
	p, now, key, bundle := subscriptionExpiryFixture(t)
	roots := map[string]*ecdsa.PublicKey{kid: &key.PublicKey}
	body, err := subscriptionExpiryPayload(bundle, p)
	if err != nil {
		t.Fatal(err)
	}
	reject := func(raw []byte) {
		t.Helper()
		receipt := subscriptionExpiryTestSign(t, raw, kid, subscriptionExpiryDocumentType, key)
		if VerifySubscriptionExpiry(receipt, bundle, p, roots, now) == nil {
			t.Fatal("signed invalid expiry claims accepted")
		}
	}
	for name, value := range map[string]any{
		"schemaVersion": 2, "policySha256": strings.Repeat("F", 64), "targetDevice": "other-device",
		"keyThumbprint":  base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
		"policyRevision": p.Revision + 1, "expiresAtMs": p.OfflineUntilMs - 1000, "scope": "extra",
	} {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(body, &fields); err != nil {
			t.Fatal(err)
		}
		fields[name] = subscriptionExpiryTestJSON(t, value)
		reject(subscriptionExpiryTestJSON(t, fields))
		delete(fields, name)
		if name != "scope" {
			reject(subscriptionExpiryTestJSON(t, fields))
		}
	}
	reject(append([]byte(" "), body...))
	reject(append([]byte(`{"schemaVersion":1,`), body[1:]...))
}
