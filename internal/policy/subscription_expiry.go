package policy

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"time"
)

const subscriptionExpiryDocumentType = "syn443-subscription-expiry+jws"
const maxSubscriptionExpiryDocument = 2048

var errSubscriptionExpiry = errors.New("invalid policy subscription expiry")

type subscriptionExpiryDocument struct {
	SchemaVersion  int    `json:"schemaVersion"`
	PolicySHA256   string `json:"policySha256"`
	TargetDevice   string `json:"targetDevice"`
	KeyThumbprint  string `json:"keyThumbprint"`
	PolicyRevision int64  `json:"policyRevision"`
	ExpiresAtMs    int64  `json:"expiresAtMs"`
}

// The caller supplies verified policy coordinates. There is only one possible
// receipt body for this exact compact, including its protected header and signature.
func subscriptionExpiryPayload(bundle string, p Payload) ([]byte, error) {
	if len(bundle) == 0 || len(bundle) > MaxBundle || p.SchemaVersion != 2 || p.Operation != "configure" ||
		p.NotBeforeMs < 1 || p.OfflineUntilMs <= p.NotBeforeMs || p.OfflineUntilMs%1000 != 0 ||
		p.Revision < 1 || len(p.TargetDevice) < 8 || !identifier.MatchString(p.TargetDevice) ||
		len(p.KeyThumbprint) != 43 || !validDiagnosticDigest(p.KeyThumbprint) {
		return nil, errSubscriptionExpiry
	}
	digest := sha256.Sum256([]byte(bundle))
	raw, err := json.Marshal(subscriptionExpiryDocument{
		SchemaVersion: 1, PolicySHA256: hex.EncodeToString(digest[:]),
		TargetDevice: p.TargetDevice, KeyThumbprint: p.KeyThumbprint,
		PolicyRevision: p.Revision, ExpiresAtMs: p.OfflineUntilMs,
	})
	if err != nil {
		return nil, errSubscriptionExpiry
	}
	return Canonical(raw)
}

// IssueSubscriptionExpiry labels a lease only when its end is the independently
// established provider deadline. It cannot change or extend the signed policy.
func IssueSubscriptionExpiry(bundle string, p Payload, expiresAtMs int64, kid string, key *ecdsa.PrivateKey) (string, error) {
	if expiresAtMs != p.OfflineUntilMs || !identifier.MatchString(kid) || !validSupportReconnectSigner(key) {
		return "", errSubscriptionExpiry
	}
	roots := map[string]*ecdsa.PublicKey{kid: &key.PublicKey}
	outer, err := verifiedDocument(bundle, roots, "syn443-policy+jws", MaxBundle)
	if err != nil {
		return "", errSubscriptionExpiry
	}
	// Recheck the signing constraints at the policy's own inclusive start.
	// Delivery separately checks the actual clock against the verified lease.
	start := time.UnixMilli(p.NotBeforeMs)
	bound, err := decodePayload(outer, start, true)
	if err != nil || !reflect.DeepEqual(bound, p) || verifyDecisionBundle(bound, roots, start) != nil {
		return "", errSubscriptionExpiry
	}
	payload, err := subscriptionExpiryPayload(bundle, bound)
	if err != nil {
		return "", errSubscriptionExpiry
	}
	receipt, err := signDocument(payload, kid, subscriptionExpiryDocumentType, key)
	if err != nil || len(receipt) > maxSubscriptionExpiryDocument {
		return "", errSubscriptionExpiry
	}
	return receipt, nil
}

// VerifySubscriptionExpiry requires the exact policy and Payload returned by the
// caller's VerifyBound. Success permits delivery of an informational label only.
func VerifySubscriptionExpiry(raw, bundle string, p Payload, roots map[string]*ecdsa.PublicKey, now time.Time) error {
	if len(raw) == 0 || len(raw) > maxSubscriptionExpiryDocument ||
		now.UnixMilli() < p.NotBeforeMs || now.UnixMilli() >= p.OfflineUntilMs {
		return errSubscriptionExpiry
	}
	kid := measurementPolicyKeyID(bundle)
	key := roots[kid]
	if kid == "" || !validSupportReconnectPublicKey(key) {
		return errSubscriptionExpiry
	}
	body, err := verifiedDocument(raw, map[string]*ecdsa.PublicKey{kid: key}, subscriptionExpiryDocumentType, maxSubscriptionExpiryDocument)
	if err != nil {
		return errSubscriptionExpiry
	}
	expected, err := subscriptionExpiryPayload(bundle, p)
	if err != nil || !bytes.Equal(body, expected) {
		return errSubscriptionExpiry
	}
	return nil
}
