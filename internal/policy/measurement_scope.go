package policy

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"
)

const measurementScopeDocumentType = "syn443-measurement-scope+jws"
const maxMeasurementScopeDocument = 2048

var measurementScopeID = regexp.MustCompile(`^[0-9a-f]{64}$`)
var errMeasurementScope = errors.New("invalid policy measurement scope")

type measurementScopeDocument struct {
	SchemaVersion  int    `json:"schemaVersion"`
	PolicySHA256   string `json:"policySha256"`
	Scope          string `json:"scope"`
	TargetDevice   string `json:"targetDevice"`
	KeyThumbprint  string `json:"keyThumbprint"`
	PolicyRevision int64  `json:"policyRevision"`
	NotBeforeMs    int64  `json:"notBeforeMs"`
	ExpiresMs      int64  `json:"expiresMs"`
}

func scopeForMeasurement(bundle string, p Payload, scope string) (measurementScopeDocument, error) {
	if len(bundle) == 0 || len(bundle) > MaxBundle || len(scope) != 64 || !measurementScopeID.MatchString(scope) ||
		p.SchemaVersion != 2 || p.Operation != "configure" || p.AlgorithmRevision != ConfirmedFailoverAlgorithm ||
		len(p.RequiredCapabilities) > 16 || len(p.DecisionBundle) == 0 || len(p.DecisionBundle) > maxDecisionBundle ||
		!slices.Contains(p.RequiredCapabilities, DecisionBundleCapability) ||
		!slices.Contains(p.RequiredCapabilities, RouteDecision) ||
		!slices.Contains(p.RequiredCapabilities, "route.failover.v1") ||
		slices.Contains(p.RequiredCapabilities, "overlay.credentials.v1") ||
		len(p.TargetDevice) < 8 || !identifier.MatchString(p.TargetDevice) ||
		p.Revision < 1 || p.Revision > 9007199254740991 ||
		p.NotBeforeMs < 1 || p.OfflineUntilMs <= p.NotBeforeMs || len(p.KeyThumbprint) != 43 {
		return measurementScopeDocument{}, errMeasurementScope
	}
	thumbprint, err := base64.RawURLEncoding.Strict().DecodeString(p.KeyThumbprint)
	if err != nil || len(thumbprint) != 32 || base64.RawURLEncoding.EncodeToString(thumbprint) != p.KeyThumbprint {
		return measurementScopeDocument{}, errMeasurementScope
	}
	digest := sha256.Sum256([]byte(bundle))
	return measurementScopeDocument{
		SchemaVersion: 1, PolicySHA256: hex.EncodeToString(digest[:]), Scope: scope,
		TargetDevice: p.TargetDevice, KeyThumbprint: p.KeyThumbprint, PolicyRevision: p.Revision,
		NotBeforeMs: p.NotBeforeMs, ExpiresMs: p.OfflineUntilMs,
	}, nil
}

func measurementPolicyKeyID(bundle string) string {
	if len(bundle) == 0 || len(bundle) > MaxBundle {
		return ""
	}
	parts := strings.SplitN(bundle, ".", 4)
	if len(parts) != 3 || len(parts[0]) > 1024 || parts[1] == "" ||
		len(parts[2]) != base64.RawURLEncoding.EncodedLen(64) {
		return ""
	}
	header, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if err != nil || base64.RawURLEncoding.EncodeToString(header) != parts[0] {
		return ""
	}
	exact, err := Canonical(header)
	if err != nil || !bytes.Equal(exact, header) {
		return ""
	}
	var h map[string]string
	if json.Unmarshal(header, &h) != nil || len(h) != 3 || h["alg"] != "ES256" ||
		h["typ"] != "syn443-policy+jws" || !identifier.MatchString(h["kid"]) {
		return ""
	}
	return h["kid"]
}

func canonicalMeasurementScope(doc measurementScopeDocument) ([]byte, error) {
	payload, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	return Canonical(payload)
}

// IssueMeasurementScope is called by the publisher after signing the device
// policy. The receipt describes measurements and conveys no policy authority.
func IssueMeasurementScope(bundle string, p Payload, scope, kid string, key *ecdsa.PrivateKey) (string, error) {
	if key == nil || key.Curve != elliptic.P256() || !identifier.MatchString(kid) || measurementPolicyKeyID(bundle) != kid {
		return "", errMeasurementScope
	}
	doc, err := scopeForMeasurement(bundle, p, scope)
	if err != nil {
		return "", err
	}
	outer, err := verifiedDocument(bundle, map[string]*ecdsa.PublicKey{kid: &key.PublicKey}, "syn443-policy+jws", MaxBundle)
	if err != nil {
		return "", errMeasurementScope
	}
	encodedPolicy, err := json.Marshal(p)
	if err != nil {
		return "", errMeasurementScope
	}
	exactPolicy, err := Canonical(encodedPolicy)
	if err != nil || !bytes.Equal(outer, exactPolicy) {
		return "", errMeasurementScope
	}
	payload, err := canonicalMeasurementScope(doc)
	if err != nil {
		return "", errMeasurementScope
	}
	receipt, err := signDocument(payload, kid, measurementScopeDocumentType, key)
	if err != nil || len(receipt) > maxMeasurementScopeDocument {
		return "", errMeasurementScope
	}
	return receipt, nil
}

// VerifyMeasurementScope expects the exact bundle and Payload from the
// caller's successful VerifyBound. It admits an observation label only.
func VerifyMeasurementScope(raw, bundle string, p Payload, roots map[string]*ecdsa.PublicKey, now time.Time) (string, error) {
	if len(raw) == 0 || len(raw) > maxMeasurementScopeDocument {
		return "", errMeasurementScope
	}
	kid := measurementPolicyKeyID(bundle)
	key := roots[kid]
	if kid == "" || key == nil {
		return "", errMeasurementScope
	}
	payload, err := verifiedDocument(raw, map[string]*ecdsa.PublicKey{kid: key}, measurementScopeDocumentType, maxMeasurementScopeDocument)
	if err != nil {
		return "", errMeasurementScope
	}
	var doc measurementScopeDocument
	if json.Unmarshal(payload, &doc) != nil || now.UnixMilli() < p.NotBeforeMs || now.UnixMilli() >= p.OfflineUntilMs {
		return "", errMeasurementScope
	}
	expected, err := scopeForMeasurement(bundle, p, doc.Scope)
	if err != nil {
		return "", err
	}
	exact, err := canonicalMeasurementScope(expected)
	if err != nil || !bytes.Equal(exact, payload) {
		return "", errMeasurementScope
	}
	return doc.Scope, nil
}
