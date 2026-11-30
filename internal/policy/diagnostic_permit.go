package policy

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/json"
	"errors"
	"regexp"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

const DiagnosticWindowAcceptHeader = "X-SYN443-Accept-Diagnostic-Window"
const DiagnosticWindowHeader = "X-SYN443-Diagnostic-Window"
const diagnosticPermitType = "syn443-diagnostic-window+jws"
const maxDiagnosticPermit = 2048

var errDiagnosticPermit = errors.New("invalid_diagnostic_permit")
var diagnosticContentHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

type DiagnosticPermit struct {
	SchemaVersion     int    `json:"schemaVersion"`
	Audience          string `json:"audience"`
	Scope             string `json:"scope"`
	WindowID          string `json:"windowId"`
	TargetDevice      string `json:"targetDevice"`
	KeyThumbprint     string `json:"keyThumbprint"`
	SecurityEpoch     int64  `json:"securityEpoch"`
	RevocationFloor   int64  `json:"revocationFloor"`
	PolicyContentHash string `json:"policyContentHash"`
	RequestedAtMs     int64  `json:"requestedAtMs"`
	IssuedAtMs        int64  `json:"issuedAtMs"`
	ExpiresAtMs       int64  `json:"expiresAtMs"`
}

func (DiagnosticPermit) String() string   { return "DiagnosticPermit([redacted])" }
func (DiagnosticPermit) GoString() string { return "DiagnosticPermit([redacted])" }

func (doc DiagnosticPermit) valid(p Payload, now time.Time) bool {
	return p.SchemaVersion == 2 && p.Operation == "configure" &&
		doc.SchemaVersion == 1 && doc.Audience == "syn443-diagnostic-window" && doc.Scope == "technical-counters.v1" &&
		validDiagnosticDigest(doc.WindowID) && validDiagnosticDigest(doc.KeyThumbprint) &&
		doc.TargetDevice == p.TargetDevice && doc.KeyThumbprint == p.KeyThumbprint &&
		doc.SecurityEpoch == p.SecurityEpoch && doc.RevocationFloor == p.RevocationFloor &&
		diagnosticContentHash.MatchString(doc.PolicyContentHash) && doc.PolicyContentHash == p.ContentHash &&
		doc.RequestedAtMs > 0 && doc.IssuedAtMs >= doc.RequestedAtMs && doc.IssuedAtMs <= now.UnixMilli() &&
		doc.ExpiresAtMs > now.UnixMilli() && doc.ExpiresAtMs <= p.OfflineUntilMs &&
		doc.ExpiresAtMs-doc.RequestedAtMs <= 900000
}

func encodeDiagnosticPermit(doc DiagnosticPermit) ([]byte, error) {
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	return Canonical(raw)
}

// IssueDiagnosticPermit expects an independently verified configuration-worker
// approval. The ordinary publication must already have been signed by this
// policy key. The caller clamps expires to the current SQL authority deadline.
func IssueDiagnosticPermit(bundle string, approval DiagnosticApproval, jkt, kid string, key *ecdsa.PrivateKey, expires int64, now time.Time) (string, DiagnosticPermit, error) {
	if key == nil || key.Curve != elliptic.P256() || !identifier.MatchString(kid) ||
		measurementPolicyKeyID(bundle) != kid || !approval.valid(now) {
		return "", DiagnosticPermit{}, errDiagnosticPermit
	}
	p, err := VerifyBound(bundle, map[string]*ecdsa.PublicKey{kid: &key.PublicKey}, approval.TargetDevice, jkt, now)
	if err != nil {
		return "", DiagnosticPermit{}, errDiagnosticPermit
	}
	doc := DiagnosticPermit{
		SchemaVersion: 1, Audience: "syn443-diagnostic-window", Scope: "technical-counters.v1",
		WindowID: approval.WindowID, TargetDevice: p.TargetDevice, KeyThumbprint: p.KeyThumbprint,
		SecurityEpoch: p.SecurityEpoch, RevocationFloor: p.RevocationFloor, PolicyContentHash: p.ContentHash,
		RequestedAtMs: approval.RequestedAtMs, IssuedAtMs: now.UnixMilli(),
		ExpiresAtMs: min(expires, approval.ExpiresAtMs, p.OfflineUntilMs),
	}
	if !doc.valid(p, now) {
		return "", DiagnosticPermit{}, errDiagnosticPermit
	}
	payload, err := encodeDiagnosticPermit(doc)
	if err != nil {
		return "", DiagnosticPermit{}, errDiagnosticPermit
	}
	signed, err := signDocument(payload, kid, diagnosticPermitType, key)
	if err != nil || len(signed) > maxDiagnosticPermit {
		return "", DiagnosticPermit{}, errDiagnosticPermit
	}
	return signed, doc, nil
}

// VerifyDiagnosticPermit accepts the Payload from the caller's successful
// VerifyBound for this exact ordinary policy response.
func VerifyDiagnosticPermit(signed, bundle string, p Payload, roots map[string]*ecdsa.PublicKey, now time.Time) (DiagnosticPermit, error) {
	kid := measurementPolicyKeyID(bundle)
	if kid == "" || roots[kid] == nil {
		return DiagnosticPermit{}, errDiagnosticPermit
	}
	raw, err := verifiedDocument(signed, map[string]*ecdsa.PublicKey{kid: roots[kid]}, diagnosticPermitType, maxDiagnosticPermit)
	var doc DiagnosticPermit
	if err != nil || identity.DecodeConfiguration(raw, &doc) != nil || !doc.valid(p, now) {
		return DiagnosticPermit{}, errDiagnosticPermit
	}
	canonical, err := encodeDiagnosticPermit(doc)
	if err != nil || !bytes.Equal(raw, canonical) {
		return DiagnosticPermit{}, errDiagnosticPermit
	}
	return doc, nil
}
