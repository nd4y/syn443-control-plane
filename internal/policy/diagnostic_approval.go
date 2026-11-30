package policy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

const diagnosticApprovalType = "syn443-diagnostic-approval+jws"
const diagnosticApprovalAudience = "syn443-diagnostic-publisher"
const maxDiagnosticApproval = 2048

var errDiagnosticApproval = errors.New("invalid_diagnostic_approval")

// DiagnosticApproval is an internal CONFIG-key receipt. It conveys no device
// permission and is not an enrollment policy or a diagnostic permit.
type DiagnosticApproval struct {
	SchemaVersion int    `json:"schemaVersion"`
	Audience      string `json:"audience"`
	WindowID      string `json:"windowId"`
	TargetDevice  string `json:"targetDevice"`
	BindingHash   string `json:"bindingHash"`
	RequestedBy   string `json:"requestedBy"`
	RequestedAtMs int64  `json:"requestedAtMs"`
	ApprovedAtMs  int64  `json:"approvedAtMs"`
	ExpiresAtMs   int64  `json:"expiresAtMs"`
}

func (DiagnosticApproval) String() string   { return "DiagnosticApproval([redacted])" }
func (DiagnosticApproval) GoString() string { return "DiagnosticApproval([redacted])" }

func validDiagnosticDigest(encoded string) bool {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	return err == nil && len(decoded) == 32 && base64.RawURLEncoding.EncodeToString(decoded) == encoded
}

func (approval DiagnosticApproval) valid(now time.Time) bool {
	return approval.SchemaVersion == 1 && approval.Audience == diagnosticApprovalAudience &&
		validDiagnosticDigest(approval.WindowID) && validDiagnosticDigest(approval.BindingHash) &&
		validDiagnosticDigest(approval.RequestedBy) && len(approval.TargetDevice) >= 8 &&
		identifier.MatchString(approval.TargetDevice) && approval.RequestedAtMs > 0 &&
		approval.ApprovedAtMs >= approval.RequestedAtMs && approval.ApprovedAtMs-approval.RequestedAtMs <= 180000 &&
		approval.ApprovedAtMs <= now.UnixMilli() && approval.ExpiresAtMs > now.UnixMilli() &&
		approval.ExpiresAtMs-approval.RequestedAtMs <= 900000
}

func SignDiagnosticApproval(approval DiagnosticApproval, kid string, key *ecdsa.PrivateKey, now time.Time) (string, error) {
	approval.SchemaVersion = 1
	approval.Audience = diagnosticApprovalAudience
	if key == nil || key.Curve != elliptic.P256() || !identifier.MatchString(kid) || !approval.valid(now) {
		return "", errDiagnosticApproval
	}
	raw, err := json.Marshal(approval)
	if err != nil {
		return "", errDiagnosticApproval
	}
	canonical, err := Canonical(raw)
	if err != nil {
		return "", errDiagnosticApproval
	}
	signed, err := signDocument(canonical, kid, diagnosticApprovalType, key)
	if err != nil || len(signed) > maxDiagnosticApproval {
		return "", errDiagnosticApproval
	}
	return signed, nil
}

func VerifyDiagnosticApproval(signed string, roots map[string]*ecdsa.PublicKey, now time.Time) (DiagnosticApproval, error) {
	var approval DiagnosticApproval
	raw, err := verifiedDocument(signed, roots, diagnosticApprovalType, maxDiagnosticApproval)
	if err != nil || identity.DecodeConfiguration(raw, &approval) != nil || !approval.valid(now) {
		return DiagnosticApproval{}, errDiagnosticApproval
	}
	return approval, nil
}
