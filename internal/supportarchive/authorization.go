package supportarchive

import (
	"encoding/json"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

const (
	UploadAction     = "diagnostic.archive.upload.v1"
	RequestGrant     = "support.archive.request"
	ApprovalType     = "syn443-support-archive-approval+jws"
	ApprovalAudience = "syn443-support-archive-publisher"
	PermitType       = "syn443-support-archive+jws"
	PermitAudience   = "syn443-support-archive"
	MinTTLSeconds    = supportstatus.MinTTLSeconds
	MaxTTLSeconds    = supportstatus.MaxTTLSeconds
	MaxDocumentBytes = supportstatus.MaxDocumentBytes
	MaxSignedBytes   = supportstatus.MaxSignedBytes
)

// Distinct types share the established LOG-07 field layouts, never its purpose.
// No method here verifies a signature, authorizes transport or proves consent.
type Request supportstatus.Request
type Command supportstatus.Command
type ApprovalClaims supportstatus.ReconnectApprovalClaims
type PermitClaims supportstatus.PermitClaims

// LiveBinding and OperatorBinding are independently verified current server
// inputs. They never come from a device confirmation or a generic setting.
type LiveBinding supportstatus.ReconnectBinding
type OperatorBinding supportstatus.ReconnectOperatorBinding

// DeviceConfirmation declares the exact preview approved by the foreground
// user. Its validity alone proves neither that gesture nor upload authority.
// Deliberately no client timestamp, destination, retention or collection knobs.
type DeviceConfirmation struct {
	SchemaVersion  int    `json:"schemaVersion"`
	Action         string `json:"action"`
	CommandID      string `json:"commandId"`
	RequestHash    string `json:"requestHash"`
	PermitHash     string `json:"permitHash"`
	Decision       string `json:"decision"`
	ZIPSHA256      string `json:"zipSha256"`
	ManifestSHA256 string `json:"manifestSha256"`
	ArchiveBytes   int    `json:"archiveBytes"`
}

func (Request) String() string            { return "ArchiveRequest([redacted])" }
func (Request) GoString() string          { return "ArchiveRequest([redacted])" }
func (Command) String() string            { return "ArchiveCommand([redacted])" }
func (Command) GoString() string          { return "ArchiveCommand([redacted])" }
func (ApprovalClaims) String() string     { return "ArchiveApprovalClaims([unverified,redacted])" }
func (ApprovalClaims) GoString() string   { return "ArchiveApprovalClaims([unverified,redacted])" }
func (PermitClaims) String() string       { return "ArchivePermitClaims([unverified,redacted])" }
func (PermitClaims) GoString() string     { return "ArchivePermitClaims([unverified,redacted])" }
func (LiveBinding) String() string        { return "ArchiveLiveBinding([redacted])" }
func (LiveBinding) GoString() string      { return "ArchiveLiveBinding([redacted])" }
func (OperatorBinding) String() string    { return "ArchiveOperatorBinding([redacted])" }
func (OperatorBinding) GoString() string  { return "ArchiveOperatorBinding([redacted])" }
func (DeviceConfirmation) String() string { return "ArchiveDeviceConfirmation([unverified,redacted])" }
func (DeviceConfirmation) GoString() string {
	return "ArchiveDeviceConfirmation([unverified,redacted])"
}

func authorizationTime(value int64) bool { return value > 0 && value <= maxWireInt }

func (r Request) Validate() error {
	if r.SchemaVersion != 1 || r.Action != UploadAction || !ciphertextDeviceID.MatchString(r.TargetDevice) ||
		r.TTLSeconds < MinTTLSeconds || r.TTLSeconds > MaxTTLSeconds {
		return ErrInvalid
	}
	return nil
}
func (c Command) Validate() error {
	if c.SchemaVersion != 1 || c.Action != UploadAction || !ciphertextDigestID.MatchString(c.CommandID) ||
		!ciphertextDeviceID.MatchString(c.TargetDevice) || !ciphertextDigestID.MatchString(c.KeyThumbprint) ||
		!ciphertextDigestID.MatchString(c.AuthorizationBinding) || !authorizationTime(c.SecurityEpoch) ||
		!authorizationTime(c.RevocationFloor) || !authorizationTime(c.RequestedAtMs) || !authorizationTime(c.ExpiresAtMs) {
		return ErrInvalid
	}
	lifetime := c.ExpiresAtMs - c.RequestedAtMs
	if lifetime < MinTTLSeconds*1000 || lifetime > MaxTTLSeconds*1000 || lifetime%1000 != 0 {
		return ErrInvalid
	}
	return nil
}
func ValidateCommandForRequest(c Command, r Request) error {
	if c.Validate() != nil || r.Validate() != nil || c.TargetDevice != r.TargetDevice ||
		c.ExpiresAtMs-c.RequestedAtMs != int64(r.TTLSeconds)*1000 {
		return ErrInvalid
	}
	return nil
}
func (a ApprovalClaims) Validate() error {
	if a.SchemaVersion != 1 || a.Audience != ApprovalAudience || !ciphertextDigestID.MatchString(a.CommandID) ||
		!ciphertextDigestID.MatchString(a.RequestHash) || !ciphertextDigestID.MatchString(a.RequestedBy) ||
		!authorizationTime(a.RequestGrantIncarnation) || !authorizationTime(a.ApprovedAtMs) || !authorizationTime(a.ExpiresAtMs) ||
		a.ExpiresAtMs <= a.ApprovedAtMs || a.ExpiresAtMs-a.ApprovedAtMs > MaxTTLSeconds*1000 {
		return ErrInvalid
	}
	return nil
}
func (p PermitClaims) Validate() error {
	if p.SchemaVersion != 1 || p.Audience != PermitAudience || p.Scope != UploadAction ||
		!ciphertextDigestID.MatchString(p.CommandID) || !ciphertextDigestID.MatchString(p.RequestHash) ||
		!ciphertextDeviceID.MatchString(p.TargetDevice) || !ciphertextDigestID.MatchString(p.KeyThumbprint) ||
		!ciphertextDigestID.MatchString(p.AuthorizationBinding) || !authorizationTime(p.SecurityEpoch) ||
		!authorizationTime(p.RevocationFloor) || !authorizationTime(p.RequestedAtMs) || !authorizationTime(p.IssuedAtMs) ||
		!authorizationTime(p.ExpiresAtMs) || p.IssuedAtMs < p.RequestedAtMs || p.ExpiresAtMs <= p.IssuedAtMs ||
		p.ExpiresAtMs-p.RequestedAtMs > MaxTTLSeconds*1000 {
		return ErrInvalid
	}
	return nil
}
func (c DeviceConfirmation) Validate() error {
	if c.SchemaVersion != 1 || c.Action != UploadAction || !ciphertextDigestID.MatchString(c.CommandID) ||
		!ciphertextDigestID.MatchString(c.RequestHash) || !ciphertextDigestID.MatchString(c.PermitHash) || c.Decision != "approved" ||
		!digest.MatchString(c.ZIPSHA256) || !digest.MatchString(c.ManifestSHA256) || c.ArchiveBytes < 22 || c.ArchiveBytes > MaxArchiveBytes {
		return ErrInvalid
	}
	return nil
}

// Only validated closed ASCII/integer models reach this sorted-key encoding.
// It is not a general JSON canonicalization or an exact raw proof-body digest.
func authorizationHash(value any) string {
	raw, _ := json.Marshal(value)
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(raw, &fields)
	canonical, _ := json.Marshal(fields)
	return identity.Hash(canonical)
}
func CommandHash(c Command) (string, error) {
	if c.Validate() != nil {
		return "", ErrInvalid
	}
	return authorizationHash(c), nil
}
func ConfirmationHash(c DeviceConfirmation) (string, error) {
	if c.Validate() != nil {
		return "", ErrInvalid
	}
	return authorizationHash(c), nil
}

// ValidateApprovalForCommand checks the original exact requester incarnation.
// The caller must separately establish trusted CONFIG signature and current ACL.
func ValidateApprovalForCommand(a ApprovalClaims, c Command, operator OperatorBinding, nowMs int64) error {
	hash, err := CommandHash(c)
	if err != nil || a.Validate() != nil || !authorizationTime(nowMs) || !authorizationTime(operator.UntilMs) ||
		nowMs >= operator.UntilMs || nowMs < a.ApprovedAtMs || nowMs >= a.ExpiresAtMs ||
		a.CommandID != c.CommandID || a.RequestHash != hash || a.RequestedBy != operator.RequesterHash ||
		a.RequestGrantIncarnation != operator.GrantIncarnation || a.ApprovedAtMs < c.RequestedAtMs ||
		a.ExpiresAtMs > c.ExpiresAtMs || a.ExpiresAtMs > operator.UntilMs {
		return ErrInvalid
	}
	return nil
}

// ValidatePermitForCommand validates claims only. No signature/root, current
// device authority or foreground possession is inferred from these objects.
func ValidatePermitForCommand(p PermitClaims, c Command, live LiveBinding, nowMs int64) error {
	hash, err := CommandHash(c)
	if err != nil || p.Validate() != nil || !authorizationTime(nowMs) || !authorizationTime(live.UntilMs) ||
		nowMs < p.IssuedAtMs || nowMs >= p.ExpiresAtMs || p.ExpiresAtMs > c.ExpiresAtMs || p.ExpiresAtMs > live.UntilMs ||
		p.CommandID != c.CommandID || p.RequestHash != hash || p.RequestedAtMs != c.RequestedAtMs ||
		p.TargetDevice != c.TargetDevice || p.TargetDevice != live.TargetDevice ||
		p.KeyThumbprint != c.KeyThumbprint || p.KeyThumbprint != live.KeyThumbprint ||
		p.AuthorizationBinding != c.AuthorizationBinding || p.AuthorizationBinding != live.AuthorizationBinding ||
		p.SecurityEpoch != c.SecurityEpoch || p.SecurityEpoch != live.SecurityEpoch ||
		p.RevocationFloor != c.RevocationFloor || p.RevocationFloor != live.RevocationFloor {
		return ErrInvalid
	}
	return nil
}

// ValidatePermitAuthority compares first retained claims with the current
// original authority. Signatures and first-assertion provenance are separate.
func ValidatePermitAuthority(p PermitClaims, a ApprovalClaims, c Command, live LiveBinding, operator OperatorBinding, nowMs int64) error {
	if ValidateApprovalForCommand(a, c, operator, nowMs) != nil || ValidatePermitForCommand(p, c, live, nowMs) != nil ||
		p.IssuedAtMs < a.ApprovedAtMs || p.ExpiresAtMs > a.ExpiresAtMs {
		return ErrInvalid
	}
	return nil
}
func ValidateIssuance(p PermitClaims, a ApprovalClaims, c Command, live LiveBinding, operator OperatorBinding, nowMs int64) error {
	if ValidatePermitAuthority(p, a, c, live, operator, nowMs) != nil || p.IssuedAtMs != nowMs || nowMs-a.ApprovedAtMs > 180_000 {
		return ErrInvalid
	}
	return nil
}

// ValidateConfirmationForCommand requires the digest of the original separately
// verified compact permit, current original operator grant and device authority.
// Approval and permit must be the first retained assertions for this command;
// a newly signed approval cannot replace the original requester incarnation.
// A valid declaration is not evidence of foreground possession or user consent.
func ValidateConfirmationForCommand(confirmation DeviceConfirmation, p PermitClaims, a ApprovalClaims, c Command,
	live LiveBinding, operator OperatorBinding, permitHash string, nowMs int64) error {
	if confirmation.Validate() != nil || ValidatePermitAuthority(p, a, c, live, operator, nowMs) != nil ||
		!ciphertextDigestID.MatchString(permitHash) || confirmation.PermitHash != permitHash ||
		confirmation.CommandID != c.CommandID || confirmation.RequestHash != p.RequestHash {
		return ErrInvalid
	}
	return nil
}

// ValidateConfirmedArchive binds the exact supplied ZIP and manifest bytes to
// the declaration and existing remote allowlist verifier. nowMs is trusted server
// time sampled after input read. A future caller must recheck the same authority
// and deadline after verification and at commit; this pure model performs no I/O.
func ValidateConfirmedArchive(raw, manifest []byte, confirmation DeviceConfirmation, p PermitClaims, a ApprovalClaims, c Command,
	live LiveBinding, operator OperatorBinding, permitHash string, nowMs int64) (Frame, error) {
	if ValidateConfirmationForCommand(confirmation, p, a, c, live, operator, permitHash, nowMs) != nil ||
		len(raw) != confirmation.ArchiveBytes || len(manifest) == 0 || len(manifest) > MaxManifestBytes ||
		hash(raw) != confirmation.ZIPSHA256 || hash(manifest) != confirmation.ManifestSHA256 {
		return Frame{}, ErrInvalid
	}
	return VerifyRemoteFrame(raw, confirmation.ZIPSHA256, manifest)
}

// Every wire member is mandatory and validates to a nonzero value. The existing
// identity decoder rejects duplicates, case-folded/unknown keys and trailing data.
func decodeAuthorization(raw []byte, value interface{ Validate() error }) error {
	if len(raw) == 0 || len(raw) > MaxDocumentBytes || identity.Decode(raw, value, true) != nil || value.Validate() != nil {
		return ErrInvalid
	}
	return nil
}
func DecodeRequest(raw []byte) (Request, error) {
	var value Request
	err := decodeAuthorization(raw, &value)
	return value, err
}
func DecodeCommand(raw []byte) (Command, error) {
	var value Command
	err := decodeAuthorization(raw, &value)
	return value, err
}
func DecodeApprovalClaims(raw []byte) (ApprovalClaims, error) {
	var value ApprovalClaims
	err := decodeAuthorization(raw, &value)
	return value, err
}
func DecodePermitClaims(raw []byte) (PermitClaims, error) {
	var value PermitClaims
	err := decodeAuthorization(raw, &value)
	return value, err
}
func DecodeDeviceConfirmation(raw []byte) (DeviceConfirmation, error) {
	var value DeviceConfirmation
	err := decodeAuthorization(raw, &value)
	return value, err
}
