package policy

import (
	"crypto/ecdsa"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportarchive"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

// VerifiedSupportArchivePermit is server-side proof-chain metadata. Neither
// original CONFIG token nor requester proof is returned. This is not a device
// payload, upload authorization, foreground consent or persistence receipt.
type VerifiedSupportArchivePermit struct {
	Claims       supportarchive.PermitClaims
	PermitHash   string
	ApprovalHash string
}

func (VerifiedSupportArchivePermit) String() string {
	return "VerifiedSupportArchivePermit([redacted])"
}
func (VerifiedSupportArchivePermit) GoString() string {
	return "VerifiedSupportArchivePermit([redacted])"
}
func validSupportArchiveTime(now time.Time) bool {
	return !now.Before(time.UnixMilli(1)) && !now.After(time.UnixMilli(supportstatus.MaxInteger))
}

// IssueSupportArchiveApproval seals CONFIG's original scoped decision. The
// caller must reopen the protected request and hold its current exact original
// requester grant. The resulting CONFIG assertion stays with trusted servers;
// it does not claim that a device user has approved an archive upload.
func IssueSupportArchiveApproval(command supportarchive.Command, operator supportarchive.OperatorBinding,
	kid string, key *ecdsa.PrivateKey, now time.Time) (string, error) {
	if !validSupportArchiveTime(now) || !validSupportReconnectSigner(key) {
		return "", supportarchive.ErrInvalid
	}
	requestHash, err := supportarchive.CommandHash(command)
	if err != nil {
		return "", supportarchive.ErrInvalid
	}
	approval := supportarchive.ApprovalClaims{SchemaVersion: 1, Audience: supportarchive.ApprovalAudience,
		CommandID: command.CommandID, RequestHash: requestHash, RequestedBy: operator.RequesterHash,
		RequestGrantIncarnation: operator.GrantIncarnation, ApprovedAtMs: now.UnixMilli(),
		ExpiresAtMs: min(command.ExpiresAtMs, operator.UntilMs)}
	if supportarchive.ValidateApprovalForCommand(approval, command, operator, now.UnixMilli()) != nil {
		return "", supportarchive.ErrInvalid
	}
	compact, err := signSupportStatusClaims(approval, kid, supportarchive.ApprovalType, key)
	if err != nil {
		return "", supportarchive.ErrInvalid
	}
	return compact, nil
}

// VerifySupportArchiveApproval checks the CONFIG signature and original scoped
// requester incarnation against separately trusted current authority inputs.
// It is a server-side operation, not a new Android payload or grant source.
func VerifySupportArchiveApproval(compact string, command supportarchive.Command, operator supportarchive.OperatorBinding,
	configRoots map[string]*ecdsa.PublicKey, now time.Time) (supportarchive.ApprovalClaims, error) {
	if !validSupportArchiveTime(now) || !validSupportReconnectRoots(configRoots) {
		return supportarchive.ApprovalClaims{}, supportarchive.ErrInvalid
	}
	raw, err := verifiedDocument(compact, configRoots, supportarchive.ApprovalType, supportarchive.MaxSignedBytes)
	if err != nil {
		return supportarchive.ApprovalClaims{}, supportarchive.ErrInvalid
	}
	approval, err := supportarchive.DecodeApprovalClaims(raw)
	if err != nil || supportarchive.ValidateApprovalForCommand(approval, command, operator, now.UnixMilli()) != nil {
		return supportarchive.ApprovalClaims{}, supportarchive.ErrInvalid
	}
	return approval, nil
}

// IssueSupportArchivePermit verifies the first CONFIG approval before POLICY
// signs. Key IDs and public points must be distinct from every CONFIG root.
// The caller must persist the first compact unchanged; re-signing is not retry
// storage and cannot establish first-assertion provenance or local user consent.
func IssueSupportArchivePermit(command supportarchive.Command, firstApproval string, configRoots map[string]*ecdsa.PublicKey,
	kid string, policyKey *ecdsa.PrivateKey, live supportarchive.LiveBinding, operator supportarchive.OperatorBinding,
	now time.Time) (string, error) {
	if !validSupportArchiveTime(now) || !validSupportReconnectSigner(policyKey) || !validSupportReconnectRoots(configRoots) {
		return "", supportarchive.ErrInvalid
	}
	if _, overlaps := configRoots[kid]; overlaps {
		return "", supportarchive.ErrInvalid
	}
	for _, configKey := range configRoots {
		if policyKey.PublicKey.Equal(configKey) {
			return "", supportarchive.ErrInvalid
		}
	}
	approval, err := VerifySupportArchiveApproval(firstApproval, command, operator, configRoots, now)
	if err != nil {
		return "", supportarchive.ErrInvalid
	}
	permit := supportarchive.PermitClaims{SchemaVersion: 1, Audience: supportarchive.PermitAudience, Scope: supportarchive.UploadAction,
		CommandID: command.CommandID, RequestHash: approval.RequestHash, TargetDevice: command.TargetDevice,
		KeyThumbprint: command.KeyThumbprint, AuthorizationBinding: command.AuthorizationBinding,
		SecurityEpoch: command.SecurityEpoch, RevocationFloor: command.RevocationFloor, RequestedAtMs: command.RequestedAtMs,
		IssuedAtMs: now.UnixMilli(), ExpiresAtMs: min(command.ExpiresAtMs, approval.ExpiresAtMs, live.UntilMs, operator.UntilMs)}
	if supportarchive.ValidateIssuance(permit, approval, command, live, operator, now.UnixMilli()) != nil {
		return "", supportarchive.ErrInvalid
	}
	compact, err := signSupportStatusClaims(permit, kid, supportarchive.PermitType, policyKey)
	if err != nil {
		return "", supportarchive.ErrInvalid
	}
	return compact, nil
}

func distinctSupportArchiveRoots(configRoots, policyRoots map[string]*ecdsa.PublicKey) bool {
	if !validSupportReconnectRoots(configRoots) || !validSupportReconnectRoots(policyRoots) {
		return false
	}
	for kid, configKey := range configRoots {
		if _, overlaps := policyRoots[kid]; overlaps {
			return false
		}
		for _, policyKey := range policyRoots {
			if configKey.Equal(policyKey) {
				return false
			}
		}
	}
	return true
}

// VerifySupportArchivePermit verifies both retained compacts against separate
// current CONFIG/POLICY trust sets, then the exact original/current authority.
// The caller loads firstApproval and compact from immutable trusted custody;
// a newer approval is not a substitute. CONFIG material stays server-side.
// Transport, device possession, foreground preview/consent and post-I/O/commit
// authority revalidation remain mandatory independent caller boundaries.
func VerifySupportArchivePermit(compact, firstApproval string, command supportarchive.Command,
	live supportarchive.LiveBinding, operator supportarchive.OperatorBinding,
	configRoots, policyRoots map[string]*ecdsa.PublicKey, now time.Time) (VerifiedSupportArchivePermit, error) {
	if !validSupportArchiveTime(now) || !distinctSupportArchiveRoots(configRoots, policyRoots) {
		return VerifiedSupportArchivePermit{}, supportarchive.ErrInvalid
	}
	approval, err := VerifySupportArchiveApproval(firstApproval, command, operator, configRoots, now)
	if err != nil {
		return VerifiedSupportArchivePermit{}, supportarchive.ErrInvalid
	}
	raw, err := verifiedDocument(compact, policyRoots, supportarchive.PermitType, supportarchive.MaxSignedBytes)
	if err != nil {
		return VerifiedSupportArchivePermit{}, supportarchive.ErrInvalid
	}
	permit, err := supportarchive.DecodePermitClaims(raw)
	if err != nil || supportarchive.ValidatePermitAuthority(permit, approval, command, live, operator, now.UnixMilli()) != nil {
		return VerifiedSupportArchivePermit{}, supportarchive.ErrInvalid
	}
	return VerifiedSupportArchivePermit{Claims: permit, PermitHash: identity.Hash([]byte(compact)),
		ApprovalHash: identity.Hash([]byte(firstApproval))}, nil
}
