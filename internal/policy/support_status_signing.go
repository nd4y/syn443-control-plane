package policy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/json"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

// IssueSupportStatusApproval seals a CONFIG worker's decision for one immutable
// command. Its caller must verify the stored request and current administrator grant.
func IssueSupportStatusApproval(command supportstatus.Command, requester, kid string,
	key *ecdsa.PrivateKey, authorityUntilMs int64, now time.Time) (string, error) {
	requestHash, err := supportstatus.RequestHash(command)
	if err != nil {
		return "", supportstatus.ErrInvalid
	}
	approval := supportstatus.ApprovalClaims{
		SchemaVersion: 1,
		Audience:      supportstatus.ApprovalAudience,
		CommandID:     command.CommandID,
		RequestHash:   requestHash,
		RequestedBy:   requester,
		ApprovedAtMs:  now.UnixMilli(),
		ExpiresAtMs:   min(command.ExpiresAtMs, authorityUntilMs),
	}
	if supportstatus.ValidateApprovalForCommand(approval, command, now.UnixMilli()) != nil {
		return "", supportstatus.ErrInvalid
	}
	return signSupportStatusClaims(approval, kid, supportstatus.ApprovalType, key)
}

// VerifySupportStatusApproval verifies the CONFIG assertion and original actor.
// Current device, key and grant authority are checked by the caller.
func VerifySupportStatusApproval(compact string, command supportstatus.Command,
	requester string, configRoots map[string]*ecdsa.PublicKey, now time.Time) (supportstatus.ApprovalClaims, error) {
	raw, err := verifiedDocument(compact, configRoots, supportstatus.ApprovalType, supportstatus.MaxSignedBytes)
	if err != nil {
		return supportstatus.ApprovalClaims{}, supportstatus.ErrInvalid
	}
	approval, err := supportstatus.DecodeApprovalClaims(raw)
	if err != nil || approval.RequestedBy != requester ||
		supportstatus.ValidateApprovalForCommand(approval, command, now.UnixMilli()) != nil {
		return supportstatus.ApprovalClaims{}, supportstatus.ErrInvalid
	}
	return approval, nil
}

// IssueSupportStatusPermit verifies the CONFIG approval before sealing an offer
// with the separate POLICY key. Its caller supplies the current authority limit.
func IssueSupportStatusPermit(command supportstatus.Command, requester, approvalToken string,
	configRoots map[string]*ecdsa.PublicKey, kid string, policyKey *ecdsa.PrivateKey,
	authorityUntilMs int64, now time.Time) (string, error) {
	if policyKey == nil || policyKey.Curve != elliptic.P256() {
		return "", supportstatus.ErrInvalid
	}
	for _, configKey := range configRoots {
		if configKey != nil && policyKey.PublicKey.Equal(configKey) {
			return "", supportstatus.ErrInvalid
		}
	}
	approval, err := VerifySupportStatusApproval(approvalToken, command, requester, configRoots, now)
	if err != nil {
		return "", err
	}
	permit := supportstatus.PermitClaims{
		SchemaVersion:        1,
		Audience:             supportstatus.PermitAudience,
		Scope:                supportstatus.Action,
		CommandID:            command.CommandID,
		RequestHash:          approval.RequestHash,
		TargetDevice:         command.TargetDevice,
		KeyThumbprint:        command.KeyThumbprint,
		AuthorizationBinding: command.AuthorizationBinding,
		SecurityEpoch:        command.SecurityEpoch,
		RevocationFloor:      command.RevocationFloor,
		RequestedAtMs:        command.RequestedAtMs,
		IssuedAtMs:           now.UnixMilli(),
		ExpiresAtMs:          min(command.ExpiresAtMs, approval.ExpiresAtMs, authorityUntilMs),
	}
	if supportstatus.ValidatePermitForCommand(permit, command, now.UnixMilli()) != nil {
		return "", supportstatus.ErrInvalid
	}
	return signSupportStatusClaims(permit, kid, supportstatus.PermitType, policyKey)
}

// VerifySupportStatusPermit checks the signed offer against the immutable
// command and the POLICY trust roots. Live authority and local consent are separate checks.
func VerifySupportStatusPermit(compact string, command supportstatus.Command,
	policyRoots map[string]*ecdsa.PublicKey, now time.Time) (supportstatus.PermitClaims, error) {
	raw, err := verifiedDocument(compact, policyRoots, supportstatus.PermitType, supportstatus.MaxSignedBytes)
	if err != nil {
		return supportstatus.PermitClaims{}, supportstatus.ErrInvalid
	}
	permit, err := supportstatus.DecodePermitClaims(raw)
	if err != nil || supportstatus.ValidatePermitForCommand(permit, command, now.UnixMilli()) != nil {
		return supportstatus.PermitClaims{}, supportstatus.ErrInvalid
	}
	return permit, nil
}

func signSupportStatusClaims(claims any, kid, kind string, key *ecdsa.PrivateKey) (string, error) {
	if key == nil || key.Curve != elliptic.P256() || !identifier.MatchString(kid) {
		return "", supportstatus.ErrInvalid
	}
	raw, err := json.Marshal(claims)
	if err != nil {
		return "", supportstatus.ErrInvalid
	}
	body, err := Canonical(raw)
	if err != nil || len(body) > supportstatus.MaxDocumentBytes {
		return "", supportstatus.ErrInvalid
	}
	compact, err := signDocument(body, kid, kind, key)
	if err != nil || len(compact) > supportstatus.MaxSignedBytes {
		return "", supportstatus.ErrInvalid
	}
	return compact, nil
}
