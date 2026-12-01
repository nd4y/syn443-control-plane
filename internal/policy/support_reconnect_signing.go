package policy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

// IssueSupportReconnectApproval seals CONFIG's decision for one immutable
// informational suggestion. The caller must reopen the original protected
// request and supply the current original operator grant from trusted storage.
func IssueSupportReconnectApproval(command supportstatus.ReconnectCommand,
	operator supportstatus.ReconnectOperatorBinding, kid string, key *ecdsa.PrivateKey,
	now time.Time) (string, error) {
	if !validSupportReconnectSigner(key) {
		return "", supportstatus.ErrInvalid
	}
	requestHash, err := supportstatus.ReconnectRequestHash(command)
	if err != nil {
		return "", supportstatus.ErrInvalid
	}
	approval := supportstatus.ReconnectApprovalClaims{
		SchemaVersion:           1,
		Audience:                supportstatus.ReconnectApprovalAudience,
		CommandID:               command.CommandID,
		RequestHash:             requestHash,
		RequestedBy:             operator.RequesterHash,
		RequestGrantIncarnation: operator.GrantIncarnation,
		ApprovedAtMs:            now.UnixMilli(),
		ExpiresAtMs:             min(command.ExpiresAtMs, operator.UntilMs),
	}
	if supportstatus.ValidateReconnectApprovalForCommand(approval, command, operator, now.UnixMilli()) != nil {
		return "", supportstatus.ErrInvalid
	}
	return signSupportStatusClaims(approval, kid, supportstatus.ReconnectApprovalType, key)
}

// VerifySupportReconnectApproval checks the CONFIG signature, immutable
// request and exact current original operator grant. It cannot establish the
// provenance of caller-supplied authority or authorize a transport by itself.
func VerifySupportReconnectApproval(compact string, command supportstatus.ReconnectCommand,
	operator supportstatus.ReconnectOperatorBinding, configRoots map[string]*ecdsa.PublicKey,
	now time.Time) (supportstatus.ReconnectApprovalClaims, error) {
	if !validSupportReconnectRoots(configRoots) {
		return supportstatus.ReconnectApprovalClaims{}, supportstatus.ErrInvalid
	}
	raw, err := verifiedDocument(compact, configRoots, supportstatus.ReconnectApprovalType, supportstatus.MaxSignedBytes)
	if err != nil {
		return supportstatus.ReconnectApprovalClaims{}, supportstatus.ErrInvalid
	}
	approval, err := supportstatus.DecodeReconnectApprovalClaims(raw)
	if err != nil || supportstatus.ValidateReconnectApprovalForCommand(approval, command, operator, now.UnixMilli()) != nil {
		return supportstatus.ReconnectApprovalClaims{}, supportstatus.ErrInvalid
	}
	return approval, nil
}

// IssueSupportReconnectPermit verifies the CONFIG approval before signing with
// a distinct POLICY key. The caller must obtain live and operator from the same
// revalidated authority scope, then persist the first compact permit unchanged;
// this signing primitive does not provide retry storage or extend a lease.
func IssueSupportReconnectPermit(command supportstatus.ReconnectCommand, approvalToken string,
	configRoots map[string]*ecdsa.PublicKey, kid string, policyKey *ecdsa.PrivateKey,
	live supportstatus.ReconnectBinding, operator supportstatus.ReconnectOperatorBinding,
	now time.Time) (string, error) {
	if !validSupportReconnectSigner(policyKey) || !validSupportReconnectRoots(configRoots) {
		return "", supportstatus.ErrInvalid
	}
	for _, configKey := range configRoots {
		if policyKey.PublicKey.Equal(configKey) {
			return "", supportstatus.ErrInvalid
		}
	}
	approval, err := VerifySupportReconnectApproval(approvalToken, command, operator, configRoots, now)
	if err != nil {
		return "", err
	}
	permit := supportstatus.ReconnectPermitClaims{
		SchemaVersion:        1,
		Audience:             supportstatus.ReconnectPermitAudience,
		Scope:                supportstatus.ReconnectAction,
		CommandID:            command.CommandID,
		RequestHash:          approval.RequestHash,
		TargetDevice:         command.TargetDevice,
		KeyThumbprint:        command.KeyThumbprint,
		AuthorizationBinding: command.AuthorizationBinding,
		SecurityEpoch:        command.SecurityEpoch,
		RevocationFloor:      command.RevocationFloor,
		RequestedAtMs:        command.RequestedAtMs,
		IssuedAtMs:           now.UnixMilli(),
		ExpiresAtMs:          min(command.ExpiresAtMs, approval.ExpiresAtMs, live.UntilMs, operator.UntilMs),
	}
	if supportstatus.ValidateReconnectIssuance(permit, approval, command, live, operator, now.UnixMilli()) != nil {
		return "", supportstatus.ErrInvalid
	}
	return signSupportStatusClaims(permit, kid, supportstatus.ReconnectPermitType, policyKey)
}

// VerifySupportReconnectPermit checks the exact POLICY purpose and live holder
// binding. Current original operator authority, authenticated transport and local
// user consent remain separate caller checks. A valid suggestion cannot start,
// stop or reconnect a VPN, and is not a runtime.status.v1 permit.
func VerifySupportReconnectPermit(compact string, command supportstatus.ReconnectCommand,
	live supportstatus.ReconnectBinding, policyRoots map[string]*ecdsa.PublicKey,
	now time.Time) (supportstatus.ReconnectPermitClaims, error) {
	if !validSupportReconnectRoots(policyRoots) {
		return supportstatus.ReconnectPermitClaims{}, supportstatus.ErrInvalid
	}
	raw, err := verifiedDocument(compact, policyRoots, supportstatus.ReconnectPermitType, supportstatus.MaxSignedBytes)
	if err != nil {
		return supportstatus.ReconnectPermitClaims{}, supportstatus.ErrInvalid
	}
	permit, err := supportstatus.DecodeReconnectPermitClaims(raw)
	if err != nil || supportstatus.ValidateReconnectPermitForCommand(permit, command, live, now.UnixMilli()) != nil {
		return supportstatus.ReconnectPermitClaims{}, supportstatus.ErrInvalid
	}
	return permit, nil
}

// A malformed configured key must fail closed before the crypto primitives
// serialize its coordinates. All configured roots are checked, not only kid.
func validSupportReconnectPublicKey(key *ecdsa.PublicKey) bool {
	return key != nil && key.Curve == elliptic.P256() && key.X != nil && key.Y != nil &&
		elliptic.P256().IsOnCurve(key.X, key.Y)
}

func validSupportReconnectRoots(roots map[string]*ecdsa.PublicKey) bool {
	if len(roots) == 0 {
		return false
	}
	for kid, key := range roots {
		if !identifier.MatchString(kid) || !validSupportReconnectPublicKey(key) {
			return false
		}
	}
	return true
}

func validSupportReconnectSigner(key *ecdsa.PrivateKey) bool {
	if key == nil || !validSupportReconnectPublicKey(&key.PublicKey) || key.D == nil ||
		key.D.Sign() <= 0 || key.D.Cmp(elliptic.P256().Params().N) >= 0 {
		return false
	}
	x, y := elliptic.P256().ScalarBaseMult(key.D.Bytes())
	return x.Cmp(key.X) == 0 && y.Cmp(key.Y) == 0
}
