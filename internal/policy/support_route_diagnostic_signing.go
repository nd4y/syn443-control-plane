package policy

import (
	"crypto/ecdsa"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
)

func routeDiagnosticTime(now time.Time) bool {
	return !now.Before(time.UnixMilli(1)) && !now.After(time.UnixMilli(contract.MaxInteger))
}

// IssueSupportRouteDiagnosticApproval expects the independently authenticated
// original request and its current exact operator grant. Retain this first
// CONFIG assertion in server custody. It is not a device document.
func IssueSupportRouteDiagnosticApproval(c contract.Command, operator contract.OperatorBinding,
	kid string, key *ecdsa.PrivateKey, now time.Time) (string, error) {
	if !routeDiagnosticTime(now) || !validSupportReconnectSigner(key) {
		return "", contract.ErrInvalid
	}
	hash, err := contract.CommandHash(c)
	if err != nil {
		return "", contract.ErrInvalid
	}
	approval := contract.ApprovalClaims{SchemaVersion: 1, Audience: contract.ApprovalAudience,
		CommandID: c.CommandID, RequestHash: hash, RequestedBy: operator.RequesterHash,
		RequestGrantIncarnation: operator.GrantIncarnation, ApprovedAtMs: now.UnixMilli(),
		ExpiresAtMs: min(c.ExpiresAtMs, operator.UntilMs)}
	if contract.ValidateApprovalForCommand(approval, c, operator, now.UnixMilli()) != nil {
		return "", contract.ErrInvalid
	}
	compact, err := signSupportStatusClaims(approval, kid, contract.ApprovalType, key)
	if err != nil {
		return "", contract.ErrInvalid
	}
	return compact, nil
}

func verifySupportRouteDiagnosticApproval(compact string, c contract.Command, operator contract.OperatorBinding,
	roots map[string]*ecdsa.PublicKey, now time.Time) (contract.ApprovalClaims, error) {
	raw, err := verifiedDocument(compact, roots, contract.ApprovalType, contract.MaxSignedBytes)
	if err != nil {
		return contract.ApprovalClaims{}, contract.ErrInvalid
	}
	approval, err := contract.DecodeApprovalClaims(raw)
	if err != nil || contract.ValidateApprovalForCommand(approval, c, operator, now.UnixMilli()) != nil {
		return contract.ApprovalClaims{}, contract.ErrInvalid
	}
	return approval, nil
}

func separateRouteDiagnosticKeys(roots map[string]*ecdsa.PublicKey, kid string, key *ecdsa.PublicKey) bool {
	for configID, configKey := range roots {
		if kid == configID || key.Equal(configKey) {
			return false
		}
	}
	return true
}

// IssueSupportRouteDiagnosticPermit expects the first CONFIG assertion and
// live binding built from the independently verified active publication and
// current authorization. The outer transaction keeps the first POLICY bytes.
func IssueSupportRouteDiagnosticPermit(c contract.Command, firstApproval string, roots map[string]*ecdsa.PublicKey,
	live contract.LiveBinding, operator contract.OperatorBinding, kid string, key *ecdsa.PrivateKey, now time.Time) (string, error) {
	if !routeDiagnosticTime(now) || !validSupportReconnectSigner(key) || !validSupportReconnectRoots(roots) ||
		!separateRouteDiagnosticKeys(roots, kid, &key.PublicKey) {
		return "", contract.ErrInvalid
	}
	a, err := verifySupportRouteDiagnosticApproval(firstApproval, c, operator, roots, now)
	if err != nil {
		return "", contract.ErrInvalid
	}
	p := contract.PermitClaims{SchemaVersion: 1, Audience: contract.PermitAudience, Scope: contract.Action,
		CommandID: c.CommandID, RequestHash: a.RequestHash, TargetDevice: c.TargetDevice, KeyThumbprint: c.KeyThumbprint,
		AuthorizationBinding: c.AuthorizationBinding, SecurityEpoch: c.SecurityEpoch, RevocationFloor: c.RevocationFloor,
		RequestedAtMs: c.RequestedAtMs, IssuedAtMs: now.UnixMilli(), ExpiresAtMs: min(a.ExpiresAtMs, live.UntilMs)}
	if contract.ValidateIssuance(p, a, c, live, operator, now.UnixMilli()) != nil {
		return "", contract.ErrInvalid
	}
	compact, err := signSupportStatusClaims(p, kid, contract.PermitType, key)
	if err != nil {
		return "", contract.ErrInvalid
	}
	return compact, nil
}

// VerifySupportRouteDiagnosticPermit is the server-side check of both first
// signatures. Authorization and an active route remain current inputs. The
// client must additionally bind its own current foreground owner before use.
func VerifySupportRouteDiagnosticPermit(firstPermit, firstApproval string, c contract.Command, live contract.LiveBinding,
	operator contract.OperatorBinding, configRoots, policyRoots map[string]*ecdsa.PublicKey, now time.Time) (contract.PermitClaims, error) {
	if !routeDiagnosticTime(now) || !validSupportReconnectRoots(configRoots) || !validSupportReconnectRoots(policyRoots) {
		return contract.PermitClaims{}, contract.ErrInvalid
	}
	for kid, key := range policyRoots {
		if !separateRouteDiagnosticKeys(configRoots, kid, key) {
			return contract.PermitClaims{}, contract.ErrInvalid
		}
	}
	a, err := verifySupportRouteDiagnosticApproval(firstApproval, c, operator, configRoots, now)
	if err != nil {
		return contract.PermitClaims{}, contract.ErrInvalid
	}
	raw, err := verifiedDocument(firstPermit, policyRoots, contract.PermitType, contract.MaxSignedBytes)
	if err != nil {
		return contract.PermitClaims{}, contract.ErrInvalid
	}
	p, err := contract.DecodePermitClaims(raw)
	if err != nil || contract.ValidatePermitAuthority(p, a, c, live, operator, now.UnixMilli()) != nil {
		return contract.PermitClaims{}, contract.ErrInvalid
	}
	return p, nil
}

// VerifySupportRouteDiagnosticResult verifies both retained signatures and a
// confined result against the same exact current command. The receiver must
// separately authenticate transport and session, write the first result
// atomically with audit, and recheck the authorization window at commit.
func VerifySupportRouteDiagnosticResult(raw []byte, firstPermit, firstApproval string, c contract.Command, live contract.LiveBinding,
	operator contract.OperatorBinding, configRoots, policyRoots map[string]*ecdsa.PublicKey, now time.Time) (contract.Result, error) {
	result, err := contract.DecodeResult(raw)
	if err != nil {
		return contract.Result{}, contract.ErrInvalid
	}
	p, err := VerifySupportRouteDiagnosticPermit(firstPermit, firstApproval, c, live, operator, configRoots, policyRoots, now)
	if err != nil || result.MatchVerifiedPermit(p, identity.Hash([]byte(firstPermit)), live.CheckCount) != nil {
		return contract.Result{}, contract.ErrInvalid
	}
	return result, nil
}
