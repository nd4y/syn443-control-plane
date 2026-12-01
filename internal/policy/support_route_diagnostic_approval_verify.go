package policy

import (
	"crypto/ecdsa"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
)

// VerifySupportRouteDiagnosticApproval verifies the retained first CONFIG
// assertion without signing a new assertion or requiring POLICY issuance.
// Current original operator authority remains an independently trusted input.
func VerifySupportRouteDiagnosticApproval(compact string, command contract.Command, operator contract.OperatorBinding,
	roots map[string]*ecdsa.PublicKey, now time.Time) (contract.ApprovalClaims, error) {
	if !routeDiagnosticTime(now) || !validSupportReconnectRoots(roots) {
		return contract.ApprovalClaims{}, contract.ErrInvalid
	}
	return verifySupportRouteDiagnosticApproval(compact, command, operator, roots, now)
}
