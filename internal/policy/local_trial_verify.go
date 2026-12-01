package policy

import (
	"crypto/ecdsa"

	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

// VerifyLocalTrialPermit verifies only the distinct signed contract and current
// caller-supplied bindings. It creates no ordinary policy/assignment permit,
// issue operation, local consent, one-shot record, native lease or execution.
func VerifyLocalTrialPermit(compact string, expected localtrial.Trial, current localtrial.CurrentBinding,
	clock localtrial.Window, roots map[string]*ecdsa.PublicKey) (localtrial.PermitClaims, error) {
	if len(roots) == 0 || len(roots) > 8 {
		return localtrial.PermitClaims{}, localtrial.ErrInvalid
	}
	for kid, key := range roots {
		// Reuse the existing strict P-256 point validation before ECDSA can see
		// nil, foreign-curve or off-curve operator input. No key is stored here.
		if !identifier.MatchString(kid) || !validSupportReconnectPublicKey(key) {
			return localtrial.PermitClaims{}, localtrial.ErrInvalid
		}
	}
	raw, err := verifiedDocument(compact, roots, localtrial.PermitType, localtrial.MaxSignedBytes)
	if err != nil {
		return localtrial.PermitClaims{}, localtrial.ErrInvalid
	}
	claims, err := localtrial.DecodePermitClaims(raw)
	if err != nil || localtrial.ValidateForCurrent(claims, expected, current, clock) != nil {
		return localtrial.PermitClaims{}, localtrial.ErrInvalid
	}
	return claims, nil
}
