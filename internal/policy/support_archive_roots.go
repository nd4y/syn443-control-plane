package policy

import (
	"crypto/ecdsa"
	"math/big"

	"github.com/nd4y/syn443-control-plane/internal/supportarchive"
)

// CopySupportArchiveRoots validates the same distinct trust sets as the full
// archive verifier and takes private copies of their maps and public points.
// Callers can pin installation without trusting mutable caller-owned maps.
func CopySupportArchiveRoots(config, policy map[string]*ecdsa.PublicKey) (map[string]*ecdsa.PublicKey, map[string]*ecdsa.PublicKey, error) {
	if !distinctSupportArchiveRoots(config, policy) {
		return nil, nil, supportarchive.ErrInvalid
	}
	copyRoots := func(src map[string]*ecdsa.PublicKey) map[string]*ecdsa.PublicKey {
		dst := make(map[string]*ecdsa.PublicKey, len(src))
		for id, key := range src {
			dst[id] = &ecdsa.PublicKey{Curve: key.Curve, X: new(big.Int).Set(key.X), Y: new(big.Int).Set(key.Y)}
		}
		return dst
	}
	return copyRoots(config), copyRoots(policy), nil
}
