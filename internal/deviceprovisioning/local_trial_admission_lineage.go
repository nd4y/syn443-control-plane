package deviceprovisioning

import (
	"encoding/json"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

// This commitment is calculated only after independent receipt authentication.
// It is neither retained proof custody nor authority for CONFIG or delivery.
// The exact original proof/token remain transient and never enter SQL or audit.
func encodeLocalTrialOriginalReceipt(receipt invitation.Receipt) ([]byte, error) {
	if receipt.AcceptedAt < 1 || receipt.AcceptedAt > localtrial.MaxInteger/1000 ||
		len(receipt.Token) < 24 || len(receipt.Token) > 16384 || len(receipt.Proof) == 0 || len(receipt.Proof) > 8192 ||
		len(receipt.URI) == 0 || len(receipt.URI) > 2048 || len(receipt.Body) == 0 || len(receipt.Body) > 2048 {
		return nil, enrollment.ErrDenied
	}
	raw, err := json.Marshal(receipt)
	if err != nil || len(raw) > localTrialOriginalReceiptMax {
		clear(raw)
		return nil, enrollment.ErrDenied
	}
	return raw, nil
}

func localTrialOriginalReceiptHash(receipt invitation.Receipt) (string, error) {
	raw, err := encodeLocalTrialOriginalReceipt(receipt)
	if err != nil {
		return "", err
	}
	defer clear(raw)
	return identity.Hash(raw), nil
}
