package contract

import (
	"encoding/base64"
	"encoding/json"
	"strings"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

const (
	DeviceOfferPath  = "/v1/device/support-route-diagnostic/offer"
	DeviceResultPath = "/v1/device/support-route-diagnostic/result"
	MaxOfferBytes    = 4096
)

// DeviceOffer carries only the immutable command and the first compact POLICY
// assertion. A receiver must still verify that assertion against current state.
type DeviceOffer struct {
	Command Command `json:"command"`
	Permit  string  `json:"permit"`
}

// DeviceReceipt identifies the first accepted result for the command. The raw
// result digest lets an explicit retry distinguish a response for other bytes.
type DeviceReceipt struct {
	SchemaVersion int    `json:"schemaVersion"`
	Action        string `json:"action"`
	CommandID     string `json:"commandId"`
	RequestHash   string `json:"requestHash"`
	ResultHash    string `json:"resultHash"`
	AcceptedAtMs  int64  `json:"acceptedAtMs"`
}

func (DeviceOffer) String() string     { return "AssignedRouteDeviceOffer([redacted])" }
func (DeviceOffer) GoString() string   { return "AssignedRouteDeviceOffer([redacted])" }
func (DeviceReceipt) String() string   { return "AssignedRouteDeviceReceipt([redacted])" }
func (DeviceReceipt) GoString() string { return "AssignedRouteDeviceReceipt([redacted])" }

func (o DeviceOffer) Validate() error {
	if o.Command.Validate() != nil || len(o.Permit) == 0 || len(o.Permit) > MaxSignedBytes {
		return ErrInvalid
	}
	// Check the compact ES256 wire shape without treating it as a signature.
	segments := strings.Split(o.Permit, ".")
	if len(segments) != 3 {
		return ErrInvalid
	}
	for i, segment := range segments {
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(segment)
		if err != nil || len(decoded) == 0 || base64.RawURLEncoding.EncodeToString(decoded) != segment ||
			i == 2 && len(decoded) != 64 {
			return ErrInvalid
		}
	}
	return nil
}

func DecodeDeviceOfferRequest(raw []byte) error {
	var empty map[string]json.RawMessage
	if len(raw) > MaxDocumentBytes || identity.Decode(raw, &empty, true) != nil || empty == nil || len(empty) != 0 {
		return ErrInvalid
	}
	return nil
}

func DecodeDeviceOffer(raw []byte) (DeviceOffer, error) {
	var offer DeviceOffer
	if len(raw) > MaxOfferBytes || identity.Decode(raw, &offer, true) != nil || offer.Validate() != nil {
		return DeviceOffer{}, ErrInvalid
	}
	return offer, nil
}

func (r DeviceReceipt) Validate() error {
	if r.SchemaVersion != 1 || r.Action != Action || !canonicalDigest(r.CommandID) ||
		!canonicalDigest(r.RequestHash) || !canonicalDigest(r.ResultHash) || !positive(r.AcceptedAtMs) {
		return ErrInvalid
	}
	return nil
}

func DecodeDeviceReceipt(raw []byte) (DeviceReceipt, error) {
	var receipt DeviceReceipt
	if err := decode(raw, &receipt); err != nil {
		return DeviceReceipt{}, err
	}
	return receipt, nil
}

// MatchVerifiedResult requires the first persisted raw bytes and a previously
// verified portable permit. It does not grant dispatch or retry authority.
func (r DeviceReceipt) MatchVerifiedResult(raw []byte, p PermitClaims, originalPermitHash string, checkCount int, nowMs int64) error {
	result, err := DecodeResult(raw)
	if err != nil || r.Validate() != nil || p.Validate() != nil || !positive(nowMs) ||
		nowMs < p.IssuedAtMs || nowMs >= p.ExpiresAtMs ||
		r.AcceptedAtMs < p.IssuedAtMs || r.AcceptedAtMs > nowMs ||
		result.MatchVerifiedPermit(p, originalPermitHash, checkCount) != nil ||
		r.CommandID != result.CommandID || r.RequestHash != result.RequestHash || r.ResultHash != identity.Hash(raw) {
		return ErrInvalid
	}
	return nil
}
