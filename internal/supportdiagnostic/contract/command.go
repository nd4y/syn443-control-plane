// Package contract defines the closed support request and immutable command for
// an existing signed route check profile. It holds no keys and performs no I/O.
package contract

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

const (
	Action           = "runtime.diagnostics.route.v1"
	RequestGrant     = "support.route-diagnostic.request"
	MaxDocumentBytes = supportstatus.MaxDocumentBytes
	MaxSignedBytes   = supportstatus.MaxSignedBytes
	MaxInteger       = supportstatus.MaxInteger
	MinTTLSeconds    = supportstatus.MinTTLSeconds
	MaxTTLSeconds    = supportstatus.MaxTTLSeconds
)

var (
	ErrInvalid  = errors.New("invalid_assigned_route_diagnostic")
	deviceID    = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)
	profileID   = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,63}$`)
	contentHash = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// RouteReference names a whole profile and a signed outbound tag. It does not
// contain a target host, network selector, or individual check leaf.
type RouteReference struct {
	PolicyRevision  int64  `json:"policyRevision"`
	ContentHash     string `json:"contentHash"`
	OutboundTag     string `json:"outboundTag"`
	ProfileID       string `json:"profileId"`
	ProfileRevision int64  `json:"profileRevision"`
}

type Request struct {
	SchemaVersion int            `json:"schemaVersion"`
	Action        string         `json:"action"`
	TargetDevice  string         `json:"targetDevice"`
	TTLSeconds    int            `json:"ttlSeconds"`
	RouteRef      RouteReference `json:"routeRef"`
}

// Command commits to the exact reference and original lifetime. The trusted
// producer binds it to the current device key, grant, epoch and floor.
type Command struct {
	SchemaVersion        int            `json:"schemaVersion"`
	Action               string         `json:"action"`
	CommandID            string         `json:"commandId"`
	TargetDevice         string         `json:"targetDevice"`
	KeyThumbprint        string         `json:"keyThumbprint"`
	AuthorizationBinding string         `json:"authorizationBinding"`
	SecurityEpoch        int64          `json:"securityEpoch"`
	RevocationFloor      int64          `json:"revocationFloor"`
	RequestedAtMs        int64          `json:"requestedAtMs"`
	ExpiresAtMs          int64          `json:"expiresAtMs"`
	RouteRef             RouteReference `json:"routeRef"`
}

func (Request) String() string          { return "AssignedRouteDiagnosticRequest([redacted])" }
func (Request) GoString() string        { return "AssignedRouteDiagnosticRequest([redacted])" }
func (RouteReference) String() string   { return "AssignedRouteDiagnosticReference([redacted])" }
func (RouteReference) GoString() string { return "AssignedRouteDiagnosticReference([redacted])" }
func (Command) String() string          { return "AssignedRouteDiagnosticCommand([redacted])" }
func (Command) GoString() string        { return "AssignedRouteDiagnosticCommand([redacted])" }

func positive(value int64) bool { return value > 0 && value <= MaxInteger }

func canonicalDigest(encoded string) bool {
	if len(encoded) != 43 {
		return false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	return err == nil && len(decoded) == 32 && base64.RawURLEncoding.EncodeToString(decoded) == encoded
}

func (ref RouteReference) valid() bool {
	return positive(ref.PolicyRevision) && contentHash.MatchString(ref.ContentHash) && profileID.MatchString(ref.OutboundTag) &&
		profileID.MatchString(ref.ProfileID) && positive(ref.ProfileRevision)
}

func (r Request) Validate() error {
	if r.SchemaVersion != 1 || r.Action != Action || !deviceID.MatchString(r.TargetDevice) ||
		r.TTLSeconds < MinTTLSeconds || r.TTLSeconds > MaxTTLSeconds || !r.RouteRef.valid() {
		return ErrInvalid
	}
	return nil
}

func (c Command) Validate() error {
	if c.SchemaVersion != 1 || c.Action != Action || !deviceID.MatchString(c.TargetDevice) || !c.RouteRef.valid() ||
		!canonicalDigest(c.CommandID) || !canonicalDigest(c.KeyThumbprint) || !canonicalDigest(c.AuthorizationBinding) ||
		!positive(c.SecurityEpoch) || !positive(c.RevocationFloor) || !positive(c.RequestedAtMs) || !positive(c.ExpiresAtMs) {
		return ErrInvalid
	}
	lifetime := c.ExpiresAtMs - c.RequestedAtMs
	if lifetime < MinTTLSeconds*1000 || lifetime > MaxTTLSeconds*1000 || lifetime%1000 != 0 {
		return ErrInvalid
	}
	return nil
}

func ValidateCommandForRequest(c Command, r Request) error {
	if c.Validate() != nil || r.Validate() != nil || c.TargetDevice != r.TargetDevice || c.RouteRef != r.RouteRef ||
		c.ExpiresAtMs-c.RequestedAtMs != int64(r.TTLSeconds)*1000 {
		return ErrInvalid
	}
	return nil
}

// CommandHash sorts object keys at both levels. It only hashes the validated
// closed ASCII and integer representation, with numbers kept at full precision.
// This digest is distinct from the exact (raw) authenticated request digest.
func CommandHash(c Command) (string, error) {
	if c.Validate() != nil {
		return "", ErrInvalid
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return "", ErrInvalid
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var sorted map[string]any
	if decoder.Decode(&sorted) != nil {
		return "", ErrInvalid
	}
	canonical, err := json.Marshal(sorted)
	if err != nil {
		return "", ErrInvalid
	}
	return identity.Hash(canonical), nil
}

func decode(raw []byte, value interface{ Validate() error }) error {
	if len(raw) == 0 || len(raw) > MaxDocumentBytes || identity.Decode(raw, value, true) != nil || value.Validate() != nil {
		return ErrInvalid
	}
	return nil
}

func DecodeRequest(raw []byte) (Request, error) {
	var value Request
	if err := decode(raw, &value); err != nil {
		return Request{}, err
	}
	return value, nil
}

func DecodeCommand(raw []byte) (Command, error) {
	var value Command
	if err := decode(raw, &value); err != nil {
		return Command{}, err
	}
	return value, nil
}
