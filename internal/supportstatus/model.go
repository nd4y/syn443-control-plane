// Package supportstatus defines the runtime.status.v1 data contract only.
// Nothing here verifies signatures, authorizes a caller, collects telemetry,
// sends a command, or persists a transition. See docs/support-status-command.md.
package supportstatus

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

const (
	Action                        = "runtime.status.v1"
	RequestGrant                  = "support.status.request"
	GetGrant                      = "support.status.get"
	CancelGrant                   = "support.status.cancel"
	ReadResultGrant               = "support.status.result.read"
	ApprovalType                  = "syn443-support-status-approval+jws"
	ApprovalAudience              = "syn443-support-status-publisher"
	PermitType                    = "syn443-support-status+jws"
	PermitAudience                = "syn443-support-status"
	MaxDocumentBytes              = 1024
	MaxSignedBytes                = 2048
	MaxInteger              int64 = 9007199254740991
	MinTTLSeconds                 = 60
	MaxTTLSeconds                 = 900
	MaxCaptureUncertaintyMs int64 = 50000
	MaxCaptureAgeMs         int64 = 120000
)

var (
	ErrInvalid  = errors.New("invalid_support_status")
	ErrConflict = errors.New("support_status_conflict")
	deviceID    = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)
)

type Request struct {
	SchemaVersion int    `json:"schemaVersion"`
	Action        string `json:"action"`
	TargetDevice  string `json:"targetDevice"`
	TTLSeconds    int    `json:"ttlSeconds"`
}

// Command is immutable server-created metadata, not an execution permission.
type Command struct {
	SchemaVersion        int    `json:"schemaVersion"`
	Action               string `json:"action"`
	CommandID            string `json:"commandId"`
	TargetDevice         string `json:"targetDevice"`
	KeyThumbprint        string `json:"keyThumbprint"`
	AuthorizationBinding string `json:"authorizationBinding"`
	SecurityEpoch        int64  `json:"securityEpoch"`
	RevocationFloor      int64  `json:"revocationFloor"`
	RequestedAtMs        int64  `json:"requestedAtMs"`
	ExpiresAtMs          int64  `json:"expiresAtMs"`
}

// PermitClaims is UNVERIFIED data. Its validity never establishes signer trust,
// current device authority, operator scope, local consent, or transport auth.
type PermitClaims struct {
	SchemaVersion        int    `json:"schemaVersion"`
	Audience             string `json:"audience"`
	Scope                string `json:"scope"`
	CommandID            string `json:"commandId"`
	RequestHash          string `json:"requestHash"`
	TargetDevice         string `json:"targetDevice"`
	KeyThumbprint        string `json:"keyThumbprint"`
	AuthorizationBinding string `json:"authorizationBinding"`
	SecurityEpoch        int64  `json:"securityEpoch"`
	RevocationFloor      int64  `json:"revocationFloor"`
	RequestedAtMs        int64  `json:"requestedAtMs"`
	IssuedAtMs           int64  `json:"issuedAtMs"`
	ExpiresAtMs          int64  `json:"expiresAtMs"`
}

// ApprovalClaims is an internal CONFIG assertion, not a device permit. The
// original authenticated request must be independently verified before signing.
type ApprovalClaims struct {
	SchemaVersion int    `json:"schemaVersion"`
	Audience      string `json:"audience"`
	CommandID     string `json:"commandId"`
	RequestHash   string `json:"requestHash"`
	RequestedBy   string `json:"requestedBy"`
	ApprovedAtMs  int64  `json:"approvedAtMs"`
	ExpiresAtMs   int64  `json:"expiresAtMs"`
}

type Snapshot struct {
	Build          int    `json:"build"`
	Phase          string `json:"phase"`
	PolicyRevision int64  `json:"policyRevision"`
	EngineKnown    bool   `json:"engineKnown"`
	EngineActive   bool   `json:"engineActive"`
	Network        string `json:"network"`
}

type Result struct {
	SchemaVersion    int      `json:"schemaVersion"`
	Action           string   `json:"action"`
	CommandID        string   `json:"commandId"`
	RequestHash      string   `json:"requestHash"`
	PermitHash       string   `json:"permitHash"`
	CapturedAfterMs  int64    `json:"capturedAfterMs"`
	CapturedBeforeMs int64    `json:"capturedBeforeMs"`
	Snapshot         Snapshot `json:"snapshot"`
}

// Empty resultHash and acceptedAtMs=0 are required for noncompleted states.
// A completed receipt is historical evidence, never a fresh runtime assertion.
type Receipt struct {
	SchemaVersion int    `json:"schemaVersion"`
	CommandID     string `json:"commandId"`
	RequestHash   string `json:"requestHash"`
	State         string `json:"state"`
	ResultHash    string `json:"resultHash"`
	AcceptedAtMs  int64  `json:"acceptedAtMs"`
}

func (Request) String() string          { return "SupportStatusRequest([redacted])" }
func (Request) GoString() string        { return "SupportStatusRequest([redacted])" }
func (Command) String() string          { return "SupportStatusCommand([redacted])" }
func (Command) GoString() string        { return "SupportStatusCommand([redacted])" }
func (PermitClaims) String() string     { return "SupportStatusPermitClaims([unverified,redacted])" }
func (PermitClaims) GoString() string   { return "SupportStatusPermitClaims([unverified,redacted])" }
func (ApprovalClaims) String() string   { return "SupportStatusApprovalClaims([unverified,redacted])" }
func (ApprovalClaims) GoString() string { return "SupportStatusApprovalClaims([unverified,redacted])" }
func (Snapshot) String() string         { return "SupportStatusSnapshot([redacted])" }
func (Snapshot) GoString() string       { return "SupportStatusSnapshot([redacted])" }
func (Result) String() string           { return "SupportStatusResult([redacted])" }
func (Result) GoString() string         { return "SupportStatusResult([redacted])" }
func (Receipt) String() string          { return "SupportStatusReceipt([redacted])" }
func (Receipt) GoString() string        { return "SupportStatusReceipt([redacted])" }

func digest(value string) bool {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return err == nil && len(raw) == 32 && base64.RawURLEncoding.EncodeToString(raw) == value
}
func integer(value int64) bool   { return value >= 0 && value <= MaxInteger }
func timestamp(value int64) bool { return value > 0 && integer(value) }

func (r Request) Validate() error {
	if r.SchemaVersion != 1 || r.Action != Action || !deviceID.MatchString(r.TargetDevice) ||
		r.TTLSeconds < MinTTLSeconds || r.TTLSeconds > MaxTTLSeconds {
		return ErrInvalid
	}
	return nil
}
func (c Command) Validate() error {
	if c.SchemaVersion != 1 || c.Action != Action || !digest(c.CommandID) || !deviceID.MatchString(c.TargetDevice) ||
		!digest(c.KeyThumbprint) || !digest(c.AuthorizationBinding) || !integer(c.SecurityEpoch) || !integer(c.RevocationFloor) ||
		!timestamp(c.RequestedAtMs) || !timestamp(c.ExpiresAtMs) || c.ExpiresAtMs-c.RequestedAtMs < MinTTLSeconds*1000 ||
		c.ExpiresAtMs-c.RequestedAtMs > MaxTTLSeconds*1000 || (c.ExpiresAtMs-c.RequestedAtMs)%1000 != 0 {
		return ErrInvalid
	}
	return nil
}
func (p PermitClaims) Validate() error {
	if p.SchemaVersion != 1 || p.Audience != PermitAudience || p.Scope != Action || !digest(p.CommandID) || !digest(p.RequestHash) ||
		!deviceID.MatchString(p.TargetDevice) || !digest(p.KeyThumbprint) || !digest(p.AuthorizationBinding) ||
		!integer(p.SecurityEpoch) || !integer(p.RevocationFloor) || !timestamp(p.RequestedAtMs) || !timestamp(p.IssuedAtMs) ||
		!timestamp(p.ExpiresAtMs) || p.IssuedAtMs < p.RequestedAtMs || p.ExpiresAtMs <= p.IssuedAtMs ||
		p.ExpiresAtMs-p.RequestedAtMs > MaxTTLSeconds*1000 {
		return ErrInvalid
	}
	return nil
}
func (a ApprovalClaims) Validate() error {
	if a.SchemaVersion != 1 || a.Audience != ApprovalAudience || !digest(a.CommandID) || !digest(a.RequestHash) || !digest(a.RequestedBy) ||
		!timestamp(a.ApprovedAtMs) || !timestamp(a.ExpiresAtMs) || a.ExpiresAtMs <= a.ApprovedAtMs || a.ExpiresAtMs-a.ApprovedAtMs > MaxTTLSeconds*1000 {
		return ErrInvalid
	}
	return nil
}
func (s Snapshot) Validate() error {
	if s.Build < 1 || s.Build > 2100000000 || !integer(s.PolicyRevision) || s.EngineActive && (!s.EngineKnown || s.PolicyRevision == 0) {
		return ErrInvalid
	}
	switch s.Phase {
	case "online":
		if !s.EngineKnown || !s.EngineActive {
			return ErrInvalid
		}
	case "off":
		if !s.EngineKnown || s.EngineActive {
			return ErrInvalid
		}
	case "starting", "recovering", "no_network", "blocked", "unknown":
	default:
		return ErrInvalid
	}
	switch s.Network {
	case "none", "wifi", "cellular", "unknown":
	default:
		return ErrInvalid
	}
	return nil
}
func (r Result) Validate() error {
	if r.SchemaVersion != 1 || r.Action != Action || !digest(r.CommandID) || !digest(r.RequestHash) || !digest(r.PermitHash) ||
		!timestamp(r.CapturedAfterMs) || !timestamp(r.CapturedBeforeMs) || r.CapturedBeforeMs < r.CapturedAfterMs ||
		r.CapturedBeforeMs-r.CapturedAfterMs > MaxCaptureUncertaintyMs || r.Snapshot.Validate() != nil {
		return ErrInvalid
	}
	return nil
}
func (r Receipt) Validate() error {
	if r.SchemaVersion != 1 || !digest(r.CommandID) || !digest(r.RequestHash) {
		return ErrInvalid
	}
	switch r.State {
	case "completed":
		if !digest(r.ResultHash) || !timestamp(r.AcceptedAtMs) {
			return ErrInvalid
		}
	case "requested", "canceled", "expired":
		if r.ResultHash != "" || r.AcceptedAtMs != 0 {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	return nil
}

// canonicalHash uses recursive ASCII key order, integral decimal numbers, UTF-8,
// no insignificant whitespace/newline. All strings in these closed models are
// ASCII with no escaping. It does not canonicalize arbitrary JSON documents.
func canonicalHash(value any) string {
	raw, _ := json.Marshal(value)
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var object any
	_ = d.Decode(&object)
	canonical, _ := json.Marshal(object)
	return identity.Hash(canonical)
}
func RequestHash(c Command) (string, error) {
	if err := c.Validate(); err != nil {
		return "", err
	}
	return canonicalHash(c), nil
}
func ResultHash(r Result) (string, error) {
	if err := r.Validate(); err != nil {
		return "", err
	}
	return canonicalHash(r), nil
}

// ValidateApprovalForCommand validates untrusted claims, never a signature.
func ValidateApprovalForCommand(a ApprovalClaims, c Command, nowMs int64) error {
	hash, err := RequestHash(c)
	if err != nil || a.Validate() != nil || !timestamp(nowMs) || a.CommandID != c.CommandID || a.RequestHash != hash ||
		a.ApprovedAtMs < c.RequestedAtMs || a.ApprovedAtMs > nowMs || nowMs-a.ApprovedAtMs > 180000 ||
		a.ExpiresAtMs > c.ExpiresAtMs || nowMs >= a.ExpiresAtMs {
		return ErrInvalid
	}
	return nil
}

// ValidatePermitForCommand checks claims and immutable bindings only. The caller
// MUST independently verify the exact JWS type, trusted signer and live authority.
func ValidatePermitForCommand(p PermitClaims, c Command, nowMs int64) error {
	hash, err := RequestHash(c)
	if err != nil || p.Validate() != nil || !timestamp(nowMs) || nowMs < p.IssuedAtMs || nowMs >= p.ExpiresAtMs ||
		p.CommandID != c.CommandID || p.RequestHash != hash || p.TargetDevice != c.TargetDevice || p.KeyThumbprint != c.KeyThumbprint ||
		p.AuthorizationBinding != c.AuthorizationBinding || p.SecurityEpoch != c.SecurityEpoch || p.RevocationFloor != c.RevocationFloor ||
		p.RequestedAtMs != c.RequestedAtMs || p.ExpiresAtMs > c.ExpiresAtMs {
		return ErrInvalid
	}
	return nil
}

// ValidateResultCaptureAt checks that the complete capture window was fresh at
// the receipt's acceptance time.
func ValidateResultCaptureAt(r Result, acceptedAtMs int64) error {
	if r.Validate() != nil || !timestamp(acceptedAtMs) || r.CapturedAfterMs > acceptedAtMs ||
		r.CapturedBeforeMs > acceptedAtMs+30_000 || acceptedAtMs-r.CapturedAfterMs > MaxCaptureAgeMs {
		return ErrInvalid
	}
	return nil
}

// ValidateResultForCommand checks a first submission, not a lost-ACK retry. The
// supplied permitHash MUST come from the exact independently verified JWS bytes.
// The caller still checks DPoP, live grant/key/epoch and active policy authority.
func ValidateResultForCommand(r Result, p PermitClaims, c Command, permitHash string, nowMs int64) error {
	if ValidateResultCaptureAt(r, nowMs) != nil || ValidatePermitForCommand(p, c, nowMs) != nil || !digest(permitHash) || r.PermitHash != permitHash ||
		r.CommandID != c.CommandID || r.RequestHash != p.RequestHash || r.CapturedAfterMs < p.IssuedAtMs || r.CapturedBeforeMs >= p.ExpiresAtMs {
		return ErrInvalid
	}
	return nil
}

func validReceiptForCommand(c Command, receipt Receipt) bool {
	hash, err := RequestHash(c)
	return err == nil && receipt.Validate() == nil && receipt.CommandID == c.CommandID && receipt.RequestHash == hash &&
		(receipt.State != "completed" || receipt.AcceptedAtMs >= c.RequestedAtMs && receipt.AcceptedAtMs < c.ExpiresAtMs)
}

// Transition is a pure state rule, NOT authorization or an acceptance endpoint.
// The future transaction must lock/revalidate live authority and validate a first
// result before calling complete. Exact completed retries return the old receipt
// even after expiry; they still require current authority and must not recollect.
func Transition(c Command, prior Receipt, event string, nowMs int64, resultHash string) (Receipt, error) {
	if !validReceiptForCommand(c, prior) || !timestamp(nowMs) || nowMs < c.RequestedAtMs ||
		prior.State == "completed" && nowMs < prior.AcceptedAtMs {
		return Receipt{}, ErrInvalid
	}
	switch event {
	case "complete":
		if !digest(resultHash) {
			return Receipt{}, ErrInvalid
		}
		if prior.State == "completed" && prior.ResultHash == resultHash {
			return prior, nil
		}
		if prior.State != "requested" || nowMs >= c.ExpiresAtMs {
			return Receipt{}, ErrConflict
		}
		prior.State, prior.ResultHash, prior.AcceptedAtMs = "completed", resultHash, nowMs
	case "cancel", "expire":
		if resultHash != "" {
			return Receipt{}, ErrInvalid
		}
		if event == "expire" && nowMs < c.ExpiresAtMs {
			return Receipt{}, ErrConflict
		}
		if prior.State == "canceled" && event == "cancel" || prior.State == "expired" && event == "expire" {
			return prior, nil
		}
		if prior.State != "requested" || event == "cancel" && nowMs >= c.ExpiresAtMs {
			return Receipt{}, ErrConflict
		}
		if event == "cancel" {
			prior.State = "canceled"
		} else {
			prior.State = "expired"
		}
	default:
		return Receipt{}, ErrInvalid
	}
	return prior, nil
}

// Required shape is compared with the model's fully populated JSON projection.
// identity.Decode already rejects duplicate/case-folded/unknown keys, noninteger
// numbers and trailing data. This additionally rejects omitted and null fields.
func decode[T any](raw []byte) (T, error) {
	var value T
	if len(raw) == 0 || len(raw) > MaxDocumentBytes || identity.Decode(raw, &value, true) != nil {
		return value, ErrInvalid
	}
	template, _ := json.Marshal(value)
	var actual, expected any
	_ = json.Unmarshal(raw, &actual)
	_ = json.Unmarshal(template, &expected)
	if !requiredShape(actual, expected) {
		return value, ErrInvalid
	}
	return value, nil
}
func requiredShape(actual, expected any) bool {
	if actual == nil {
		return false
	}
	object, ok := expected.(map[string]any)
	if !ok {
		return true
	}
	got, ok := actual.(map[string]any)
	if !ok || len(got) != len(object) {
		return false
	}
	for key, child := range object {
		if !requiredShape(got[key], child) {
			return false
		}
	}
	return true
}
func DecodeRequest(raw []byte) (Request, error) {
	v, e := decode[Request](raw)
	if e == nil {
		e = v.Validate()
	}
	return v, e
}
func DecodeCommand(raw []byte) (Command, error) {
	v, e := decode[Command](raw)
	if e == nil {
		e = v.Validate()
	}
	return v, e
}
func DecodePermitClaims(raw []byte) (PermitClaims, error) {
	v, e := decode[PermitClaims](raw)
	if e == nil {
		e = v.Validate()
	}
	return v, e
}
func DecodeApprovalClaims(raw []byte) (ApprovalClaims, error) {
	v, e := decode[ApprovalClaims](raw)
	if e == nil {
		e = v.Validate()
	}
	return v, e
}
func DecodeResult(raw []byte) (Result, error) {
	v, e := decode[Result](raw)
	if e == nil {
		e = v.Validate()
	}
	return v, e
}
func DecodeReceipt(raw []byte) (Receipt, error) {
	v, e := decode[Receipt](raw)
	if e == nil {
		e = v.Validate()
	}
	return v, e
}
