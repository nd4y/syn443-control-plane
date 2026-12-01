// Package supportdiagnostic validates a reference to one already signed route
// check profile. It grants no operator authority and starts no network work.
package supportdiagnostic

import (
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/routecheck"
)

const (
	Action                 = "runtime.diagnostics.route.v1"
	MaxDocumentBytes       = 1024
	MinTTLSeconds          = 60
	MaxTTLSeconds          = 900
	maxSafeInteger   int64 = 9007199254740991
)

var (
	ErrInvalid  = errors.New("invalid_assigned_route_diagnostic")
	deviceID    = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)
	profileID   = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,63}$`)
	contentHash = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// RouteReference names a whole existing v2 profile. The signed outbound tag
// is not the Android UI's position-derived route ID.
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

// ActivePolicy is trusted caller evidence of the current activation and its
// device key. Construct it from verified activation state, never request JSON
// or fields copied from the candidate being verified.
type ActivePolicy struct {
	DeviceID      string
	KeyThumbprint string
	Revision      int64
	ContentHash   string
}

func (Request) String() string          { return "AssignedRouteDiagnosticRequest([redacted])" }
func (Request) GoString() string        { return "AssignedRouteDiagnosticRequest([redacted])" }
func (RouteReference) String() string   { return "AssignedRouteDiagnosticReference([redacted])" }
func (RouteReference) GoString() string { return "AssignedRouteDiagnosticReference([redacted])" }
func (ActivePolicy) String() string     { return "AssignedRouteDiagnosticActivePolicy([redacted])" }
func (ActivePolicy) GoString() string   { return "AssignedRouteDiagnosticActivePolicy([redacted])" }

func positive(value int64) bool { return value > 0 && value <= maxSafeInteger }

func (r Request) Validate() error {
	ref := r.RouteRef
	if r.SchemaVersion != 1 || r.Action != Action || !deviceID.MatchString(r.TargetDevice) ||
		r.TTLSeconds < MinTTLSeconds || r.TTLSeconds > MaxTTLSeconds ||
		!positive(ref.PolicyRevision) || !contentHash.MatchString(ref.ContentHash) ||
		!profileID.MatchString(ref.OutboundTag) || !profileID.MatchString(ref.ProfileID) ||
		!positive(ref.ProfileRevision) {
		return ErrInvalid
	}
	return nil
}

func DecodeRequest(raw []byte) (Request, error) {
	var request Request
	if len(raw) == 0 || len(raw) > MaxDocumentBytes ||
		identity.Decode(raw, &request, true) != nil || request.Validate() != nil {
		return Request{}, ErrInvalid
	}
	return request, nil
}

// VerifyActiveRouteReference verifies the signed device-bound policy and exact
// active route reference. It returns only the current policy's offline cutoff,
// so future admission can cap a permit without projecting a probe destination.
// Accepted roots and activation evidence must independently come from trusted
// caller sources; this resolver does not authenticate or authorize the caller.
func VerifyActiveRouteReference(envelope string, roots map[string]*ecdsa.PublicKey,
	active ActivePolicy, request Request, now time.Time) (int64, error) {
	ref := request.RouteRef
	if request.Validate() != nil || !positive(now.UnixMilli()) || active.DeviceID != request.TargetDevice ||
		active.Revision != ref.PolicyRevision || active.ContentHash != ref.ContentHash {
		return 0, ErrInvalid
	}
	p, err := policy.VerifyBound(envelope, roots, active.DeviceID, active.KeyThumbprint, now)
	if err != nil || p.Operation != "configure" || p.Revision != active.Revision || p.ContentHash != active.ContentHash {
		return 0, ErrInvalid
	}
	engine, err := base64.RawURLEncoding.Strict().DecodeString(p.EngineConfigB64)
	if err != nil {
		return 0, ErrInvalid
	}
	var shape struct {
		Checks   json.RawMessage `json:"route_checks"`
		Adaptive json.RawMessage `json:"adaptive_routes"`
		Failover json.RawMessage `json:"route_failover"`
	}
	if json.Unmarshal(engine, &shape) != nil || len(shape.Adaptive) != 0 || len(shape.Failover) != 0 ||
		configuration.ValidateIssuedCheckPlans(engine) != nil {
		return 0, ErrInvalid
	}
	plans, err := routecheck.DecodePlans(shape.Checks)
	if err != nil {
		return 0, ErrInvalid
	}
	// ValidateIssuedCheckPlans requires unique outbounds and checks the whole
	// concrete v2 path against actual engine nodes, with no implicit direct.
	for _, plan := range plans {
		if plan.Outbound == ref.OutboundTag && plan.Profile != nil &&
			plan.Profile.ID == ref.ProfileID && plan.Profile.Revision == ref.ProfileRevision {
			return p.OfflineUntilMs, nil
		}
	}
	return 0, ErrInvalid
}
