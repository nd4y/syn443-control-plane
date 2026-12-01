// Package supportdiagnostic validates a reference to one already signed route
// check profile. It grants no operator authority and starts no network work.
package supportdiagnostic

import (
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/routecheck"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

const (
	Action           = contract.Action
	MaxDocumentBytes = contract.MaxDocumentBytes
	MinTTLSeconds    = contract.MinTTLSeconds
	MaxTTLSeconds    = contract.MaxTTLSeconds
)

var ErrInvalid = contract.ErrInvalid

type RouteReference = contract.RouteReference
type Request = contract.Request

// ActivePolicy is trusted caller evidence of the current activation and its
// device key. Construct it from verified activation state, never request JSON
// or fields copied from the candidate being verified.
type ActivePolicy struct {
	DeviceID      string
	KeyThumbprint string
	Revision      int64
	ContentHash   string
}

func (ActivePolicy) String() string   { return "AssignedRouteDiagnosticActivePolicy([redacted])" }
func (ActivePolicy) GoString() string { return "AssignedRouteDiagnosticActivePolicy([redacted])" }

func DecodeRequest(raw []byte) (Request, error) { return contract.DecodeRequest(raw) }

// VerifyActiveRouteReference verifies the signed device-bound policy and exact
// active route reference. It returns only the current policy's offline cutoff,
// so future admission can cap a permit without projecting a probe destination.
// Accepted roots and activation evidence must independently come from trusted
// caller sources; this resolver does not authenticate or authorize the caller.
func VerifyActiveRouteReference(envelope string, roots map[string]*ecdsa.PublicKey,
	active ActivePolicy, request Request, now time.Time) (int64, error) {
	if request.Validate() != nil || active.DeviceID != request.TargetDevice {
		return 0, ErrInvalid
	}
	p, _, err := verifyActiveRoute(envelope, roots, active, request.RouteRef, now)
	return p.OfflineUntilMs, err
}

// VerifyActiveRouteForPermit combines verified active-publication evidence
// with current device authority to cap issuance and subsequent readback. The
// runtime adapter must obtain active and authority from protected current state.
func VerifyActiveRouteForPermit(envelope string, roots map[string]*ecdsa.PublicKey, active ActivePolicy,
	command contract.Command, authority supportstatus.ReconnectBinding, now time.Time) (contract.LiveBinding, error) {
	if command.Validate() != nil || command.TargetDevice != active.DeviceID || command.KeyThumbprint != active.KeyThumbprint ||
		command.TargetDevice != authority.TargetDevice || command.KeyThumbprint != authority.KeyThumbprint ||
		command.AuthorizationBinding != authority.AuthorizationBinding || command.SecurityEpoch != authority.SecurityEpoch ||
		command.RevocationFloor != authority.RevocationFloor || authority.UntilMs > contract.MaxInteger {
		return contract.LiveBinding{}, ErrInvalid
	}
	p, checkCount, err := verifyActiveRoute(envelope, roots, active, command.RouteRef, now)
	if err != nil || p.SecurityEpoch != authority.SecurityEpoch || p.RevocationFloor != authority.RevocationFloor {
		return contract.LiveBinding{}, ErrInvalid
	}
	authority.UntilMs = min(authority.UntilMs, p.OfflineUntilMs)
	current := now.UnixMilli()
	if current < command.RequestedAtMs || current >= command.ExpiresAtMs || current >= authority.UntilMs {
		return contract.LiveBinding{}, ErrInvalid
	}
	return contract.LiveBinding{ReconnectBinding: authority, RouteRef: command.RouteRef, CheckCount: checkCount}, nil
}

func verifyActiveRoute(envelope string, roots map[string]*ecdsa.PublicKey, active ActivePolicy,
	ref RouteReference, now time.Time) (policy.Payload, int, error) {
	if now.Before(time.UnixMilli(1)) || now.After(time.UnixMilli(contract.MaxInteger)) ||
		active.Revision != ref.PolicyRevision || active.ContentHash != ref.ContentHash {
		return policy.Payload{}, 0, ErrInvalid
	}
	p, err := policy.VerifyBound(envelope, roots, active.DeviceID, active.KeyThumbprint, now)
	if err != nil || p.Operation != "configure" || p.Revision != active.Revision || p.ContentHash != active.ContentHash {
		return policy.Payload{}, 0, ErrInvalid
	}
	engine, err := base64.RawURLEncoding.Strict().DecodeString(p.EngineConfigB64)
	if err != nil {
		return policy.Payload{}, 0, ErrInvalid
	}
	var shape struct {
		Checks   json.RawMessage `json:"route_checks"`
		Adaptive json.RawMessage `json:"adaptive_routes"`
		Failover json.RawMessage `json:"route_failover"`
	}
	if json.Unmarshal(engine, &shape) != nil || len(shape.Adaptive) != 0 || len(shape.Failover) != 0 ||
		configuration.ValidateIssuedCheckPlans(engine) != nil {
		return policy.Payload{}, 0, ErrInvalid
	}
	plans, err := routecheck.DecodePlans(shape.Checks)
	if err != nil {
		return policy.Payload{}, 0, ErrInvalid
	}
	// ValidateIssuedCheckPlans requires unique outbounds and checks the whole
	// concrete v2 path against actual engine nodes, with no implicit direct.
	for _, plan := range plans {
		if plan.Outbound == ref.OutboundTag && plan.Profile != nil &&
			plan.Profile.ID == ref.ProfileID && plan.Profile.Revision == ref.ProfileRevision {
			return p, len(plan.Profile.Leaves), nil
		}
	}
	return policy.Payload{}, 0, ErrInvalid
}
