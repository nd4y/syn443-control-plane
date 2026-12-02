package supportdiagnostic

import (
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/routecheck"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
)

const (
	MaxRouteOptionsSnapshotBytes = 8192
	MaxRouteOptionsViewBytes     = 4096
	MaxRouteOptions              = 16
)

type RouteOption struct {
	RouteRef   contract.RouteReference `json:"routeRef"`
	CheckCount int                     `json:"checkCount"`
}

func (RouteOption) String() string     { return "AssignedRouteOption([redacted])" }
func (v RouteOption) GoString() string { return v.String() }

// RouteOptionsSnapshot is an owner-produced, publication-bound projection. It
// is not a permit, proof of current authority, or a runtime health observation.
type RouteOptionsSnapshot struct {
	SchemaVersion  int           `json:"schemaVersion"`
	TargetDevice   string        `json:"targetDevice"`
	KeyThumbprint  string        `json:"keyThumbprint"`
	PolicyRevision int64         `json:"policyRevision"`
	ContentHash    string        `json:"contentHash"`
	NotBeforeMs    int64         `json:"notBeforeMs"`
	OfflineUntilMs int64         `json:"offlineUntilMs"`
	Options        []RouteOption `json:"options"`
}

func (RouteOptionsSnapshot) String() string     { return "AssignedRouteOptionsSnapshot([redacted])" }
func (v RouteOptionsSnapshot) GoString() string { return v.String() }

type RouteOptionsView struct {
	SchemaVersion int           `json:"schemaVersion"`
	State         string        `json:"state"`
	ObservedAtMs  int64         `json:"observedAtMs"`
	ValidUntilMs  int64         `json:"validUntilMs,omitempty"`
	EligibleCount int           `json:"eligibleCount"`
	Complete      bool          `json:"complete"`
	Options       []RouteOption `json:"options"`
}

func (RouteOptionsView) String() string     { return "AssignedRouteOptionsView([redacted])" }
func (v RouteOptionsView) GoString() string { return v.String() }

// ProjectSignedRouteOptions verifies the exact already-issued recipient-bound
// JWS. It extracts only eligible named v2 profiles and starts no I/O or probes.
func ProjectSignedRouteOptions(envelope string, roots map[string]*ecdsa.PublicKey, device, key string, at time.Time) (RouteOptionsSnapshot, error) {
	zero := RouteOptionsSnapshot{}
	p, err := policy.VerifyBound(envelope, roots, device, key, at)
	if err != nil || p.Operation != "configure" || p.SchemaVersion != 2 {
		return zero, ErrInvalid
	}
	engine, err := base64.RawURLEncoding.Strict().DecodeString(p.EngineConfigB64)
	defer clear(engine)
	var shape struct {
		Checks   json.RawMessage `json:"route_checks"`
		Adaptive json.RawMessage `json:"adaptive_routes"`
		Failover json.RawMessage `json:"route_failover"`
	}
	if err != nil || json.Unmarshal(engine, &shape) != nil || len(shape.Adaptive) != 0 || len(shape.Failover) != 0 || configuration.ValidateIssuedCheckPlans(engine) != nil {
		return zero, ErrInvalid
	}
	plans, err := routecheck.DecodePlans(shape.Checks)
	if err != nil {
		return zero, ErrInvalid
	}
	s := RouteOptionsSnapshot{SchemaVersion: 1, TargetDevice: p.TargetDevice, KeyThumbprint: p.KeyThumbprint, PolicyRevision: p.Revision, ContentHash: p.ContentHash, NotBeforeMs: p.NotBeforeMs, OfflineUntilMs: p.OfflineUntilMs, Options: []RouteOption{}}
	for _, plan := range plans {
		if plan.Profile == nil {
			continue
		}
		ref := contract.RouteReference{PolicyRevision: p.Revision, ContentHash: p.ContentHash, OutboundTag: plan.Outbound, ProfileID: plan.Profile.ID, ProfileRevision: plan.Profile.Revision}
		if (contract.Request{SchemaVersion: 1, Action: contract.Action, TargetDevice: device, TTLSeconds: 60, RouteRef: ref}).Validate() != nil {
			continue
		}
		s.Options = append(s.Options, RouteOption{ref, len(plan.Profile.Leaves)})
	}
	raw, err := json.Marshal(s)
	if err != nil || len(raw) > MaxRouteOptionsSnapshotBytes || !validRouteOptionsSnapshot(s, device, key, p.Revision, at) {
		return zero, ErrInvalid
	}
	return s, nil
}

func validRouteOptionsSnapshot(s RouteOptionsSnapshot, device, key string, revision int64, at time.Time) bool {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(s.KeyThumbprint)
	if s.SchemaVersion != 1 || s.TargetDevice != device || s.KeyThumbprint != key || err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != key ||
		s.PolicyRevision != revision || revision < 1 || revision > contract.MaxInteger || s.NotBeforeMs < 1 || s.NotBeforeMs > at.UnixMilli() ||
		s.OfflineUntilMs <= at.UnixMilli() || s.OfflineUntilMs > contract.MaxInteger || s.OfflineUntilMs-s.NotBeforeMs > 7*24*time.Hour.Milliseconds() || len(s.Options) < 1 || len(s.Options) > MaxRouteOptions {
		return false
	}
	seen := map[contract.RouteReference]bool{}
	for _, option := range s.Options {
		if option.CheckCount < 1 || option.CheckCount > 4 || option.RouteRef.PolicyRevision != revision || option.RouteRef.ContentHash != s.ContentHash || seen[option.RouteRef] ||
			(contract.Request{SchemaVersion: 1, Action: contract.Action, TargetDevice: device, TTLSeconds: 60, RouteRef: option.RouteRef}).Validate() != nil {
			return false
		}
		seen[option.RouteRef] = true
	}
	return true
}

func DecodeRouteOptionsSnapshot(raw []byte, device, key string, revision int64, at time.Time) (RouteOptionsSnapshot, error) {
	var s RouteOptionsSnapshot
	if len(raw) < 1 || len(raw) > MaxRouteOptionsSnapshotBytes || identity.DecodeConfiguration(raw, &s) != nil || !validRouteOptionsSnapshot(s, device, key, revision, at) {
		return RouteOptionsSnapshot{}, ErrInvalid
	}
	return s, nil
}

func UnavailableRouteOptions(at time.Time) RouteOptionsView {
	return RouteOptionsView{SchemaVersion: 1, State: "unavailable", ObservedAtMs: at.UnixMilli(), Options: []RouteOption{}}
}

// BoundedRouteOptions never silently presents a partial list as exhaustive.
// Any bounded prefix explicitly carries complete=false and the eligible count.
func BoundedRouteOptions(s RouteOptionsSnapshot, device, key string, revision int64, at time.Time, untilMs int64) RouteOptionsView {
	if !validRouteOptionsSnapshot(s, device, key, revision, at) || untilMs <= at.UnixMilli() || untilMs > contract.MaxInteger {
		return UnavailableRouteOptions(at)
	}
	v := RouteOptionsView{SchemaVersion: 1, State: "available", ObservedAtMs: at.UnixMilli(), ValidUntilMs: min(untilMs, s.OfflineUntilMs), EligibleCount: len(s.Options), Complete: true, Options: append([]RouteOption{}, s.Options...)}
	for {
		raw, err := json.Marshal(v)
		if err != nil {
			return UnavailableRouteOptions(at)
		}
		if len(raw) <= MaxRouteOptionsViewBytes {
			return v
		}
		if len(v.Options) == 0 {
			return UnavailableRouteOptions(at)
		}
		v.Options = v.Options[:len(v.Options)-1]
		v.Complete = false
		v.State = "bounded"
	}
}
