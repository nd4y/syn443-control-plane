package enrollment

import (
	"context"
	"database/sql"
	"encoding/json"
	"regexp"
	"slices"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

var capabilityName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
var capabilityDeviceID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

const maximumCapabilityRevision = identity.MaxApprovedCapabilities - 3
const previousInventoryLimit = 19

// CapabilityState is availability, never an account grant or permission to
// publish. Version0 comes from the immutable independently approved enrollment.
type CapabilityState struct {
	Version      int64    `json:"version"`
	Hash         string   `json:"hash"`
	Capabilities []string `json:"capabilities"`
}

func (CapabilityState) String() string   { return "CapabilityState([redacted])" }
func (CapabilityState) GoString() string { return "CapabilityState([redacted])" }

func canonicalCapabilities(input []string) ([]string, []byte, error) {
	if len(input) < 3 || len(input) > identity.MaxApprovedCapabilities {
		return nil, nil, identity.ErrInvalid
	}
	caps := append([]string(nil), input...)
	slices.Sort(caps)
	for i, c := range caps {
		if !capabilityName.MatchString(c) || i > 0 && caps[i-1] == c {
			return nil, nil, identity.ErrInvalid
		}
	}
	for _, required := range []string{"engine-config.v1", "tun.lease.v1", "policy.keybound.v2"} {
		if !slices.Contains(caps, required) {
			return nil, nil, identity.ErrInvalid
		}
	}
	raw, e := json.Marshal(caps)
	return caps, raw, e
}

type CapabilityQuery interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// EffectiveCapabilities reads only publisher-owned immutable availability
// history. Broken history cannot silently fall back to the enrollment set.
func EffectiveCapabilities(ctx context.Context, query CapabilityQuery, device string, original []string) (CapabilityState, error) {
	var result CapabilityState
	if ctx == nil || query == nil || !capabilityDeviceID.MatchString(device) {
		return result, identity.ErrInvalid
	}
	caps, raw, e := canonicalCapabilities(original)
	if e != nil || len(original) > identity.MaxDeviceCapabilities {
		return result, ErrDenied
	}
	result = CapabilityState{Capabilities: caps, Hash: identity.Hash(raw)}
	var body []byte
	e = query.QueryRowContext(ctx, `SELECT h.revision,h.body_hash,v.capabilities FROM identity_capability_heads h LEFT JOIN identity_capability_versions v ON v.device=h.device AND v.revision=h.revision AND v.body_hash=h.body_hash WHERE h.device=$1`, device).Scan(&result.Version, &result.Hash, &body)
	if e == sql.ErrNoRows {
		return result, nil
	}
	if e != nil {
		return CapabilityState{}, ErrUnavailable
	}
	var approved []string
	if identity.Decode(body, &approved, true) != nil {
		return CapabilityState{}, ErrUnavailable
	}
	approved, canonical, e := canonicalCapabilities(approved)
	if e != nil || result.Version < 1 || result.Version > maximumCapabilityRevision || identity.Hash(body) != result.Hash || identity.Hash(canonical) != result.Hash || len(approved) < len(caps)+int(result.Version) {
		return CapabilityState{}, ErrUnavailable
	}
	for _, original := range caps {
		if !slices.Contains(approved, original) {
			return CapabilityState{}, ErrUnavailable
		}
	}
	result.Capabilities = approved
	return result, nil
}

// A rolled-back APK may create a new session with its last approved capability
// declaration. This keeps the approved head and independent policy-read guard.
func matchesLegacyCapabilityEnrollment(ctx context.Context, query CapabilityQuery, device string, approved CapabilityState, declared []string, canonical []byte) (bool, error) {
	_, matched, err := legacyCapabilityRevision(ctx, query, device, approved, declared, canonical)
	return matched, err
}

// Only a byte-for-byte approved predecessor can be returned to a rolled
// back APK. Never synthesize an inventory by filtering the current head.
func verifiedInventoryAncestor(ctx context.Context, query CapabilityQuery, device string, original, caps []string, raw []byte, version int64) (CapabilityState, error) {
	if version == 0 {
		initial, _, err := canonicalCapabilities(original)
		if err != nil || !slices.Equal(initial, caps) {
			return CapabilityState{}, ErrUnavailable
		}
	} else {
		var stored []byte
		err := query.QueryRowContext(ctx, `SELECT capabilities FROM identity_capability_versions
     WHERE device=$1 AND revision=$2 AND body_hash=$3`, device, version, identity.Hash(raw)).Scan(&stored)
		if err != nil || !slices.Equal(stored, raw) {
			return CapabilityState{}, ErrUnavailable
		}
	}
	return CapabilityState{Capabilities: caps, Version: version, Hash: identity.Hash(raw)}, nil
}

// Walk actual approvals in reverse. A single batch may jump from the
// original 16-name enrollment directly to the full inventory. Reads never
// assume an order for the independently approved optional features.
func beforeExtendedInventory(ctx context.Context, query CapabilityQuery, device string, approved CapabilityState, original []string) (CapabilityState, error) {
	current := approved
	for remaining := len(optionalInventoryMarkers); current.Version > 0 && remaining > 0; remaining-- {
		var previous string
		var raw []byte
		err := query.QueryRowContext(ctx, `SELECT h.previous_hash,v.capabilities
			FROM identity_capability_versions h LEFT JOIN identity_capability_versions v
			ON v.device=h.device AND v.revision=h.revision-1 AND v.body_hash=h.previous_hash
			WHERE h.device=$1 AND h.revision=$2 AND h.body_hash=$3`,
			device, current.Version, current.Hash).Scan(&previous, &raw)
		if err != nil {
			return CapabilityState{}, ErrUnavailable
		}
		rev := current.Version - 1
		values := original
		if rev > 0 {
			values = nil
			if identity.Decode(raw, &values, true) != nil {
				return CapabilityState{}, ErrUnavailable
			}
		}
		caps, canonical, err := canonicalCapabilities(values)
		if err != nil || len(caps) >= len(current.Capabilities) || len(caps) < len(original)+int(rev) ||
			identity.Hash(canonical) != previous || rev > 0 && !slices.Equal(raw, canonical) {
			return CapabilityState{}, ErrUnavailable
		}
		for _, name := range caps {
			if !slices.Contains(current.Capabilities, name) {
				return CapabilityState{}, ErrUnavailable
			}
		}
		for _, name := range original {
			if !slices.Contains(caps, name) {
				return CapabilityState{}, ErrUnavailable
			}
		}
		for _, name := range current.Capabilities {
			if !slices.Contains(caps, name) && !slices.Contains(optionalInventoryMarkers, name) {
				return CapabilityState{}, errClientCapabilityRequired
			}
		}
		current = CapabilityState{Version: rev, Hash: previous, Capabilities: caps}
		if len(caps) < 16 {
			break
		}
		if len(caps) <= previousInventoryLimit && !hasNetBirdInventory(caps) {
			return current, nil
		}
	}
	return CapabilityState{}, errClientCapabilityRequired
}

var optionalInventoryMarkers = []string{policy.RouteHTTPSBody, policy.CellularDetectionCapability, policy.RouteXHTTPXMux, "netbird.direct", "netbird.vless", policy.NetBirdRestricted}

func hasNetBirdInventory(caps []string) bool {
	return slices.Contains(caps, "netbird.direct") || slices.Contains(caps, "netbird.vless") || slices.Contains(caps, policy.NetBirdRestricted)
}

// A legacy client reads availability before attempting same-key enrollment.
// It can repeat its 17-name XMux declaration or the previous 16-name one,
// never an invented subset or the hash of an unrelated revision. The head
// remains authoritative for writes, policy gates, signing and new clients.
func legacyReadSnapshot(ctx context.Context, query CapabilityQuery, device string, approved CapabilityState, original []string) (CapabilityState, error) {
	if !slices.Contains(approved.Capabilities, policy.RouteHTTPSBody) {
		return approved, nil
	}
	candidate := withoutLegacyOptionalCapability(approved.Capabilities, policy.RouteHTTPSBody)
	if slices.Contains(candidate, policy.CellularDetectionCapability) {
		candidate = withoutLegacyOptionalCapability(candidate, policy.CellularDetectionCapability)
	}
	for len(candidate) == 17 || len(candidate) == 16 {
		caps, raw, err := canonicalCapabilities(candidate)
		if err != nil {
			return CapabilityState{}, ErrUnavailable
		}
		version, matched, err := legacyCapabilityRevision(ctx, query, device, approved, caps, raw)
		if err != nil {
			return CapabilityState{}, err
		}
		if matched {
			return verifiedInventoryAncestor(ctx, query, device, original, caps, raw, version)
		}
		if len(candidate) != 17 {
			break
		}
		candidate = withoutLegacyOptionalCapability(candidate, policy.RouteXHTTPXMux)
	}
	return CapabilityState{}, errClientCapabilityRequired
}

func legacyCapabilityRevision(ctx context.Context, query CapabilityQuery, device string, approved CapabilityState, declared []string, canonical []byte) (int64, bool, error) {
	if approved.Version < 1 || len(declared) < 16 || len(declared) >= len(approved.Capabilities) {
		return 0, false, nil
	}
	// Optional approvals can arrive in any order or together.
	// Their projections alone are not proof that an older build was approved.
	markers := optionalInventoryMarkers[:3]
	if len(approved.Capabilities) >= previousInventoryLimit {
		markers = optionalInventoryMarkers
	}
	generations := make(map[string]int)
	var collect func([]string)
	collect = func(caps []string) {
		if len(caps) < len(declared) {
			return
		}
		raw, _ := json.Marshal(caps)
		hash := identity.Hash(raw)
		if generations[hash] != 0 {
			return
		}
		generations[hash] = len(caps)
		if len(caps) == len(declared) {
			return
		}
		for _, marker := range markers {
			if prior := withoutLegacyOptionalCapability(caps, marker); prior != nil {
				collect(prior)
			}
		}
	}
	collect(approved.Capabilities)
	want := identity.Hash(canonical)
	if generations[want] != len(declared) {
		return 0, false, nil
	}
	// Follow only the actual immutable predecessor chain, bounded to the
	// optional additions. A single approval may have added several.
	hash := approved.Hash
	revision := approved.Version
	for ; revision > 0 && generations[hash] > len(declared); revision-- {
		var previous string
		err := query.QueryRowContext(ctx, `SELECT previous_hash FROM identity_capability_versions
			WHERE device=$1 AND revision=$2 AND body_hash=$3`, device, revision, hash).Scan(&previous)
		if err != nil {
			return 0, false, ErrUnavailable
		}
		if generations[previous] == 0 || generations[previous] >= generations[hash] {
			return 0, false, nil
		}
		hash = previous
	}
	return revision, hash == want, nil
}

func withoutLegacyOptionalCapability(caps []string, marker string) []string {
	index, found := slices.BinarySearch(caps, marker)
	if !found {
		return nil
	}
	return append(slices.Clone(caps[:index]), caps[index+1:]...)
}
