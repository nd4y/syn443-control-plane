package configuration

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

type LayerBundle struct {
	Device       string  `json:"device"`
	BaseRevision int64   `json:"baseRevision"`
	BaseHash     string  `json:"baseHash"`
	Layers       []Layer `json:"layers"`
}

func (LayerBundle) String() string   { return "ConfigurationLayerBundle([redacted])" }
func (LayerBundle) GoString() string { return "ConfigurationLayerBundle([redacted])" }

func effectiveDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func EffectiveNetworkPlanHash(ctx context.Context, bundles []LayerBundle) (string, error) {
	return inspectEffectivePlans(ctx, bundles, nil)
}

// ValidateNetworkPlanProposal applies admission checks to new publications.
// Historical hashes and already-issued plans still use their original rules.
func ValidateNetworkPlanProposal(ctx context.Context, bundles []LayerBundle) error {
	_, err := inspectEffectivePlans(ctx, bundles, func(_ string, plan NetworkPlan) error {
		return validateDNSRuleSelectors(plan.Network.DNSRules)
	})
	return err
}

func inspectEffectivePlans(ctx context.Context, bundles []LayerBundle, inspect func(string, NetworkPlan) error) (string, error) {
	if ctx == nil || len(bundles) < 1 || len(bundles) > 64 {
		return "", ErrInvalid
	}
	type value struct{ Device, Hash string }
	values := make([]value, 0, len(bundles))
	seen := map[string]bool{}
	for _, bundle := range bundles {
		if bundle.Device == "" || seen[bundle.Device] {
			return "", ErrInvalid
		}
		seen[bundle.Device] = true
		effective, plan, err := MergeNetworkPlan(ctx, bundle.Layers)
		if err != nil {
			return "", err
		}
		values = append(values, value{bundle.Device, effectiveDigest(effective.Document)})
		if inspect != nil {
			if err := inspect(bundle.Device, plan); err != nil {
				return "", err
			}
		}
	}
	raw, err := json.Marshal(values)
	if err != nil {
		return "", err
	}
	return effectiveDigest(raw), nil
}

// GroupNetworkImpact contains categories only. It is derived from the effective
// documents presented by the caller. It cannot grant access to any resource.
type GroupNetworkImpact struct {
	Device              string                `json:"device"`
	NetBird             bool                  `json:"netbird"`
	OverlayDNS          bool                  `json:"overlayDns"`
	HomeProof           bool                  `json:"homeProof"`
	LiteralNetworks     *LiteralNetworkImpact `json:"literalNetworks,omitempty"`
	InternalRoutes      *bool                 `json:"internalRoutes,omitempty"`
	PrivateProbeTargets *bool                 `json:"privateProbeTargets,omitempty"`
}

// A configured resolver may use a mesh hop even when a group can also
// select another egress. This advisory does not prove DNS confinement.
// Walk the uncompiled graph once, including networks inherited by layers.
// A cyclic draft must not block a preview or trigger any profile lookup.
func reviewOverlayDNS(plan NetworkPlan) bool {
	mesh := plan.Graph.NetBird
	var pending []string
	seen := make(map[string]bool)
	add := func(tag string) {
		if tag != "" && tag != "direct" && !seen[tag] {
			seen[tag] = true
			pending = append(pending, tag)
		}
	}
	for _, server := range plan.Network.DNSServers {
		if server.Transport == "netbird" {
			return true
		}
		add(server.Outbound)
	}
	if mesh == nil {
		return false
	}
	for len(pending) > 0 {
		tag := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if tag == mesh.Tag {
			return true
		}
		for _, member := range plan.Graph.Chains[tag].DialOrder {
			add(member)
		}
		for _, member := range plan.Graph.Balancers[tag].Members {
			add(member)
		}
	}
	return false
}

// NetworkImpactOptions lets an older console keep its exact response shape.
type NetworkImpactOptions struct {
	IncludeLiteralNetworks     bool
	IncludeInternalRoutes      bool
	IncludePrivateProbeTargets bool
}

// Report a declared internal intent, including a group that may be selected
// later. Do not infer it from labels, endpoint names or profile credentials.
func reviewInternalRoutes(plan NetworkPlan) (bool, error) {
	if plan.Network.RouteFailover != nil && plan.Network.RouteFailover.Intent == "INTERNAL" {
		return true, nil
	}
	if plan.Adaptive == nil {
		return false, nil
	}
	snapshot, err := DecodeAdaptivePlan(*plan.Adaptive, plan.Graph)
	if err != nil {
		return false, ErrInvalid
	}
	graph := snapshot.Graph()
	for _, group := range graph.GroupIDs() {
		info, ok := graph.GroupInfo(group)
		if !ok {
			return false, ErrInvalid
		}
		if info.Intent == "INTERNAL" {
			return true, nil
		}
	}
	return false, nil
}

// ReviewGroupNetworkImpact preserves the original projection for callers
// that only request the optional private address categories.
func ReviewGroupNetworkImpact(ctx context.Context, bundles []LayerBundle, expected string, includeLiteralNetworks bool) ([]GroupNetworkImpact, error) {
	return ReviewNetworkImpact(ctx, bundles, expected, NetworkImpactOptions{IncludeLiteralNetworks: includeLiteralNetworks})
}

// ReviewNetworkImpact compares the review to the effective hash from the
// user's current signed preview. It never fetches a source or takes a DB lock.
func ReviewNetworkImpact(ctx context.Context, bundles []LayerBundle, expected string, features NetworkImpactOptions) ([]GroupNetworkImpact, error) {
	if !previewDigest.MatchString(expected) || len(bundles) > 64 {
		return nil, ErrInvalid
	}
	for _, bundle := range bundles {
		if !id.MatchString(bundle.Device) {
			return nil, ErrInvalid
		}
	}
	var impacts []GroupNetworkImpact
	digest, err := inspectEffectivePlans(ctx, bundles, func(device string, plan NetworkPlan) error {
		impact := GroupNetworkImpact{
			Device:     device,
			NetBird:    plan.Graph.NetBird != nil,
			OverlayDNS: reviewOverlayDNS(plan),
			HomeProof:  plan.Network.HomeProof != nil,
		}
		if features.IncludeLiteralNetworks {
			literal := reviewLiteralNetworks(plan.Network)
			impact.LiteralNetworks = &literal
		}
		if features.IncludeInternalRoutes {
			internal, err := reviewInternalRoutes(plan)
			if err != nil {
				return err
			}
			impact.InternalRoutes = &internal
		}
		if features.IncludePrivateProbeTargets {
			private := privateProbeTargets(plan)
			impact.PrivateProbeTargets = &private
		}
		impacts = append(impacts, impact)
		return nil
	})
	if err != nil || digest != expected {
		return nil, ErrInvalid
	}
	return impacts, nil
}
