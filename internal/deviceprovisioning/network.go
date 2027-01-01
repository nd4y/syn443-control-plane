package deviceprovisioning

import (
	"context"
	"database/sql"
	"slices"
	"sort"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/subscriptions"
)

// ApprovedNetworkLayers is returned by the independent approval reader, never
// by a device request or a control-API "ready" flag. Its fence must bind the
// immutable layer revisions, assignments and actual recipient authorization.
// A private saved draft is deliberately not an implementation of this reader.
type ApprovedNetworkLayers struct {
	Target       enrollment.ConfigurationTarget
	Layers       []configuration.Layer
	Mode         string
	UntilMs      int64
	Fence        enrollment.ApprovalFence
	Source       enrollment.ConfigurationSource
	approvalKind string
	approvalID   string
}

func (ApprovedNetworkLayers) String() string   { return "ApprovedNetworkLayers([redacted])" }
func (ApprovedNetworkLayers) GoString() string { return "ApprovedNetworkLayers([redacted])" }

type NetworkLayerAuthority interface {
	PrepareLayers(context.Context, enrollment.ConfigurationTarget, time.Time) (*ApprovedNetworkLayers, error)
}

// NetworkAuthority joins approved portable layers to currently authorized,
// immutable subscription snapshots. Only the publisher owns this composition;
// source workers cannot sign, and the API cannot supply raw native output.
type NetworkAuthority struct {
	Layers  NetworkLayerAuthority
	Sources *catalog.Store
}

const adaptiveNetworkCapability = "route.adaptive-tcp.v1"

// These are availability claims from the actual independently bound device,
// never from a grant, draft or metadata declaration. Policy checks remain local.
func adaptiveNetworkAvailable(plan configuration.NetworkPlan, target enrollment.ConfigurationTarget) error {
	if plan.Network.CellularDetection != nil {
		if plan.Adaptive == nil || !plan.Network.CellularDetection.Valid() {
			return configuration.ErrInvalid
		}
		if !slices.Contains(target.Capabilities, policy.CellularDetectionCapability) {
			return enrollment.ErrDenied
		}
	}
	if plan.Network.ModeSelection != nil {
		if plan.Adaptive == nil || !plan.Network.ModeSelection.Valid(plan.Network.HomeProof != nil) {
			return configuration.ErrInvalid
		}
		if !slices.Contains(target.Capabilities, policy.NetworkModeSelection) {
			return enrollment.ErrDenied
		}
	}
	if plan.Network.HomeProof != nil {
		if plan.Adaptive == nil {
			return configuration.ErrInvalid
		}
		if !slices.Contains(target.Capabilities, policy.HomeWiFiProof) {
			return enrollment.ErrDenied
		}
	}
	if plan.Adaptive == nil {
		return nil
	}
	if plan.Network.RouteFailover != nil {
		return configuration.ErrInvalid
	}
	for _, required := range []string{"engine-config.v1", "tun.lease.v1", "policy.keybound.v2", "route.health.v1", policy.RouteDecision, adaptiveNetworkCapability} {
		if !slices.Contains(target.Capabilities, required) {
			return enrollment.ErrDenied
		}
	}
	for _, group := range plan.Network.RouteChecks {
		for _, check := range group.AllChecks() {
			if check.Method == "https_exit_country" && !slices.Contains(target.Capabilities, policy.RouteExitCountry) ||
				check.Method == "https_exit_ip" && !slices.Contains(target.Capabilities, policy.RouteExitIP) ||
				check.Method == "https_status" && !slices.Contains(target.Capabilities, policy.RouteHTTPSStatus) ||
				check.Method == "https_body" && !slices.Contains(target.Capabilities, policy.RouteHTTPSBody) {
				return enrollment.ErrDenied
			}
		}
	}
	return nil
}

// Own and sort one selection for the entire compilation. The separate532
// lane is only used with a validated <=500 adaptive and <=32 static plan.
func networkSelectionReferences(plan configuration.NetworkPlan) ([]catalog.ProfileReference, error) {
	refs, _, err := networkReferencePaths(plan)
	return refs, err
}

// Keep each contributing leaf, including aliases of an already selected pair.
func networkReferencePaths(plan configuration.NetworkPlan) ([]catalog.ProfileReference, map[catalog.ProfileReference][]string, error) {
	if len(plan.Graph.Profiles) > 32 {
		return nil, nil, configuration.ErrInvalid
	}
	refs := []catalog.ProfileReference{}
	paths := map[catalog.ProfileReference][]string{}
	add := func(ref configuration.ProfileReference, fields ...string) {
		value := catalog.ProfileReference{SourceID: ref.SourceID, ProfileID: ref.ProfileID}
		if _, seen := paths[value]; !seen {
			refs = append(refs, value)
		}
		paths[value] = append(paths[value], fields...)
	}
	for tag, ref := range plan.Graph.Profiles {
		base := "/graph/profiles/" + tag
		add(ref, base+"/sourceId", base+"/profileId")
	}
	if plan.Adaptive != nil {
		decoded, err := configuration.DecodeAdaptivePlan(*plan.Adaptive, plan.Graph)
		if err != nil {
			return nil, nil, err
		}
		for _, ref := range decoded.Bindings() {
			add(ref, "/adaptive/bindingsB64")
		}
	}
	limit := 64
	if plan.Adaptive != nil {
		limit = 532
	}
	if len(refs) > limit {
		return nil, nil, configuration.ErrInvalid
	}
	sort.Slice(refs, func(i, j int) bool {
		if refs[i].SourceID == refs[j].SourceID {
			return refs[i].ProfileID < refs[j].ProfileID
		}
		return refs[i].SourceID < refs[j].SourceID
	})
	return refs, paths, nil
}

func (a *NetworkAuthority) Prepare(ctx context.Context, target enrollment.ConfigurationTarget, now time.Time) (*enrollment.PreparedConfiguration, error) {
	if ctx == nil || a == nil || a.Layers == nil || a.Sources == nil || target.Device == "" || target.Owner == "" || target.Thumbprint == "" || target.GrantHash == "" || target.CurrentRevision < 0 {
		return nil, enrollment.ErrDenied
	}
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	if e := a.Sources.PublicationRole(ctx); e != nil {
		return nil, e
	}
	// A provider cannot mutate the publisher's capability slice or substitute
	// an approval for a different key, device, account, grant or base revision.
	input := target
	input.Capabilities = append([]string(nil), target.Capabilities...)
	approved, e := a.Layers.PrepareLayers(ctx, input, now)
	if e != nil {
		return nil, e
	}
	if approved == nil || approved.Fence == nil || !sameNetworkTarget(target, approved.Target) || approved.UntilMs <= now.UnixMilli() || approved.UntilMs > now.Add(7*24*time.Hour).UnixMilli() || !networkMode(approved.Mode) {
		return nil, enrollment.ErrDenied
	}
	effective, plan, e := configuration.MergeNetworkPlan(ctx, approved.Layers)
	if e != nil {
		return nil, e
	}
	for _, checks := range plan.Network.RouteChecks {
		if checks.Profile != nil && !slices.Contains(target.Capabilities, policy.RouteCheckPlanV2) {
			return nil, enrollment.ErrDenied
		}
	}
	if e := adaptiveNetworkAvailable(plan, target); e != nil {
		return nil, e
	}
	if plan.Network.RouteFailover != nil && (approved.Mode != "wifi" || !slices.Contains(target.Capabilities, "route.failover.v1")) {
		return nil, enrollment.ErrDenied
	}
	rolloutEnabled := false
	if failover := plan.Network.RouteFailover; failover != nil && failover.ProbeCooldown {
		supported := slices.Contains(target.Capabilities, policy.ReserveProbeCooldown)
		if failover.ProbeCooldownRollout == nil && !supported {
			return nil, enrollment.ErrDenied
		}
		rolloutEnabled = supported && (failover.ProbeCooldownRollout == nil || failover.ProbeCooldownRollout.IncludesProbeCooldown(target.Device))
	}
	algorithmRevision := ""
	var decisionProgram *policy.FailoverProgram
	if failover := plan.Network.RouteFailover; failover != nil && failover.DecisionRevision != "" {
		supported := slices.Contains(target.Capabilities, policy.RouteDecision) &&
			(failover.DecisionProgram == nil || slices.Contains(target.Capabilities, policy.DecisionBundleCapability))
		if failover.DecisionRollout == nil && !supported {
			return nil, enrollment.ErrDenied
		}
		if supported && (failover.DecisionRollout == nil || failover.DecisionRollout.IncludesDecision(target.Device)) {
			algorithmRevision = failover.DecisionRevision
			decisionProgram = failover.DecisionProgram
		}
	}
	// Duplicate graph aliases may address one immutable source profile. Sort
	// and deduplicate before SQL selection to keep lock acquisition stable.
	refs, origins, e := networkProfileOrigins(plan, effective)
	if e != nil {
		return nil, e
	}
	until := approved.UntilMs
	var subscriptionExpiresMs int64
	var selection *catalog.PreparedSelection
	if len(refs) > 0 {
		if plan.Adaptive != nil {
			selection, e = a.Sources.PrepareAdaptiveSelection(ctx, catalog.SelectionTarget{Owner: target.Owner, Device: target.Device}, refs, approved.Mode, until/1000, now)
		} else {
			selection, e = a.Sources.PrepareSelection(ctx, catalog.SelectionTarget{Owner: target.Owner, Device: target.Device}, refs, approved.Mode, until/1000, now)
		}
		if e != nil {
			return nil, e
		}
		until = min(until, selection.ValidUntil()*1000)
		if expires := selection.SubscriptionExpiresMs(); expires == until {
			subscriptionExpiresMs = expires
		}
	}
	compiled, e := configuration.CompileNetworkPlan(ctx, plan, func(ref configuration.ProfileReference) (subscriptions.Profile, error) {
		if selection != nil {
			if p, ok := selection.Profile(catalog.ProfileReference{SourceID: ref.SourceID, ProfileID: ref.ProfileID}); ok {
				return p, nil
			}
		}
		return subscriptions.Profile{}, enrollment.ErrDenied
	})
	if e != nil {
		return nil, e
	}
	if plan.Adaptive != nil {
		if compiled.AlgorithmRevision != configuration.AdaptiveTCPAlgorithm || algorithmRevision != "" {
			return nil, configuration.ErrInvalid
		}
		algorithmRevision = compiled.AlgorithmRevision
	} else if compiled.AlgorithmRevision != "" {
		return nil, configuration.ErrInvalid
	}
	required := []string{"engine-config.v1", "tun.lease.v1", "policy.keybound.v2"}
	if plan.Adaptive != nil {
		required = append(required, adaptiveNetworkCapability)
		usesXMux, err := policy.AdaptiveUsesXMux(compiled.EngineConfig)
		if err != nil {
			return nil, err
		}
		if usesXMux {
			if !slices.Contains(target.Capabilities, policy.RouteXHTTPXMux) {
				return nil, enrollment.ErrDenied
			}
			required = append(required, policy.RouteXHTTPXMux)
		}
		if plan.Network.ModeSelection != nil {
			required = append(required, policy.NetworkModeSelection)
		}
		if plan.Network.HomeProof != nil {
			required = append(required, policy.HomeWiFiProof)
		}
		if plan.Network.CellularDetection != nil {
			required = append(required, policy.CellularDetectionCapability)
		}
	}
	if len(plan.Network.RouteChecks) > 0 {
		if !slices.Contains(target.Capabilities, "route.health.v1") {
			return nil, enrollment.ErrDenied
		}
		required = append(required, "route.health.v1")
		for _, group := range plan.Network.RouteChecks {
			if group.Profile != nil {
				if !slices.Contains(target.Capabilities, policy.RouteCheckPlanV2) {
					return nil, enrollment.ErrDenied
				}
				required = append(required, policy.RouteCheckPlanV2)
				break
			}
		}
		for _, method := range []struct{ name, capability string }{
			{"https_exit_ip", policy.RouteExitIP}, {"https_exit_country", policy.RouteExitCountry},
			{"https_status", policy.RouteHTTPSStatus}, {"https_body", policy.RouteHTTPSBody},
		} {
			for _, group := range plan.Network.RouteChecks {
				if !slices.ContainsFunc(group.AllChecks(), func(check configuration.OutboundCheck) bool { return check.Method == method.name }) {
					continue
				}
				if !slices.Contains(target.Capabilities, method.capability) {
					return nil, enrollment.ErrDenied
				}
				required = append(required, method.capability)
				break
			}
		}
	}
	if plan.Network.RouteFailover != nil {
		required = append(required, "route.failover.v1")
		if rolloutEnabled {
			required = append(required, policy.ReserveProbeCooldown)
		}
	}
	if algorithmRevision != "" {
		required = append(required, policy.RouteDecision)
	}
	required, e = completeNetworkRequirements(required, plan.Graph.NetBird, target)
	if e != nil {
		return nil, e
	}
	var measurements string
	if decisionProgram != nil && plan.Graph.NetBird == nil {
		measurements = confirmedMeasurementContext(approved, effective, plan, rolloutEnabled)
	}
	return &enrollment.PreparedConfiguration{EngineConfig: compiled.EngineConfig, Activation: compiled.Activation,
		MeasurementContext:    measurements,
		SubscriptionExpiresMs: subscriptionExpiresMs,
		RequiredCapabilities:  required, AlgorithmRevision: algorithmRevision, DecisionProgram: decisionProgram, UntilMs: until, Source: approved.Source,
		Fence: &networkFence{overlay: plan.Graph.NetBird, layers: approved.Fence, sources: selection, origins: origins, untilMs: until}}, nil
}

// The restricted option commits the device to both transports. Never trim an
// unsupported branch or truncate the signed capability list to fit its budget.
func completeNetworkRequirements(required []string, peer *configuration.NetBirdNode, target enrollment.ConfigurationTarget) ([]string, error) {
	var overlay []string
	if peer != nil {
		overlay = []string{"overlay.credentials.v1"}
		if peer.RestrictedDetour != "" {
			overlay = append(overlay, "netbird.direct", "netbird.vless", policy.NetBirdRestricted)
		}
	}
	if len(required)+len(overlay) > 16 {
		return nil, configuration.ErrInvalid
	}
	for _, capability := range overlay {
		if !slices.Contains(target.Capabilities, capability) {
			return nil, enrollment.ErrDenied
		}
	}
	return append(required, overlay...), nil
}

func sameNetworkTarget(a, b enrollment.ConfigurationTarget) bool {
	return a.Device == b.Device && a.Owner == b.Owner && a.Thumbprint == b.Thumbprint && a.GrantHash == b.GrantHash && a.CurrentRevision == b.CurrentRevision && slices.Equal(a.Capabilities, b.Capabilities)
}

func networkMode(mode string) bool {
	return mode == "home_wifi" || mode == "wifi" || mode == "cellular_restricted" || mode == "cellular"
}

type networkFence struct {
	overlay *configuration.NetBirdNode
	layers  enrollment.ApprovalFence
	sources *catalog.PreparedSelection
	origins profileOrigins
	untilMs int64
}

func (f *networkFence) Lock(ctx context.Context, tx *sql.Tx, now time.Time) error {
	_, err := f.LockWithSubscriptionExpiry(ctx, tx, now)
	return err
}

func (f *networkFence) LockWithSubscriptionExpiry(ctx context.Context, tx *sql.Tx, now time.Time) (int64, error) {
	if ctx == nil || tx == nil || f == nil || f.layers == nil || f.untilMs <= now.UnixMilli() {
		return 0, enrollment.ErrDenied
	}
	if e := ctx.Err(); e != nil {
		return 0, e
	}
	if e := f.layers.Lock(ctx, tx, now); e != nil {
		return 0, e
	}
	if f.sources == nil {
		return 0, nil
	}
	expires, err := f.sources.LockWithSubscriptionExpiry(ctx, tx, now)
	if err != nil || expires != f.untilMs {
		return 0, err
	}
	return expires, nil
}
