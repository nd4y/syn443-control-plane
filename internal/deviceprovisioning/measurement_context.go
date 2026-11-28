package deviceprovisioning

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"github.com/nd4y/syn443-control-plane/internal/configuration"
)

// Called after actual decision eligibility. Only the approved statement knows
// whether this device received a direct assignment or a rollout treatment.
// This internal digest is keyed per device before any value leaves the issuer.
func confirmedMeasurementContext(approved *ApprovedNetworkLayers, effective configuration.Effective, plan configuration.NetworkPlan, cooldownEnabled bool) string {
	f := plan.Network.RouteFailover
	if approved.Source.Revision <= 0 || approved.approvalKind == "" || approved.approvalID == "" || f == nil || f.DecisionProgram == nil {
		return ""
	}
	// Keep the original program intact for signing. Only these two fields may
	// vary across consecutive activations that share diagnostic durations.
	program := *f.DecisionProgram
	program.Revision, program.Confirmations = 0, 0
	failover := *f
	failover.DecisionProgram = &program
	plan.Network.RouteFailover = &failover

	type layer struct {
		Kind, ID    string
		Priority    int
		Permissions []configuration.Permission
	}
	layers := make([]layer, 0, len(approved.Layers))
	for _, item := range approved.Layers {
		layers = append(layers, layer{item.Kind, item.ID, item.Priority, item.Permissions})
	}
	origins := make(map[string]configuration.Origin, len(effective.Fields))
	for field, origin := range effective.Fields {
		origin.Revision = 0
		origins[field] = origin
	}
	// The whole effective plan retains both independent rollout definitions
	// (including pause and control shares), checks, routes and source references.
	lineage := struct {
		Kind, ID, Mode string
		Plan           configuration.NetworkPlan
		Origins        map[string]configuration.Origin
		Layers         []layer
		CooldownServed bool
	}{approved.approvalKind, approved.approvalID, approved.Mode, plan, origins, layers, cooldownEnabled}
	raw, err := json.Marshal(lineage)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
