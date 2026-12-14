package deviceprovisioning

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

const (
	rolloutPreflightAction = "configuration.rollout.preflight"
	minimumRolloutSamples  = 2
	minimumRolloutAge      = 15 * time.Minute
	rolloutRuntimeAge      = 3 * time.Minute
)

type rolloutPreflightInput struct {
	Device   string `json:"device"`
	Revision int64  `json:"revision"`
	Hash     string `json:"hash"`
	Build    int    `json:"build"`
	Detail   string `json:"detail,omitempty"`
}

func (r rolloutPreflightInput) valid() bool {
	return (r.Detail == "" || r.Detail == "health") && configurationObjectID.MatchString(r.Device) && r.Revision > 0 && r.Revision <= 9007199254740991 &&
		configurationBodyHash.MatchString(r.Hash) && r.Build > 0 && r.Build <= 2100000000
}

// The health breakdown describes a single fresh observation per comparable
// recipient. It never grants rollout authority or reports continuous uptime.
type rolloutHealth struct {
	Online           int `json:"online"`
	Recovering       int `json:"recovering"`
	Other            int `json:"other"`
	RecentActivation int `json:"recentActivation"`
}

type rolloutCoverage struct {
	Health            *rolloutHealth `json:"health,omitempty"`
	Eligible          int            `json:"eligible"`
	Issued            int            `json:"issued"`
	Committed         int            `json:"committed"`
	Degraded          int            `json:"degraded"`
	RolledBack        int            `json:"rolledBack"`
	MissingActivation int            `json:"missingActivation"`
	Comparable        int            `json:"comparable"`
	DifferentBuild    int            `json:"differentBuild"`
	DifferentNetwork  int            `json:"differentNetwork"`
	UnknownRuntime    int            `json:"unknownRuntime"`
}

type rolloutPreflightReport struct {
	State            string          `json:"state"`
	Control          rolloutCoverage `json:"control"`
	Treatment        rolloutCoverage `json:"treatment"`
	Ineligible       int             `json:"ineligible"`
	Unselected       int             `json:"unselected"`
	Superseded       int             `json:"superseded"`
	Build            int             `json:"build"`
	ObservedAtMs     int64           `json:"observedAtMs"`
	MinSamplesPerArm int             `json:"minSamplesPerArm"`
	MinApprovalAgeMs int64           `json:"minApprovalAgeMs"`
}

// The exact approved group proposal is recovered through an authorized anchor.
// All recipients and inherited layers must also be readable by the same actor.
// Reject a partial inventory so its counts cannot reveal an inaccessible member.
func (c *ConfigurationControl) rolloutPreflight(ctx context.Context, actor, request string, input rolloutPreflightInput, until int64, now time.Time) (rolloutPreflightReport, error) {
	if !input.valid() || now.Unix() >= until {
		return rolloutPreflightReport{}, enrollment.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	started := time.Now()
	current := func() time.Time { return now.Add(time.Since(started)) }
	tx, err := c.Store.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return rolloutPreflightReport{}, enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	allow := func(action, kind, id string) error {
		expires, err := layerACLUntil(ctx, tx, actor, action, kind, id, current().Unix())
		if err == nil {
			until = min(until, expires)
		}
		return err
	}
	if err := allow("configuration.drafts.read", "device", input.Device); err != nil {
		return rolloutPreflightReport{}, err
	}
	var preview string
	var sealed []byte
	var approvedAt int64
	err = tx.QueryRowContext(ctx, `SELECT p.id,p.body,v.approved_at_ms FROM managed_configuration_versions v
 JOIN managed_configuration_previews p ON p.id=v.preview AND p.actor=v.actor AND p.body_hash=v.body_hash
 WHERE v.device=$1 AND v.revision=$2 AND v.body_hash=$3`, input.Device, input.Revision, input.Hash).Scan(&preview, &sealed, &approvedAt)
	if err == sql.ErrNoRows {
		return rolloutPreflightReport{}, enrollment.ErrDenied
	}
	if err != nil {
		return rolloutPreflightReport{}, enrollment.ErrUnavailable
	}
	raw, err := c.Store.Open(sealed, layerProposalAAD(preview))
	defer clear(raw)
	var proposal LayerProposal
	if err != nil || configurationHash(raw) != input.Hash || identity.DecodeConfiguration(raw, &proposal) != nil {
		return rolloutPreflightReport{}, enrollment.ErrUnavailable
	}
	if proposal.TargetKind != "group" || !configurationObjectID.MatchString(proposal.TargetID) || proposal.Mode != "wifi" ||
		len(proposal.Bundles) < 1 || len(proposal.Bundles) > 64 || approvedAt <= 0 || approvedAt > now.UnixMilli() ||
		proposal.ApprovalUntilMs <= current().UnixMilli() {
		return rolloutPreflightReport{}, enrollment.ErrDenied
	}
	if err := allow("configuration.drafts.read", "group", proposal.TargetID); err != nil {
		return rolloutPreflightReport{}, err
	}
	seen := make(map[string]bool, len(proposal.Bundles))
	recipients := make([]rolloutRecipient, len(proposal.Bundles))
	for i, bundle := range proposal.Bundles {
		if !configurationObjectID.MatchString(bundle.Device) || bundle.BaseRevision < 0 || bundle.BaseRevision >= 9007199254740991 || seen[bundle.Device] {
			return rolloutPreflightReport{}, enrollment.ErrUnavailable
		}
		seen[bundle.Device] = true
		if err := allow("configuration.drafts.read", "device", bundle.Device); err != nil {
			return rolloutPreflightReport{}, err
		}
		mirrorsGroup := false
		for _, layer := range bundle.Layers {
			mirrorsGroup = mirrorsGroup || layer.Kind == "group" && layer.ID == proposal.TargetID
			if err := allow("configuration.layers.read", layer.Kind, layer.ID); err != nil {
				return rolloutPreflightReport{}, err
			}
		}
		if !mirrorsGroup {
			return rolloutPreflightReport{}, enrollment.ErrDenied
		}
		facts, err := loadRolloutRecipient(ctx, tx, bundle, preview, input.Hash, approvedAt, current().Unix())
		if err != nil {
			return rolloutPreflightReport{}, err
		}
		recipients[i] = facts
		until = min(until, facts.accountUntil)
	}
	if !seen[input.Device] || current().Unix() >= until {
		return rolloutPreflightReport{}, enrollment.ErrDenied
	}
	out := rolloutPreflightReport{Build: input.Build, MinSamplesPerArm: minimumRolloutSamples, MinApprovalAgeMs: minimumRolloutAge.Milliseconds()}
	if input.Detail == "health" {
		out.Control.Health = &rolloutHealth{}
		out.Treatment.Health = &rolloutHealth{}
	}
	var comparablePlan string
	for i, bundle := range proposal.Bundles {
		effective, plan, err := configuration.MergeNetworkPlan(ctx, bundle.Layers)
		if err != nil {
			return rolloutPreflightReport{}, enrollment.ErrUnavailable
		}
		failover := plan.Network.RouteFailover
		if failover == nil || failover.Intent != "INTERNAL" || failover.NetworkMode != "wifi" || failover.DecisionRevision != policy.ConfirmedFailoverAlgorithm ||
			failover.DecisionRollout == nil || bool(failover.DecisionRollout.Paused) || failover.ProbeCooldown || failover.ProbeCooldownRollout != nil ||
			plan.Adaptive != nil || plan.Graph.NetBird != nil || plan.Network.HomeProof != nil || plan.Network.ModeSelection != nil {
			return rolloutPreflightReport{}, enrollment.ErrDenied
		}
		planDigest := configurationHash(effective.Document)
		if comparablePlan != "" && comparablePlan != planDigest {
			return rolloutPreflightReport{}, enrollment.ErrConflict
		}
		comparablePlan = planDigest
		cohorts, err := configuration.PreviewDeviceRollouts(bundle.Device, failover.DecisionRollout, nil)
		if err != nil || failover.DecisionRollout.ControlBasisPoints == 0 {
			return rolloutPreflightReport{}, enrollment.ErrDenied
		}
		facts := recipients[i]
		eligible, err := facts.eligible(ctx, tx, bundle.Device, failover.DecisionProgram != nil)
		if err != nil {
			return rolloutPreflightReport{}, err
		}
		if !eligible {
			out.Ineligible++
			continue
		}
		arm, algorithm, program := &out.Control, policy.BaselineAlgorithm, int64(0)
		switch cohorts["decision"] {
		case configuration.CohortTreatment:
			arm, algorithm = &out.Treatment, policy.ConfirmedFailoverAlgorithm
			if failover.DecisionProgram != nil {
				program = failover.DecisionProgram.Revision
			}
		case configuration.CohortControl:
		default:
			out.Unselected++
			continue
		}
		arm.Eligible++
		if facts.headRevision != bundle.BaseRevision+1 || facts.headHash != input.Hash {
			out.Superseded++
			continue
		}
		facts.count(arm, bundle.BaseRevision+1, approvedAt, input, algorithm, program, now)
	}
	if current().Unix() >= until || current().UnixMilli() >= proposal.ApprovalUntilMs {
		return rolloutPreflightReport{}, enrollment.ErrDenied
	}
	out.State = "insufficient_coverage"
	if out.Control.Degraded+out.Control.RolledBack+out.Treatment.Degraded+out.Treatment.RolledBack > 0 {
		out.State = "activation_failure"
	} else if out.Superseded == 0 && out.Control.Eligible == out.Control.Comparable && out.Treatment.Eligible == out.Treatment.Comparable &&
		out.Control.Comparable >= minimumRolloutSamples && out.Treatment.Comparable >= minimumRolloutSamples &&
		now.UnixMilli()-approvedAt >= minimumRolloutAge.Milliseconds() {
		out.State = "snapshot_ready"
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
 VALUES($1,$2,$3,$4,$5,'','','read')`, actor, rolloutPreflightAction, "group:"+proposal.TargetID, request, current().Unix()); err != nil {
		return rolloutPreflightReport{}, enrollment.ErrUnavailable
	}
	if err := tx.Commit(); err != nil {
		return rolloutPreflightReport{}, enrollment.ErrUnavailable
	}
	out.ObservedAtMs = now.UnixMilli()
	if current().Unix() >= until || current().UnixMilli() >= proposal.ApprovalUntilMs {
		return rolloutPreflightReport{}, enrollment.ErrDenied
	}
	return out, nil
}

type rolloutRecipient struct {
	key, grant, publicationGrant, headHash, sourceHash                                     string
	accountUntil, headRevision, policyRevision, offlineUntil, sourcePolicy, sourceRevision int64
	request, issued                                                                        []byte
	activationRevision, activationActive, activationAt                                     int64
	activation                                                                             string
	reportKey, network, phase                                                              string
	reportRevision, sampledAt, receivedAt                                                  int64
	build                                                                                  int
	engineKnown, engineActive                                                              bool
}

func loadRolloutRecipient(ctx context.Context, tx *sql.Tx, bundle LayerBundle, preview, hash string, approvedAt, now int64) (rolloutRecipient, error) {
	var f rolloutRecipient
	err := tx.QueryRowContext(ctx, `SELECT d.jkt,a.grant_hash,d.publication_grant_hash,d.request_body,a.valid_until,
 h.revision,h.body_hash,d.revision,d.offline_until,d.publication_source_policy_revision,d.publication_source_revision,d.publication_source_hash,
 CASE WHEN d.publication_view->>'envelopeHash'=encode(sha256(d.publication),'hex') THEN d.publication_view->'settings' END,
 COALESCE(p.policy_revision,0),COALESCE(p.active_policy_revision,0),COALESCE(p.received_at_ms,0),COALESCE(p.outcome,''),
 COALESCE(r.key_thumbprint,''),COALESCE(r.policy_revision,0),COALESCE(r.build,0),COALESCE(r.network,''),COALESCE(r.phase,''),
 COALESCE(r.sampled_at_ms,0),COALESCE(r.received_at_ms,0),COALESCE(r.engine_known,false),COALESCE(r.engine_active,false)
 FROM managed_configuration_versions v JOIN managed_configuration_heads h ON h.device=v.device
 JOIN identity_devices d ON d.id=v.device AND d.owner=v.owner AND d.jkt=v.jkt
 JOIN identity_accounts a ON a.owner=d.owner AND a.grant_hash=v.grant_hash
 LEFT JOIN identity_policy_activation p ON p.device=d.id
 LEFT JOIN identity_runtime_observations r ON r.device=d.id
 WHERE d.id=$1 AND v.revision=$2 AND v.preview=$3 AND v.body_hash=$4 AND v.approved_at_ms=$5
   AND d.active AND d.approved AND a.enabled AND a.valid_until>$6 FOR SHARE OF a,d`,
		bundle.Device, bundle.BaseRevision+1, preview, hash, approvedAt, now).Scan(
		&f.key, &f.grant, &f.publicationGrant, &f.request, &f.accountUntil,
		&f.headRevision, &f.headHash, &f.policyRevision, &f.offlineUntil, &f.sourcePolicy, &f.sourceRevision, &f.sourceHash, &f.issued,
		&f.activationRevision, &f.activationActive, &f.activationAt, &f.activation,
		&f.reportKey, &f.reportRevision, &f.build, &f.network, &f.phase, &f.sampledAt, &f.receivedAt, &f.engineKnown, &f.engineActive)
	if err == sql.ErrNoRows {
		return rolloutRecipient{}, enrollment.ErrDenied
	}
	if err != nil {
		return rolloutRecipient{}, enrollment.ErrUnavailable
	}
	return f, nil
}

func (f rolloutRecipient) eligible(ctx context.Context, tx *sql.Tx, device string, requiresProgram bool) (bool, error) {
	var request enrollment.Request
	if identity.Decode(f.request, &request, true) != nil {
		return false, enrollment.ErrUnavailable
	}
	thumb, err := request.Key.Thumbprint()
	if err != nil || thumb != f.key {
		return false, enrollment.ErrUnavailable
	}
	caps, err := enrollment.EffectiveCapabilities(ctx, tx, device, request.Capabilities)
	if err != nil {
		return false, err
	}
	return slices.Contains(caps.Capabilities, "route.failover.v1") && slices.Contains(caps.Capabilities, policy.RouteDecision) &&
		(!requiresProgram || slices.Contains(caps.Capabilities, policy.DecisionBundleCapability)), nil
}

func (f rolloutRecipient) count(arm *rolloutCoverage, approvedRevision, approvedAt int64, input rolloutPreflightInput, algorithm string, program int64, now time.Time) {
	var issued policy.IssuedSettings
	if f.policyRevision < 1 || f.sourcePolicy != f.policyRevision || f.sourceRevision != approvedRevision || f.sourceHash != input.Hash ||
		f.grant == "" || f.publicationGrant != f.grant || f.offlineUntil <= now.Unix() || json.Unmarshal(f.issued, &issued) != nil ||
		issued.Revision != f.policyRevision || issued.AlgorithmRevision != algorithm || issued.DecisionProgramRevision != program || issued.OfflineUntilMs <= now.UnixMilli() {
		return
	}
	arm.Issued++
	if f.activationRevision != f.policyRevision || f.activationAt < approvedAt || f.activationAt > now.UnixMilli() {
		arm.MissingActivation++
		return
	}
	switch f.activation {
	case "rolled_back":
		arm.RolledBack++
		return
	case "degraded":
		arm.Degraded++
		return
	case "committed":
		if f.activationActive != f.policyRevision {
			arm.MissingActivation++
			return
		}
		arm.Committed++
	default:
		arm.MissingActivation++
		return
	}
	// Activation is recorded with second precision. Inside that second the
	// server cannot prove that the observation followed activation.
	if f.reportKey != f.key || f.reportRevision != f.policyRevision || !f.engineKnown || !f.engineActive ||
		f.sampledAt < f.activationAt || f.receivedAt/1000 <= f.activationAt/1000 || f.receivedAt > now.UnixMilli() || f.sampledAt > f.receivedAt+30_000 ||
		f.sampledAt < f.receivedAt-120_000 || now.UnixMilli()-min(f.sampledAt, f.receivedAt) >= rolloutRuntimeAge.Milliseconds() ||
		f.network == "unknown" || f.network == "none" || f.network == "" {
		arm.UnknownRuntime++
	} else if f.build != input.Build {
		arm.DifferentBuild++
	} else if f.network != "wifi" {
		arm.DifferentNetwork++
	} else {
		arm.Comparable++
		if h := arm.Health; h != nil {
			// Count unhealthy observations too: excluding them would bias the comparison.
			switch f.phase {
			case "online":
				h.Online++
			case "recovering":
				h.Recovering++
			default:
				h.Other++
			}
			// Both times are server receipts. Approval age is not device exposure.
			if f.receivedAt-f.activationAt < minimumRolloutAge.Milliseconds() {
				h.RecentActivation++
			}
		}
	}
}
