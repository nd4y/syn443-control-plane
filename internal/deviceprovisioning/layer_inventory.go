package deviceprovisioning

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic"
)

// A device view never returns the complete multi-recipient proposal or native
// source credentials. Revision/hash describe desired server configuration;
// PolicyRevision is issued policy history, not a claim of Android activation.
type ConfigurationRevision struct {
	Revision int64  `json:"revision"`
	Hash     string `json:"hash"`
}

type ReportTiming struct {
	ObservedAtMs int64 `json:"observedAtMs"`
	ValidUntilMs int64 `json:"validUntilMs"`
}

type ConfigurationPublication struct {
	AuthorRef     string `json:"authorRef"`
	PublishedAtMs int64  `json:"publishedAtMs"`
	Comment       string `json:"comment,omitempty"`
}

type publicationProjection int

const (
	publicationOmitted publicationProjection = iota
	publicationFacts
	publicationWithComment
)

func (ConfigurationPublication) String() string { return "ConfigurationPublication([redacted])" }
func (ConfigurationPublication) GoString() string {
	return "ConfigurationPublication([redacted])"
}

type ConfigurationInventory struct {
	ReportTiming           *ReportTiming             `json:"reportTiming,omitempty"`
	Previous               *ConfigurationRevision    `json:"previous,omitempty"`
	Publication            *ConfigurationPublication `json:"publication,omitempty"`
	baseHash               string
	Device                 string                              `json:"device"`
	Owner                  string                              `json:"owner"`
	State                  string                              `json:"state"`
	Revision               int64                               `json:"revision"`
	Hash                   string                              `json:"hash"`
	IssuedSettings         *policy.IssuedSettings              `json:"issuedSettings,omitempty"`
	PolicyRevision         int64                               `json:"policyRevision"`
	PublicationSource      string                              `json:"publicationSource,omitempty"`
	Mode                   string                              `json:"mode"`
	ApprovalUntilMs        int64                               `json:"approvalUntilMs"`
	Layers                 []configuration.Layer               `json:"layers"`
	Effective              *configuration.Effective            `json:"effective,omitempty"`
	CurrentRevision        int64                               `json:"currentRevision"`
	Historical             bool                                `json:"historical,omitempty"`
	Activation             *ConfigurationActivation            `json:"activation,omitempty"`
	RouteDiagnosticOptions *supportdiagnostic.RouteOptionsView `json:"routeDiagnosticOptions,omitempty"`
}

type ConfigurationActivation struct {
	State                string `json:"state"`
	PolicyRevision       int64  `json:"policyRevision,omitempty"`
	Outcome              string `json:"outcome,omitempty"`
	ActivePolicyRevision int64  `json:"activePolicyRevision"`
	ReceivedAtMs         int64  `json:"receivedAtMs,omitempty"`
}

func (ConfigurationInventory) String() string   { return "ConfigurationInventory([redacted])" }
func (ConfigurationInventory) GoString() string { return "ConfigurationInventory([redacted])" }

func (c *ConfigurationControl) inventory(ctx context.Context, actor, device string, includeReportExpiry bool, authorityUntil int64, now time.Time) (ConfigurationInventory, error) {
	return c.inventoryAt(ctx, actor, device, 0, "", includeReportExpiry, publicationOmitted, authorityUntil, now)
}

// Historical reads have the same live identity, grant and per-layer ACL gates
// as current reads. A caller must bind the expected immutable revision/hash.
func (c *ConfigurationControl) inventoryAt(ctx context.Context, actor, device string, revision int64, hash string, includeReportExpiry bool, publicationDetails publicationProjection, authorityUntil int64, now time.Time) (ConfigurationInventory, error) {
	return c.inventorySelected(ctx, actor, device, revision, hash, includeReportExpiry, publicationDetails, false, authorityUntil, now)
}

func (c *ConfigurationControl) inventorySelected(ctx context.Context, actor, device string, revision int64, hash string, includeReportExpiry bool, publicationDetails publicationProjection, includeRouteOptions bool, authorityUntil int64, now time.Time) (ConfigurationInventory, error) {
	r := ConfigurationInventory{Device: device, State: "unassigned", Layers: []configuration.Layer{}, Historical: revision > 0}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	started := time.Now()
	current := func() time.Time { return now.Add(time.Since(started)) }
	tx, e := c.Store.DB.BeginTx(ctx, nil)
	if e != nil {
		return r, enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	if e = layerACL(ctx, tx, actor, "configuration.drafts.read", "device", device, current().Unix()); e != nil {
		return r, e
	}
	var routeOptionsUntil int64
	if includeRouteOptions {
		if revision != 0 || c.SupportRouteDiagnostic == nil || archiveControlRole(ctx, tx) != nil {
			return r, enrollment.ErrDenied
		}
	}
	var grant string
	var active, approved, enabled bool
	var accountUntil int64
	var publicationUntil int64
	var publicationGrant string
	var sourcePolicyRevision, sourceRevision int64
	var sourceHash string
	var issuedView []byte
	var routeOptionsRaw []byte
	var jkt string
	// Lock the live authorization rows. The API has only a non-authoritative
	// guard-column UPDATE grant needed by PostgreSQL for SELECT FOR SHARE.
	e = tx.QueryRowContext(ctx, `SELECT d.owner,d.jkt,d.active,d.approved,d.revision,a.enabled,a.valid_until,a.grant_hash,
	  d.offline_until,d.publication_grant_hash,d.publication_source_policy_revision,d.publication_source_revision,d.publication_source_hash,
	  CASE WHEN d.publication_view->>'envelopeHash'=encode(sha256(d.publication),'hex') THEN d.publication_view->'settings' END,
	  CASE WHEN $2::boolean AND d.publication_view->>'envelopeHash'=encode(sha256(d.publication),'hex')
	   AND octet_length((d.publication_view->'routeDiagnosticOptions')::text) BETWEEN 1 AND 8192
	   THEN d.publication_view->'routeDiagnosticOptions' END
	  FROM identity_devices d JOIN identity_accounts a ON a.owner=d.owner WHERE d.id=$1 FOR SHARE OF a,d`, device, includeRouteOptions).Scan(
		&r.Owner, &jkt, &active, &approved, &r.PolicyRevision, &enabled, &accountUntil, &grant, &publicationUntil, &publicationGrant,
		&sourcePolicyRevision, &sourceRevision, &sourceHash, &issuedView, &routeOptionsRaw)
	if e != nil || !active || !approved || !enabled || accountUntil <= current().Unix() {
		return r, enrollment.ErrDenied
	}
	if includeRouteOptions {
		// Match command admission's account/device-before-request lock order.
		routeOptionsUntil, e = routeOptionsGrantUntil(ctx, tx, actor, device, current())
		if e != nil {
			return r, e
		}
	}
	var body []byte
	var preview, owner, thumb, versionGrant string
	var publication ConfigurationPublication
	var sealedComment []byte
	e = tx.QueryRowContext(ctx, `SELECT v.revision,v.body_hash,p.body,v.preview,v.owner,v.jkt,v.grant_hash,h.revision,v.actor,v.approved_at_ms,
	  CASE WHEN $4::boolean THEN v.publication_comment END
	  FROM managed_configuration_heads h
	  JOIN managed_configuration_versions v ON v.device=h.device
	    AND v.revision=CASE WHEN $2::bigint=0 THEN h.revision ELSE $2::bigint END AND v.revision<=h.revision
	  JOIN managed_configuration_previews p ON p.id=v.preview AND p.actor=v.actor AND p.body_hash=v.body_hash
	  WHERE h.device=$1 AND ($2::bigint=0 AND v.body_hash=h.body_hash OR $2::bigint>0 AND v.body_hash=$3)`, device, revision, hash, publicationDetails == publicationWithComment && revision > 0).Scan(
		&r.Revision, &r.Hash, &body, &preview, &owner, &thumb, &versionGrant, &r.CurrentRevision,
		&publication.AuthorRef, &publication.PublishedAtMs, &sealedComment)
	if e == sql.ErrNoRows && revision > 0 {
		return r, enrollment.ErrDenied
	}
	if e != nil && e != sql.ErrNoRows {
		return r, enrollment.ErrUnavailable
	}
	if e == nil {
		if owner != r.Owner || thumb != jkt || versionGrant != grant {
			return r, enrollment.ErrDenied
		}
		raw, e := c.Store.Open(body, layerProposalAAD(preview))
		var proposal LayerProposal
		if e != nil || configurationHash(raw) != r.Hash || identity.DecodeConfiguration(raw, &proposal) != nil {
			return r, enrollment.ErrUnavailable
		}
		selected := false
		for _, bundle := range proposal.Bundles {
			if bundle.Device != device {
				continue
			}
			if selected || bundle.BaseRevision != r.Revision-1 {
				return r, enrollment.ErrUnavailable
			}
			selected = true
			r.Layers = bundle.Layers
			r.baseHash = bundle.BaseHash
		}
		if !selected {
			return r, enrollment.ErrUnavailable
		}
		for _, layer := range r.Layers {
			if e = layerACL(ctx, tx, actor, "configuration.layers.read", layer.Kind, layer.ID, current().Unix()); e != nil {
				return r, e
			}
		}
		effective, _, e := configuration.MergeNetworkPlan(ctx, r.Layers)
		if e != nil || !networkMode(proposal.Mode) {
			return r, enrollment.ErrUnavailable
		}
		r.State = "assigned"
		r.Mode = proposal.Mode
		r.ApprovalUntilMs = proposal.ApprovalUntilMs
		r.Effective = &effective
		if r.ApprovalUntilMs <= current().UnixMilli() {
			r.State = "expired"
		}
	}
	if current().Unix() >= min(authorityUntil, accountUntil) {
		return r, enrollment.ErrDenied
	}
	if !r.Historical {
		if publicationGrant == grant && grant != "" && len(issuedView) > 0 {
			var view *policy.IssuedSettings
			if json.Unmarshal(issuedView, &view) != nil {
				return r, enrollment.ErrUnavailable
			}
			if view != nil && view.Revision == r.PolicyRevision {
				r.IssuedSettings = view
			}
		}
		observation := ConfigurationActivation{State: "awaiting_report"}
		r.PublicationSource = "unlinked"
		if r.PolicyRevision == 0 {
			observation.State = "not_issued"
			r.PublicationSource = "not_issued"
		} else if sourcePolicyRevision == r.PolicyRevision && sourceRevision > 0 && publicationGrant == grant {
			r.PublicationSource = "different_revision"
			if sourceRevision == r.Revision && sourceHash == r.Hash {
				r.PublicationSource = "matches_desired"
			}
		}
		e = tx.QueryRowContext(ctx, `SELECT policy_revision,outcome,active_policy_revision,received_at_ms FROM identity_policy_activation WHERE device=$1`, device).Scan(
			&observation.PolicyRevision, &observation.Outcome, &observation.ActivePolicyRevision, &observation.ReceivedAtMs)
		if e == nil {
			observation.State = "historical"
			if observation.PolicyRevision == r.PolicyRevision && publicationGrant == grant && publicationUntil > current().Unix() {
				observation.State = "reported"
			}
		} else if e != sql.ErrNoRows {
			return r, enrollment.ErrUnavailable
		}
		r.Activation = &observation
	}
	if e = layerACL(ctx, tx, actor, "configuration.drafts.read", "device", device, current().Unix()); e != nil {
		return r, e
	}
	if includeRouteOptions {
		liveUntil, err := routeOptionsGrantUntil(ctx, tx, actor, device, current())
		if err != nil {
			return r, err
		}
		routeOptionsUntil = min(routeOptionsUntil, liveUntil)
	}
	if current().Unix() >= min(authorityUntil, accountUntil) {
		return r, enrollment.ErrDenied
	}
	if e = ctx.Err(); e != nil {
		return r, e
	}
	if e = tx.Commit(); e != nil {
		return r, enrollment.ErrUnavailable
	}
	observed := current()
	if observed.Unix() >= min(authorityUntil, accountUntil) {
		return ConfigurationInventory{}, enrollment.ErrDenied
	}
	if r.Historical && publicationDetails != publicationOmitted && len(publication.AuthorRef) == 43 && configurationObjectID.MatchString(publication.AuthorRef) &&
		publication.PublishedAtMs > 0 && publication.PublishedAtMs <= 8640000000000000 {
		if len(sealedComment) > 0 {
			comment, e := c.Store.Open(sealedComment, publicationCommentAAD(device, r.Revision, r.Hash))
			if e != nil || !validPublicationComment(string(comment)) {
				return ConfigurationInventory{}, enrollment.ErrUnavailable
			}
			publication.Comment = string(comment)
		}
		r.Publication = &publication
	}
	if r.Activation != nil && r.Activation.State == "reported" {
		if publicationUntil <= observed.Unix() {
			r.Activation.State = "historical"
		} else if includeReportExpiry {
			if publicationUntil > 9007199254740991/1000 {
				return ConfigurationInventory{}, enrollment.ErrUnavailable
			}
			r.ReportTiming = &ReportTiming{ObservedAtMs: observed.UnixMilli(), ValidUntilMs: publicationUntil * 1000}
		}
	}
	if includeRouteOptions {
		until := min(authorityUntil, accountUntil, publicationUntil, routeOptionsUntil)
		if observed.Unix() >= routeOptionsUntil || until > 9007199254740991/1000 {
			return ConfigurationInventory{}, enrollment.ErrDenied
		}
		if until <= observed.Unix() {
			view := supportdiagnostic.UnavailableRouteOptions(observed)
			r.RouteDiagnosticOptions = &view
		} else {
			r.RouteDiagnosticOptions = inventoryRouteOptions(routeOptionsRaw, device, jkt, r.PolicyRevision, r.Activation, observed, until*1000)
		}
	}
	return r, nil
}
