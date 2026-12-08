package deviceprovisioning

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

const promotionPrepareAction = "configuration.promotion.prepare"
const promotionStrategyField = "/network/dnsStrategy"

// This read derives a portable proposal. It supplies no publication ticket and
// does not keep the source draft current after its transaction has completed.
type promotionPrepareInput struct {
	SourceDevice        string `json:"sourceDevice"`
	SourceBaseRevision  int64  `json:"sourceBaseRevision"`
	SourceBaseHash      string `json:"sourceBaseHash"`
	SourceDraftID       string `json:"sourceDraftId"`
	SourceDraftRevision int64  `json:"sourceDraftRevision"`
	TargetKind          string `json:"targetKind"`
	TargetID            string `json:"targetId"`
	TargetDraftID       string `json:"targetDraftId"`
	Field               string `json:"field"`
	ExpectedValue       string `json:"expectedValue"`
}

func (promotionPrepareInput) String() string     { return "PromotionPrepareInput([redacted])" }
func (v promotionPrepareInput) GoString() string { return v.String() }

func promotionStrategy(value string) bool {
	return value == "prefer_ipv4" || value == "prefer_ipv6" || value == "ipv4_only" || value == "ipv6_only"
}

func (v promotionPrepareInput) valid() bool {
	return configurationObjectID.MatchString(v.SourceDevice) &&
		v.SourceBaseRevision > 0 && v.SourceBaseRevision <= 9007199254740991 && configurationBodyHash.MatchString(v.SourceBaseHash) &&
		configurationObjectID.MatchString(v.SourceDraftID) && v.SourceDraftRevision > 0 && v.SourceDraftRevision <= 9007199254740991 &&
		(v.TargetKind == "group" || v.TargetKind == "template") && configurationObjectID.MatchString(v.TargetID) &&
		configurationObjectID.MatchString(v.TargetDraftID) && v.TargetDraftID != v.SourceDraftID &&
		v.Field == promotionStrategyField && promotionStrategy(v.ExpectedValue)
}

type promotionSourceBinding struct {
	Device        string `json:"device"`
	BaseRevision  int64  `json:"baseRevision"`
	BaseHash      string `json:"baseHash"`
	DraftID       string `json:"draftId"`
	DraftRevision int64  `json:"draftRevision"`
}

type promotionTargetBinding struct {
	Kind     string `json:"kind"`
	ID       string `json:"id"`
	Revision int64  `json:"revision"`
	Hash     string `json:"hash"`
}

type promotionRecipientEffect struct {
	Device           string `json:"device"`
	Before           string `json:"before"`
	After            string `json:"after"`
	EffectiveChanged bool   `json:"effectiveChanged"`
}

type promotionPreparation struct {
	Version      int                        `json:"version"`
	ObservedAtMs int64                      `json:"observedAtMs"`
	ExpiresAtMs  int64                      `json:"expiresAtMs"`
	Source       promotionSourceBinding     `json:"source"`
	Target       promotionTargetBinding     `json:"target"`
	Field        string                     `json:"field"`
	Value        string                     `json:"value"`
	Recipients   []promotionRecipientEffect `json:"recipients"`
	Proposal     LayerProposal              `json:"proposal"`
}

func (promotionPreparation) String() string     { return "PromotionPreparation([advisory,redacted])" }
func (v promotionPreparation) GoString() string { return v.String() }

type promotionDeviceView struct {
	device, mode, hash        string
	revision, approvalUntilMs int64
	layers                    []configuration.Layer
}

func (promotionDeviceView) String() string     { return "PromotionDeviceView([redacted])" }
func (v promotionDeviceView) GoString() string { return v.String() }

func samePromotionValue(a, b any) bool {
	x, ex := json.Marshal(a)
	y, ey := json.Marshal(b)
	return ex == nil && ey == nil && bytes.Equal(x, y)
}

func promotionLayerKey(layer configuration.Layer) string { return layer.Kind + "\x00" + layer.ID }

// Source parent bytes, permissions and identities remain unchanged. Only the
// effective scalar from an own device/local edit may be projected.
func sourcePromotionValue(ctx context.Context, input promotionPrepareInput, source promotionDeviceView, draft ConfigurationDraft) (string, error) {
	p := draft.Proposal
	if draft.ID != input.SourceDraftID || draft.Revision != input.SourceDraftRevision || p.DraftID != draft.ID || p.DraftRevision != draft.Revision ||
		p.TargetKind != "device" || p.TargetID != input.SourceDevice || p.Mode != source.mode || len(p.Bundles) != 1 ||
		source.device != input.SourceDevice || source.revision != input.SourceBaseRevision || source.hash != input.SourceBaseHash {
		return "", enrollment.ErrDenied
	}
	bundle := p.Bundles[0]
	if bundle.Device != source.device || bundle.BaseRevision != source.revision || bundle.BaseHash != source.hash || p.ApprovalUntilMs > source.approvalUntilMs {
		return "", enrollment.ErrDenied
	}
	originals := map[string]configuration.Layer{}
	for _, layer := range source.layers {
		originals[promotionLayerKey(layer)] = layer
	}
	own := func(layer configuration.Layer) bool {
		return (layer.Kind == "device" || layer.Kind == "local") && layer.ID == source.device
	}
	for _, layer := range bundle.Layers {
		key := promotionLayerKey(layer)
		original, exists := originals[key]
		if !exists {
			if !own(layer) || layer.Revision != 1 || layer.Priority != 0 || len(layer.Permissions) != 0 {
				return "", enrollment.ErrDenied
			}
		} else if !own(layer) {
			if !samePromotionValue(layer, original) {
				return "", enrollment.ErrDenied
			}
		} else {
			if layer.Priority != original.Priority || !samePromotionValue(layer.Permissions, original.Permissions) {
				return "", enrollment.ErrDenied
			}
			copy := layer
			copy.Revision = original.Revision
			if samePromotionValue(copy, original) {
				if layer.Revision != original.Revision {
					return "", enrollment.ErrDenied
				}
			} else if original.Revision >= 9007199254740991 || layer.Revision != original.Revision+1 {
				return "", enrollment.ErrDenied
			}
		}
		delete(originals, key)
	}
	if len(originals) != 0 {
		return "", enrollment.ErrDenied
	}
	_, before, err := configuration.MergeNetworkPlan(ctx, source.layers)
	if err != nil {
		return "", enrollment.ErrDenied
	}
	effective, after, err := configuration.MergeNetworkPlan(ctx, bundle.Layers)
	if err != nil || before.Network.DNSStrategy == after.Network.DNSStrategy || after.Network.DNSStrategy != input.ExpectedValue {
		return "", enrollment.ErrDenied
	}
	origin, ok := effective.Fields[promotionStrategyField]
	if !ok || origin.LayerID != source.device || (origin.Kind != "device" && origin.Kind != "local") {
		return "", enrollment.ErrDenied
	}
	return after.Network.DNSStrategy, nil
}

// An ancestor object replacement would copy unrelated settings. This first
// slice accepts an independent scalar entry and rejects overlapping paths.
func projectPromotionStrategy(layer configuration.Layer, value string) (configuration.Layer, error) {
	if !promotionStrategy(value) || (layer.Kind != "group" && layer.Kind != "template") || layer.Revision < 1 || layer.Revision >= 9007199254740991 {
		return configuration.Layer{}, enrollment.ErrDenied
	}
	var owned configuration.Layer
	raw, err := json.Marshal(layer)
	if err != nil || json.Unmarshal(raw, &owned) != nil {
		return configuration.Layer{}, enrollment.ErrDenied
	}
	matched := -1
	for i, change := range owned.Changes {
		if change.Path == "/" {
			return configuration.Layer{}, enrollment.ErrDenied
		}
		if change.Path == promotionStrategyField {
			if matched >= 0 {
				return configuration.Layer{}, enrollment.ErrDenied
			}
			matched = i
		}
		if len(change.Path) < len(promotionStrategyField) && bytes.HasPrefix([]byte(promotionStrategyField), []byte(change.Path+"/")) ||
			len(change.Path) > len(promotionStrategyField) && bytes.HasPrefix([]byte(change.Path), []byte(promotionStrategyField+"/")) {
			return configuration.Layer{}, enrollment.ErrDenied
		}
	}
	if matched >= 0 {
		change := owned.Changes[matched]
		var old string
		if change.Operation != "set" || json.Unmarshal(change.Value, &old) != nil || old == value {
			return configuration.Layer{}, enrollment.ErrDenied
		}
		owned.Changes[matched].Value, _ = json.Marshal(value)
		owned.Revision++
		return owned, nil
	}
	encoded, _ := json.Marshal(value)
	owned.Changes = append(owned.Changes, configuration.Change{Path: promotionStrategyField, Operation: "set", Value: encoded})
	owned.Revision++
	return owned, nil
}

type promotionPermit func(action, kind, id string) error

// The API role reads only its existing portable inventory and guard columns.
// No owner/key/grant field is returned to the caller.
func (c *ConfigurationControl) promotionDevice(ctx context.Context, tx *sql.Tx, device string, permit promotionPermit, current func() time.Time, deadline *int64) (promotionDeviceView, error) {
	var view promotionDeviceView
	if err := permit("configuration.drafts.read", "device", device); err != nil {
		return view, err
	}
	var owner, key, grant string
	var active, approved, enabled bool
	var accountUntil int64
	err := tx.QueryRowContext(ctx, `SELECT d.owner,d.jkt,d.active,d.approved,a.enabled,a.valid_until,a.grant_hash
 FROM identity_devices d JOIN identity_accounts a ON a.owner=d.owner WHERE d.id=$1 FOR SHARE OF a,d`, device).Scan(&owner, &key, &active, &approved, &enabled, &accountUntil, &grant)
	if err != nil || !active || !approved || !enabled || accountUntil <= current().Unix() || accountUntil > 9007199254740991/1000 {
		return view, enrollment.ErrDenied
	}
	*deadline = min(*deadline, accountUntil*1000)
	var body []byte
	var preview, versionOwner, versionKey, versionGrant string
	err = tx.QueryRowContext(ctx, `SELECT h.revision,h.body_hash,p.body,v.preview,v.owner,v.jkt,v.grant_hash
 FROM managed_configuration_heads h
 JOIN managed_configuration_versions v ON v.device=h.device AND v.revision=h.revision AND v.body_hash=h.body_hash
 JOIN managed_configuration_previews p ON p.id=v.preview AND p.actor=v.actor AND p.body_hash=v.body_hash
 WHERE h.device=$1`, device).Scan(&view.revision, &view.hash, &body, &preview, &versionOwner, &versionKey, &versionGrant)
	if err != nil || owner != versionOwner || key != versionKey || grant != versionGrant {
		return view, enrollment.ErrDenied
	}
	raw, err := c.Store.Open(body, layerProposalAAD(preview))
	var p LayerProposal
	if err != nil || len(raw) > 262144 || configurationHash(raw) != view.hash || identity.DecodeConfiguration(raw, &p) != nil {
		return view, enrollment.ErrUnavailable
	}
	view.device, view.mode, view.approvalUntilMs = device, p.Mode, p.ApprovalUntilMs
	selected := false
	for _, bundle := range p.Bundles {
		if bundle.Device == device {
			if selected || bundle.BaseRevision != view.revision-1 {
				return promotionDeviceView{}, enrollment.ErrUnavailable
			}
			selected = true
			view.layers = bundle.Layers
		}
	}
	if !selected || view.layers == nil || !networkMode(view.mode) || view.approvalUntilMs <= current().UnixMilli() {
		return promotionDeviceView{}, enrollment.ErrDenied
	}
	for _, layer := range view.layers {
		if err := permit("configuration.layers.read", layer.Kind, layer.ID); err != nil {
			return promotionDeviceView{}, err
		}
	}
	if _, _, err := configuration.MergeNetworkPlan(ctx, view.layers); err != nil {
		return promotionDeviceView{}, enrollment.ErrDenied
	}
	return view, nil
}

func (c *ConfigurationControl) promotionSourceDraft(ctx context.Context, tx *sql.Tx, actor string, input promotionPrepareInput, current func() time.Time, deadline *int64) (ConfigurationDraft, error) {
	var result ConfigurationDraft
	var kind, target, hash string
	var revision, saved, expires int64
	var protected []byte
	var discarded bool
	err := tx.QueryRowContext(ctx, `SELECT target_kind,target_id,revision,body_hash,body,saved_ms,expires_ms,discarded
 FROM managed_configuration_drafts WHERE actor=$1 AND id=$2 FOR SHARE`, actor, input.SourceDraftID).Scan(&kind, &target, &revision, &hash, &protected, &saved, &expires, &discarded)
	if err != nil || discarded || kind != "device" || target != input.SourceDevice || revision != input.SourceDraftRevision || expires <= current().UnixMilli() {
		return result, enrollment.ErrDenied
	}
	*deadline = min(*deadline, expires)
	raw, err := c.Store.Open(protected, configurationDraftAAD(actor, input.SourceDraftID, revision))
	if err != nil || len(raw) > 262144 || configurationHash(raw) != hash || identity.DecodeConfiguration(raw, &result) != nil || result.SavedAtMs != saved {
		return ConfigurationDraft{}, enrollment.ErrUnavailable
	}
	return result, nil
}

func (c *ConfigurationControl) preparePromotion(ctx context.Context, actor, request string, input promotionPrepareInput, authorityUntil int64, now time.Time) (promotionPreparation, error) {
	var empty promotionPreparation
	if c == nil || c.Store == nil || c.Store.DB == nil || ctx == nil || ctx.Err() != nil || !input.valid() ||
		!configurationRequestID.MatchString(actor) || !configurationRequestID.MatchString(request) || authorityUntil <= now.Unix() || authorityUntil > 9007199254740991/1000 {
		return empty, enrollment.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	started := time.Now()
	current := func() time.Time { return now.Add(time.Since(started)) }
	tx, err := c.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return empty, enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	// The existing publisher takes the exclusive form before changing heads,
	// parent layers or assignments. This bounded read uses the same lock order
	// and current API-role privileges without acquiring publication authority.
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended('configuration-layer-authority',0))`); err != nil {
		return empty, enrollment.ErrUnavailable
	}
	result, err := c.promotionSnapshot(ctx, tx, actor, input, authorityUntil, now, current)
	if err != nil {
		return empty, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
 VALUES($1,$2,$3,$4,$5,'','','read')`, actor, promotionPrepareAction, input.TargetKind+":"+input.TargetID, request, current().Unix()); err != nil {
		return empty, enrollment.ErrUnavailable
	}
	if current().UnixMilli() >= result.ExpiresAtMs || ctx.Err() != nil {
		return empty, enrollment.ErrDenied
	}
	if err := tx.Commit(); err != nil {
		return empty, enrollment.ErrUnavailable
	}
	if current().UnixMilli() >= result.ExpiresAtMs || ctx.Err() != nil {
		return empty, enrollment.ErrDenied
	}
	return result, nil
}

// Caller holds the shared publisher lock. This snapshot is reused inside a
// guarded draft save, before the existing draft and receipt are committed.
func (c *ConfigurationControl) promotionSnapshot(ctx context.Context, tx *sql.Tx, actor string, input promotionPrepareInput, authorityUntil int64, now time.Time, current func() time.Time) (promotionPreparation, error) {
	var empty promotionPreparation
	deadline := min(authorityUntil*1000, now.Add(180*time.Second).UnixMilli())
	permit := func(action, kind, id string) error {
		until, err := layerACLUntil(ctx, tx, actor, action, kind, id, current().Unix())
		if err != nil || until <= current().Unix() || until > 9007199254740991/1000 {
			return enrollment.ErrDenied
		}
		deadline = min(deadline, until*1000)
		return nil
	}
	for _, action := range []string{"configuration.drafts.read", "configuration.drafts.write", "configuration.preview"} {
		if err := permit(action, input.TargetKind, input.TargetID); err != nil {
			return empty, err
		}
	}
	scope := LayerProposal{TargetKind: input.TargetKind, TargetID: input.TargetID}
	ids, err := configurationDevices(ctx, tx, scope)
	if err != nil || !slices.Contains(ids, input.SourceDevice) {
		return empty, enrollment.ErrDenied
	}
	views := make([]promotionDeviceView, len(ids))
	var source promotionDeviceView
	for i, device := range ids {
		if err := permit("configuration.assignments.write", "device", device); err != nil {
			return empty, err
		}
		view, err := c.promotionDevice(ctx, tx, device, permit, current, &deadline)
		if err != nil {
			return empty, err
		}
		views[i] = view
		if device == input.SourceDevice {
			source = view
		}
	}
	draft, err := c.promotionSourceDraft(ctx, tx, actor, input, current, &deadline)
	if err != nil {
		return empty, err
	}
	deadline = min(deadline, draft.Proposal.ApprovalUntilMs)
	value, err := sourcePromotionValue(ctx, input, source, draft)
	if err != nil {
		return empty, err
	}
	var original configuration.Layer
	for _, layer := range source.layers {
		if layer.Kind == input.TargetKind && layer.ID == input.TargetID {
			original = layer
		}
	}
	if original.Revision < 1 {
		return empty, enrollment.ErrDenied
	}
	raw, _ := json.Marshal(original)
	var globalRevision int64
	var globalHash string
	if err := tx.QueryRowContext(ctx, `SELECT revision,body_hash FROM managed_configuration_layer_heads WHERE kind=$1 AND id=$2`, input.TargetKind, input.TargetID).Scan(&globalRevision, &globalHash); err != nil || globalRevision != original.Revision || globalHash != configurationHash(raw) {
		return empty, enrollment.ErrConflict
	}
	projected, err := projectPromotionStrategy(original, value)
	if err != nil {
		return empty, err
	}
	result := promotionPreparation{Version: 1, Source: promotionSourceBinding{input.SourceDevice, input.SourceBaseRevision, input.SourceBaseHash, input.SourceDraftID, input.SourceDraftRevision},
		Target: promotionTargetBinding{input.TargetKind, input.TargetID, globalRevision, globalHash}, Field: promotionStrategyField, Value: value, Recipients: []promotionRecipientEffect{},
		Proposal: LayerProposal{DraftID: input.TargetDraftID, DraftRevision: 1, TargetKind: input.TargetKind, TargetID: input.TargetID, Mode: source.mode, ApprovalUntilMs: source.approvalUntilMs, Bundles: []LayerBundle{}}}
	for _, view := range views {
		if view.mode != source.mode || view.approvalUntilMs != source.approvalUntilMs {
			return empty, enrollment.ErrDenied
		}
		layers := append([]configuration.Layer(nil), view.layers...)
		found := false
		for i, layer := range layers {
			if layer.Kind == input.TargetKind && layer.ID == input.TargetID {
				if found || !samePromotionValue(layer, original) {
					return empty, enrollment.ErrConflict
				}
				layers[i], found = projected, true
			}
		}
		if !found {
			return empty, enrollment.ErrConflict
		}
		_, before, e1 := configuration.MergeNetworkPlan(ctx, view.layers)
		_, after, e2 := configuration.MergeNetworkPlan(ctx, layers)
		if e1 != nil || e2 != nil {
			return empty, enrollment.ErrDenied
		}
		if before.Network.DNSStrategy != after.Network.DNSStrategy && after.Network.DNSStrategy != value {
			return empty, enrollment.ErrDenied
		}
		result.Recipients = append(result.Recipients, promotionRecipientEffect{view.device, before.Network.DNSStrategy, after.Network.DNSStrategy, before.Network.DNSStrategy != after.Network.DNSStrategy})
		result.Proposal.Bundles = append(result.Proposal.Bundles, LayerBundle{Device: view.device, BaseRevision: view.revision, BaseHash: view.hash, Layers: layers})
	}
	// Recheck current heads and the complete cohort in this same transaction.
	// Later edits still require a fresh product review; this response is advisory.
	currentIDs, err := configurationDevices(ctx, tx, scope)
	if err != nil || !slices.Equal(ids, currentIDs) {
		return empty, enrollment.ErrConflict
	}
	var finalTargetRevision int64
	var finalTargetHash string
	if err := tx.QueryRowContext(ctx, `SELECT revision,body_hash FROM managed_configuration_layer_heads WHERE kind=$1 AND id=$2`, input.TargetKind, input.TargetID).Scan(&finalTargetRevision, &finalTargetHash); err != nil || finalTargetRevision != globalRevision || finalTargetHash != globalHash {
		return empty, enrollment.ErrConflict
	}
	for _, view := range views {
		var revision int64
		var hash string
		if err := tx.QueryRowContext(ctx, `SELECT revision,body_hash FROM managed_configuration_heads WHERE device=$1`, view.device).Scan(&revision, &hash); err != nil || revision != view.revision || hash != view.hash {
			return empty, enrollment.ErrConflict
		}
	}
	result.ObservedAtMs = current().UnixMilli()
	result.ExpiresAtMs = min(deadline, result.Proposal.ApprovalUntilMs)
	encoded, err := json.Marshal(result)
	if err != nil || len(encoded) > 262144 || result.ExpiresAtMs <= result.ObservedAtMs || validateProposalShape(ctx, result.Proposal, current()) != nil || ctx.Err() != nil {
		return empty, enrollment.ErrDenied
	}
	return result, nil
}
