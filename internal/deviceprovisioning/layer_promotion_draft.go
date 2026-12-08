package deviceprovisioning

import (
	"encoding/json"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

// The review is checked again at first save. The saved ordinary draft is an
// independent snapshot, so an exact retained receipt never reruns this copy.
type promotionDraftCreation struct {
	Version    int                        `json:"version"`
	Source     promotionSourceBinding     `json:"source"`
	Target     promotionTargetBinding     `json:"target"`
	Field      string                     `json:"field"`
	Value      string                     `json:"value"`
	Recipients []promotionRecipientEffect `json:"recipients"`
}

func (promotionDraftCreation) String() string     { return "PromotionDraftCreation([redacted])" }
func (v promotionDraftCreation) GoString() string { return v.String() }

func promotionDraftReview(prepared promotionPreparation) promotionDraftCreation {
	return promotionDraftCreation{Version: 1, Source: prepared.Source, Target: prepared.Target,
		Field: prepared.Field, Value: prepared.Value, Recipients: prepared.Recipients}
}

func (v promotionDraftCreation) selection(draftID string) promotionPrepareInput {
	return promotionPrepareInput{SourceDevice: v.Source.Device, SourceBaseRevision: v.Source.BaseRevision,
		SourceBaseHash: v.Source.BaseHash, SourceDraftID: v.Source.DraftID, SourceDraftRevision: v.Source.DraftRevision,
		TargetKind: v.Target.Kind, TargetID: v.Target.ID, TargetDraftID: draftID, Field: v.Field, ExpectedValue: v.Value}
}

func (v promotionDraftCreation) valid(draft ConfigurationDraft) bool {
	if v.Version != 1 || draft.Revision != 0 || draft.SavedAtMs != 0 || draft.Proposal.DraftID != draft.ID ||
		draft.Proposal.DraftRevision != 1 || !v.selection(draft.ID).valid() ||
		v.Target.Kind != draft.Proposal.TargetKind || v.Target.ID != draft.Proposal.TargetID ||
		v.Target.Revision < 1 || v.Target.Revision > 9007199254740991 || !configurationBodyHash.MatchString(v.Target.Hash) ||
		len(v.Recipients) < 1 || len(v.Recipients) > 64 {
		return false
	}
	seen := make(map[string]bool, len(v.Recipients))
	for _, recipient := range v.Recipients {
		if !configurationObjectID.MatchString(recipient.Device) || seen[recipient.Device] ||
			!promotionStrategy(recipient.Before) || !promotionStrategy(recipient.After) ||
			recipient.EffectiveChanged != (recipient.Before != recipient.After) ||
			(recipient.EffectiveChanged && recipient.After != v.Value) {
			return false
		}
		seen[recipient.Device] = true
	}
	return seen[v.Source.Device]
}

func decodeConfigurationDraftPut(payload json.RawMessage) (ConfigurationDraft, *promotionDraftCreation, error) {
	var input struct {
		Draft     ConfigurationDraft `json:"draft"`
		Promotion json.RawMessage    `json:"promotion,omitempty"`
	}
	if identity.DecodeConfiguration(payload, &input) != nil {
		return ConfigurationDraft{}, nil, enrollment.ErrDenied
	}
	if input.Promotion == nil {
		return input.Draft, nil, nil
	}
	var review promotionDraftCreation
	if identity.DecodeConfiguration(input.Promotion, &review) != nil || !review.valid(input.Draft) {
		return ConfigurationDraft{}, nil, enrollment.ErrDenied
	}
	var presence struct {
		Recipients []map[string]json.RawMessage `json:"recipients"`
	}
	if json.Unmarshal(input.Promotion, &presence) != nil {
		return ConfigurationDraft{}, nil, enrollment.ErrDenied
	}
	for _, recipient := range presence.Recipients {
		value := string(recipient["effectiveChanged"])
		if value != "true" && value != "false" {
			return ConfigurationDraft{}, nil, enrollment.ErrDenied
		}
	}
	return input.Draft, &review, nil
}
