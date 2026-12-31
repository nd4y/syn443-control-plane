package deviceprovisioning

import (
	"context"
	"encoding/json"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

// ConfigurationProtocol is nonsecret service eligibility only. An owner must
// explicitly declare version two after schema and every consumer are upgraded.
// This value cannot verify that deployment and grants no ACL, MFA or effect.
type ConfigurationProtocol struct {
	Version                     int                       `json:"version"`
	ConfigurationRequestVersion int                       `json:"configurationRequestVersion"`
	PublicationComment          bool                      `json:"publicationComment,omitempty"`
	PromotionPrepare            *promotionPrepareProtocol `json:"promotionPrepare,omitempty"`
	PromotionDraftCreate        *promotionPrepareProtocol `json:"promotionDraftCreate,omitempty"`
	LocalTrialPreflight         *localTrialProtocol       `json:"localTrialPreflight,omitempty"`
	LocalTrialLaunch            *localTrialProtocol       `json:"localTrialLaunch,omitempty"`
}

type promotionPrepareProtocol struct {
	Version     int      `json:"version"`
	Fields      []string `json:"fields"`
	TargetKinds []string `json:"targetKinds"`
}

func (ConfigurationProtocol) String() string   { return "ConfigurationProtocol([redacted])" }
func (ConfigurationProtocol) GoString() string { return "ConfigurationProtocol([redacted])" }

func declaredConfigurationRequestVersion(version int) (int, error) {
	switch version {
	case 0, 1:
		return 1, nil
	case 2:
		return 2, nil
	default:
		return 0, enrollment.ErrDenied
	}
}

// Only Dispatch admits this read: restricted runtime role, current control JWT
// and exact DPoP first. No object/account data, SQL mutation, compiler/provider
// call or fresh-MFA promotion occurs here. The original receipt deadline still
// covers blocking role/verifier admission before this pure read.
func (c *ConfigurationControl) protocolInformation(ctx context.Context, payload json.RawMessage, until int64, current func() time.Time) (ConfigurationProtocol, error) {
	var result ConfigurationProtocol
	if c == nil || ctx == nil || current == nil || ctx.Err() != nil || current().Unix() >= until {
		return result, enrollment.ErrDenied
	}
	var input struct {
		IncludePublicationComment   json.RawMessage `json:"includePublicationComment,omitempty"`
		IncludePromotionPrepare     json.RawMessage `json:"includePromotionPrepare,omitempty"`
		IncludePromotionDraftCreate json.RawMessage `json:"includePromotionDraftCreate,omitempty"`
		IncludeLocalTrialPreflight  json.RawMessage `json:"includeLocalTrialPreflight,omitempty"`
		IncludeLocalTrialLaunch     json.RawMessage `json:"includeLocalTrialLaunch,omitempty"`
	}
	if identity.DecodeConfiguration(payload, &input) != nil ||
		(input.IncludeLocalTrialLaunch != nil && (string(input.IncludeLocalTrialLaunch) != "true" || input.IncludeLocalTrialPreflight != nil ||
			input.IncludePublicationComment != nil || input.IncludePromotionPrepare != nil || input.IncludePromotionDraftCreate != nil)) ||
		(input.IncludePublicationComment != nil && string(input.IncludePublicationComment) != "true") ||
		(input.IncludeLocalTrialPreflight != nil && string(input.IncludeLocalTrialPreflight) != "true") ||
		(input.IncludePromotionPrepare != nil && string(input.IncludePromotionPrepare) != "true") ||
		(input.IncludePromotionDraftCreate != nil && string(input.IncludePromotionDraftCreate) != "true") {
		return result, enrollment.ErrDenied
	}
	version, e := declaredConfigurationRequestVersion(c.ConfigurationRequestVersion)
	if e != nil || ctx.Err() != nil || current().Unix() >= until {
		return result, enrollment.ErrDenied
	}
	result = ConfigurationProtocol{Version: 1, ConfigurationRequestVersion: version, PublicationComment: input.IncludePublicationComment != nil}
	if input.IncludePromotionPrepare != nil {
		result.PromotionPrepare = &promotionPrepareProtocol{Version: 1, Fields: []string{promotionStrategyField}, TargetKinds: []string{"group", "template"}}
	}
	if input.IncludePromotionDraftCreate != nil {
		result.PromotionDraftCreate = &promotionPrepareProtocol{Version: 1, Fields: []string{promotionStrategyField}, TargetKinds: []string{"group", "template"}}
	}
	if input.IncludeLocalTrialPreflight != nil && version == 2 && c.localTrialPreflight.matches(c) {
		if current().Unix() >= until || ctx.Err() != nil {
			return ConfigurationProtocol{}, enrollment.ErrDenied
		}
		result.LocalTrialPreflight = trialProtocolMode("checkOnly")
	}
	if input.IncludeLocalTrialLaunch != nil && version == 2 && c.localTrialLaunch.matches(c) {
		if current().Unix() >= until || ctx.Err() != nil {
			return ConfigurationProtocol{}, enrollment.ErrDenied
		}
		result.LocalTrialLaunch = trialProtocolMode("confirmAfterReview")
	}
	return result, nil
}
