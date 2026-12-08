package deviceprovisioning

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func promotionDraftPureFixture(t *testing.T) (ConfigurationDraft, promotionDraftCreation) {
	t.Helper()
	selection, _, source := promotionPureFixture(t)
	draft := ConfigurationDraft{ID: selection.TargetDraftID, Proposal: source.Proposal}
	draft.Proposal.DraftID, draft.Proposal.DraftRevision = draft.ID, 1
	draft.Proposal.TargetKind, draft.Proposal.TargetID = selection.TargetKind, selection.TargetID
	review := promotionDraftCreation{Version: 1,
		Source: promotionSourceBinding{selection.SourceDevice, selection.SourceBaseRevision, selection.SourceBaseHash, selection.SourceDraftID, selection.SourceDraftRevision},
		Target: promotionTargetBinding{selection.TargetKind, selection.TargetID, 1, strings.Repeat("b", 64)},
		Field:  selection.Field, Value: selection.ExpectedValue,
		Recipients: []promotionRecipientEffect{{selection.SourceDevice, "prefer_ipv4", selection.ExpectedValue, true}}}
	return draft, review
}

func TestPromotionDraftCreationClosedReviewAndLegacyPayload(t *testing.T) {
	draft, review := promotionDraftPureFixture(t)
	for _, guarded := range []bool{false, true} {
		input := map[string]any{"draft": draft}
		if guarded {
			input["promotion"] = review
		}
		raw, _ := json.Marshal(input)
		decoded, guard, err := decodeConfigurationDraftPut(raw)
		if err != nil || !samePromotionValue(decoded, draft) || (guard != nil) != guarded {
			t.Fatal("closed draft payload did not retain its explicit mode")
		}
		if guard != nil && (!samePromotionValue(*guard, review) || !samePromotionValue(guard.selection(draft.ID), review.selection(draft.ID))) {
			t.Fatal("selection or review binding changed")
		}
	}
}

func TestPromotionDraftCreationRejectsMalformedReviewAndExpandedScope(t *testing.T) {
	draft, review := promotionDraftPureFixture(t)
	for name, mutate := range map[string]func(map[string]any){
		"null":    func(v map[string]any) { v["promotion"] = nil },
		"unknown": func(v map[string]any) { v["promotion"].(map[string]any)["extra"] = true },
		"version": func(v map[string]any) { v["promotion"].(map[string]any)["version"] = 2 },
		"field":   func(v map[string]any) { v["promotion"].(map[string]any)["field"] = "/network" },
		"uppercase-hash": func(v map[string]any) {
			v["promotion"].(map[string]any)["target"].(map[string]any)["hash"] = strings.Repeat("A", 64)
		},
		"target-revision": func(v map[string]any) { v["promotion"].(map[string]any)["target"].(map[string]any)["revision"] = 0 },
		"source-revision": func(v map[string]any) {
			v["promotion"].(map[string]any)["source"].(map[string]any)["draftRevision"] = 0
		},
		"source-null":  func(v map[string]any) { v["promotion"].(map[string]any)["source"] = nil },
		"empty-cohort": func(v map[string]any) { v["promotion"].(map[string]any)["recipients"] = []any{} },
		"duplicate-recipient": func(v map[string]any) {
			p := v["promotion"].(map[string]any)
			a := p["recipients"].([]any)
			p["recipients"] = append(a, a[0])
		},
		"missing-effect": func(v map[string]any) {
			delete(v["promotion"].(map[string]any)["recipients"].([]any)[0].(map[string]any), "effectiveChanged")
		},
		"null-effect": func(v map[string]any) {
			v["promotion"].(map[string]any)["recipients"].([]any)[0].(map[string]any)["effectiveChanged"] = nil
		},
		"wrong-effect": func(v map[string]any) {
			v["promotion"].(map[string]any)["recipients"].([]any)[0].(map[string]any)["effectiveChanged"] = false
		},
		"update": func(v map[string]any) { v["draft"].(map[string]any)["revision"] = 1 },
		"same-source": func(v map[string]any) {
			v["promotion"].(map[string]any)["source"].(map[string]any)["draftId"] = draft.ID
		},
	} {
		t.Run(name, func(t *testing.T) {
			raw, _ := json.Marshal(map[string]any{"draft": draft, "promotion": review})
			var object map[string]any
			if json.Unmarshal(raw, &object) != nil {
				t.Fatal("invalid synthetic review")
			}
			mutate(object)
			raw, _ = json.Marshal(object)
			if _, _, err := decodeConfigurationDraftPut(raw); err == nil {
				t.Fatal("invalid guarded copy admitted")
			}
		})
	}
	// A preserved override is an explicit false value, rather than an omitted field.
	review.Recipients[0].After, review.Recipients[0].EffectiveChanged = review.Recipients[0].Before, false
	raw, _ := json.Marshal(map[string]any{"draft": draft, "promotion": review})
	if _, _, err := decodeConfigurationDraftPut(raw); err != nil {
		t.Fatal("explicit unchanged effect denied")
	}
}

func TestPromotionDraftCreateProtocolUsesSeparateExplicitOptIn(t *testing.T) {
	c := &ConfigurationControl{ConfigurationRequestVersion: 2}
	now := time.Unix(1800000000, 0)
	for _, payload := range []string{`{}`, `{"includePromotionPrepare":true}`, `{"includePromotionDraftCreate":true}`, `{"includePromotionPrepare":true,"includePromotionDraftCreate":true}`} {
		result, err := c.protocolInformation(context.Background(), json.RawMessage(payload), now.Unix()+60, func() time.Time { return now })
		if err != nil || (result.PromotionDraftCreate != nil) != strings.Contains(payload, "includePromotionDraftCreate") || (result.PromotionPrepare != nil) != strings.Contains(payload, "includePromotionPrepare") {
			t.Fatal("independent closed protocol opt-in changed")
		}
		if result.PromotionDraftCreate != nil && (result.PromotionDraftCreate.Version != 1 || !samePromotionValue(result.PromotionDraftCreate.Fields, []string{promotionStrategyField}) || !samePromotionValue(result.PromotionDraftCreate.TargetKinds, []string{"group", "template"})) {
			t.Fatal("copy capability expanded its authority")
		}
		if payload == `{}` {
			raw, _ := json.Marshal(result)
			if string(raw) != `{"version":1,"configurationRequestVersion":2}` {
				t.Fatal("legacy two-field response changed")
			}
		}
	}
	for _, payload := range []string{`{"includePromotionDraftCreate":null}`, `{"includePromotionDraftCreate":false}`, `{"includePromotionDraftCreate":1}`, `{"includePromotionDraftCreate":true,"extra":true}`} {
		if _, err := c.protocolInformation(context.Background(), json.RawMessage(payload), now.Unix()+60, func() time.Time { return now }); err == nil {
			t.Fatal("invalid opt-in admitted")
		}
	}
}

func TestPromotionDraftCreationDiagnosticProjectionIsClosed(t *testing.T) {
	_, review := promotionDraftPureFixture(t)
	text := fmt.Sprintf("%v %#v", review, review)
	for _, private := range []string{review.Source.Device, review.Source.BaseHash, review.Source.DraftID, review.Target.ID, review.Target.Hash} {
		if strings.Contains(text, private) {
			t.Fatal("diagnostic exposed a review binding")
		}
	}
}
