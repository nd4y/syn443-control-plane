package catalog

import (
	"strings"
	"testing"
)

func promotionDraftContractAction(t *testing.T) map[string]any {
	t.Helper()
	selection := promotionContractAction(t)["payload"].(map[string]any)
	device := selection["sourceDevice"]
	target := selection["targetId"]
	layer := map[string]any{"kind": "group", "id": target, "priority": 0, "revision": 2, "changes": []any{map[string]any{"path": "/network/dnsStrategy", "operation": "set", "value": "prefer_ipv6"}}, "permissions": []any{}}
	proposal := map[string]any{"draftId": selection["targetDraftId"], "draftRevision": 1, "targetKind": "group", "targetId": target, "mode": "wifi", "approvalUntilMs": 1800000600000,
		"bundles": []any{map[string]any{"device": device, "baseRevision": 7, "baseHash": selection["sourceBaseHash"], "layers": []any{layer}}}}
	review := map[string]any{"version": 1,
		"source": map[string]any{"device": device, "baseRevision": 7, "baseHash": selection["sourceBaseHash"], "draftId": selection["sourceDraftId"], "draftRevision": 2},
		"target": map[string]any{"kind": "group", "id": target, "revision": 1, "hash": strings.Repeat("b", 64)},
		"field":  "/network/dnsStrategy", "value": "prefer_ipv6", "recipients": []any{map[string]any{"device": device, "before": "prefer_ipv4", "after": "prefer_ipv6", "effectiveChanged": true}}}
	return map[string]any{"version": 1, "action": "configuration.layers.draft.put", "requestId": "synthetic-guarded-draft-request",
		"payload": map[string]any{"draft": map[string]any{"id": selection["targetDraftId"], "revision": 0, "savedAtMs": 0, "proposal": proposal}, "promotion": review}}
}

func TestPromotionDraftCreateContractKeepsLegacyPayloadAndRequiresClosedReview(t *testing.T) {
	schema, err := loadControlSchema()
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range []int{1, 2} {
		for _, guarded := range []bool{false, true} {
			action := promotionDraftContractAction(t)
			action["version"] = version
			if !guarded {
				delete(action["payload"].(map[string]any), "promotion")
			}
			if err := schema.Validate(action); err != nil {
				t.Fatal("supported draft payload rejected", err)
			}
		}
	}
	for _, mutate := range []func(map[string]any){
		func(p map[string]any) { p["promotion"] = nil },
		func(p map[string]any) { p["promotion"].(map[string]any)["extra"] = true },
		func(p map[string]any) { delete(p["promotion"].(map[string]any), "source") },
		func(p map[string]any) { p["promotion"].(map[string]any)["field"] = "/network" },
		func(p map[string]any) { p["promotion"].(map[string]any)["recipients"] = []any{} },
		func(p map[string]any) {
			delete(p["promotion"].(map[string]any)["recipients"].([]any)[0].(map[string]any), "effectiveChanged")
		},
		func(p map[string]any) { p["draft"].(map[string]any)["revision"] = 1 },
	} {
		action := promotionDraftContractAction(t)
		mutate(action["payload"].(map[string]any))
		if schema.Validate(action) == nil {
			t.Fatal("invalid explicit-copy contract accepted")
		}
	}
}

func TestPromotionDraftCreateContractOptInIsIndependentAndExplicit(t *testing.T) {
	schema, err := loadControlSchema()
	if err != nil {
		t.Fatal(err)
	}
	for _, payload := range []map[string]any{{}, {"includePromotionPrepare": true}, {"includePromotionDraftCreate": true}, {"includePromotionPrepare": true, "includePromotionDraftCreate": true}} {
		action := map[string]any{"version": 1, "action": "configuration.protocol.get", "requestId": "synthetic-guarded-protocol-request", "payload": payload}
		if schema.Validate(action) != nil {
			t.Fatal("independent explicit capability rejected")
		}
	}
	for _, value := range []any{nil, false, 1, "true"} {
		action := map[string]any{"version": 1, "action": "configuration.protocol.get", "requestId": "synthetic-guarded-protocol-request", "payload": map[string]any{"includePromotionDraftCreate": value}}
		if schema.Validate(action) == nil {
			t.Fatal("invalid optional capability admitted")
		}
	}
}
