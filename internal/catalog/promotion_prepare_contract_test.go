package catalog

import (
	"encoding/json"
	"strings"
	"testing"
)

func promotionContractAction(t *testing.T) map[string]any {
	t.Helper()
	const wire = `{"version":1,"action":"configuration.promotion.prepare","requestId":"synthetic-promotion-prepare-request","payload":{"sourceDevice":"synthetic-source-device","sourceBaseRevision":7,"sourceBaseHash":"HASH","sourceDraftId":"synthetic-source-draft","sourceDraftRevision":2,"targetKind":"group","targetId":"synthetic-group","targetDraftId":"synthetic-target-draft","field":"/network/dnsStrategy","expectedValue":"prefer_ipv6"}}`
	var result map[string]any
	if json.Unmarshal([]byte(strings.Replace(wire, "HASH", strings.Repeat("a", 64), 1)), &result) != nil {
		t.Fatal("invalid synthetic contract")
	}
	return result
}

func TestPromotionPrepareControlContractAdmitsOnlyTheBoundedScalarSelection(t *testing.T) {
	schema, err := loadControlSchema()
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"group", "template"} {
		for _, value := range []string{"prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only"} {
			action := promotionContractAction(t)
			payload := action["payload"].(map[string]any)
			payload["targetKind"] = kind
			payload["expectedValue"] = value
			if err := schema.Validate(action); err != nil {
				t.Fatal("valid preparation contract rejected", err)
			}
		}
	}
	for member, replacements := range map[string][]any{
		"sourceDevice": {nil, "*"}, "sourceBaseRevision": {nil, 0.0, 1.5, 9007199254740992.0}, "sourceBaseHash": {nil, strings.Repeat("A", 64)},
		"sourceDraftId": {nil, "*"}, "sourceDraftRevision": {nil, 0.0}, "targetKind": {nil, "device", "user"}, "targetId": {nil, "*"}, "targetDraftId": {nil, "*"},
		"field": {nil, "/network", "/graph", "/identity"}, "expectedValue": {nil, "auto", true},
		"permissions": {[]any{}}, "secret": {"synthetic-unaccepted-value"}, "profiles": {[]any{}}, "owner": {"synthetic-owner"},
	} {
		for _, replacement := range replacements {
			action := promotionContractAction(t)
			payload := action["payload"].(map[string]any)
			if replacement == nil {
				delete(payload, member)
			} else {
				payload[member] = replacement
			}
			if schema.Validate(action) == nil {
				t.Fatal("non-closed promotion payload accepted", member)
			}
		}
	}
	action := promotionContractAction(t)
	action["version"] = 2
	if schema.Validate(action) == nil {
		t.Fatal("read action widened version-two mutations")
	}
}

func TestPromotionPrepareProtocolFlagIsExplicitAndRejectsNullFalseAndUnknownMembers(t *testing.T) {
	schema, err := loadControlSchema()
	if err != nil {
		t.Fatal(err)
	}
	for _, payload := range []map[string]any{{}, {"includePublicationComment": true}, {"includePromotionPrepare": true}, {"includePublicationComment": true, "includePromotionPrepare": true}} {
		action := map[string]any{"version": 1, "action": "configuration.protocol.get", "requestId": "synthetic-promotion-protocol", "payload": payload}
		if schema.Validate(action) != nil {
			t.Fatal("valid optional protocol probe rejected")
		}
	}
	for _, value := range []any{nil, false, 1, "true"} {
		action := map[string]any{"version": 1, "action": "configuration.protocol.get", "requestId": "synthetic-promotion-protocol", "payload": map[string]any{"includePromotionPrepare": value}}
		if schema.Validate(action) == nil {
			t.Fatal("invalid optional probe admitted")
		}
	}
}
