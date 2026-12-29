package catalog

import (
	"strings"
	"testing"
)

func TestRecipientLookupSchemaIsOwnerOnly(t *testing.T) {
	schema, err := loadControlSchema()
	if err != nil {
		t.Fatal(err)
	}
	owner := strings.Repeat("x", 43)
	valid := func() map[string]any { return map[string]any{"owner": owner} }
	body := map[string]any{"version": float64(1), "action": "invite.recipient.get", "requestId": strings.Repeat("q", 24), "payload": valid()}
	if schema.Validate(body) != nil {
		t.Fatal("missing recipient action")
	}
	for _, wrong := range []any{nil, true, float64(4), []any{owner}, "", owner[1:], owner + "x", owner[:42] + "*"} {
		body["payload"] = map[string]any{"owner": wrong}
		if schema.Validate(body) == nil {
			t.Fatal("invalid owner accepted")
		}
	}
	for _, extra := range []string{"grantHash", "ownerId", "device", "expires", "version", "serviceId", "bootstrapRevision", "*"} {
		payload := valid()
		payload[extra] = owner
		body["payload"] = payload
		if schema.Validate(body) == nil {
			t.Fatal("recipient accepts additional input", extra)
		}
	}
	for _, wrong := range []any{nil, owner, []any{owner}, map[string]any{}, map[string]any{"Owner": owner}} {
		body["payload"] = wrong
		if schema.Validate(body) == nil {
			t.Fatal("inexact payload accepted")
		}
	}
	body["payload"] = valid()
	for _, length := range []int{23, 24, 128, 129} {
		body["requestId"] = strings.Repeat("r", length)
		if (schema.Validate(body) == nil) != (length == 24 || length == 128) {
			t.Fatal("invalid request boundary", length)
		}
	}
}
