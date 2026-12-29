package catalog

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRevocationApplySchemaRequiresExactReviewAndConfirmationFields(t *testing.T) {
	schema, err := loadControlSchema()
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{1, 64} {
		device := strings.Repeat("x", size)
		for _, length := range []int{24, 128} {
			review := strings.Repeat("r", length)
			request := strings.Repeat("q", length)
			raw := `{"version":1,"action":"configuration.revocation.apply","requestId":"` + request +
				`","payload":{"id":"` + device + `","confirmDevice":"` + device + `","reviewRequestId":"` + review + `"}}`
			var value map[string]any
			if err := json.Unmarshal([]byte(raw), &value); err != nil || schema.Validate(value) != nil {
				t.Fatal("valid boundary rejected")
			}
			payload := value["payload"].(map[string]any)
			for _, name := range []string{"id", "confirmDevice", "reviewRequestId"} {
				old := payload[name]
				delete(payload, name)
				if schema.Validate(value) == nil {
					t.Fatal("omitted field accepted", name)
				}
				invalid := []any{nil, true, 1, []any{device}, "*", "", "a/b", strings.Repeat("x", 65)}
				if name == "reviewRequestId" {
					invalid = append(invalid[:len(invalid)-1], strings.Repeat("x", 23), strings.Repeat("x", 129))
				}
				for _, bad := range invalid {
					payload[name] = bad
					if schema.Validate(value) == nil {
						t.Fatal("invalid field admitted", name)
					}
				}
				payload[name] = old
			}
			payload["other"] = false
			if schema.Validate(value) == nil {
				t.Fatal("open revocation payload")
			}
			delete(payload, "other")
			value["version"] = float64(2)
			if schema.Validate(value) == nil {
				t.Fatal("wrong revocation version")
			}
		}
	}
}
