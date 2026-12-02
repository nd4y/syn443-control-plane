package routecheck

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

const conditionsFixture = `{"schemaVersion":2,"id":"hidden-profile","revision":9,"deadlineMs":8000,"leaves":[{"id":"secure","check":{"method":"tls","target":"https://secure.example.invalid/"}},{"id":"c","check":{"method":"tcp","target":"c.example.invalid:443"}},{"id":"b","check":{"method":"tcp","target":"b.example.invalid:443"}},{"id":"a","check":{"method":"tcp","target":"a.example.invalid:443"}}],"gates":["secure"],"stages":[{"any":[{"leaf":"a"},{"all":[{"leaf":"b"},{"leaf":"c"}]}]}]}`

func TestRouteCheckConditionsPreviewPreservesCanonicalOrdinalsAndMandatoryOrder(t *testing.T) {
	nested := []ConditionPreviewNode{{Required: 1, Of: []ConditionPreviewNode{{Leaf: 1}, {Required: 2, Of: []ConditionPreviewNode{{Leaf: 2}, {Leaf: 3}}}}}}
	preview, err := PreviewConditions([]byte(conditionsFixture))
	if err != nil || preview.SchemaVersion != 1 || preview.LeafCount != 4 || !reflect.DeepEqual(preview.Gates, []int{4}) || !reflect.DeepEqual(preview.Stages, nested) {
		t.Fatal("nested condition or mandatory gate changed")
	}
	hash := sha256.Sum256([]byte(conditionsFixture))
	if preview.RequestHash != hex.EncodeToString(hash[:]) {
		t.Fatal("preview did not bind the exact submitted bytes")
	}
	spaced, err := PreviewConditions([]byte(conditionsFixture + "\n"))
	if err != nil || spaced.RequestHash == preview.RequestHash || !reflect.DeepEqual(spaced.Stages, preview.Stages) {
		t.Fatal("raw binding was confused with normalized condition semantics")
	}
	for _, tc := range []struct {
		stage    string
		required int
	}{
		{`{"all":[{"leaf":"c"},{"leaf":"a"},{"leaf":"b"}]}`, 3},
		{`{"any":[{"leaf":"c"},{"leaf":"a"},{"leaf":"b"}]}`, 1},
		{`{"quorum":{"k":2,"of":[{"leaf":"c"},{"leaf":"a"},{"leaf":"b"}]}}`, 2},
	} {
		raw := strings.Replace(conditionsFixture, `{"any":[{"leaf":"a"},{"all":[{"leaf":"b"},{"leaf":"c"}]}]}`, tc.stage, 1)
		value, err := PreviewConditions([]byte(raw))
		want := []ConditionPreviewNode{{Required: tc.required, Of: []ConditionPreviewNode{{Leaf: 3}, {Leaf: 1}, {Leaf: 2}}}}
		if err != nil || !reflect.DeepEqual(value.Gates, []int{4}) || !reflect.DeepEqual(value.Stages, want) {
			t.Fatal("operator order or threshold changed")
		}
	}
	sequence := strings.Replace(conditionsFixture, `{"any":[{"leaf":"a"},{"all":[{"leaf":"b"},{"leaf":"c"}]}]}`, `{"leaf":"c"},{"leaf":"a"},{"leaf":"b"}`, 1)
	value, err := PreviewConditions([]byte(sequence))
	if err != nil || !reflect.DeepEqual(value.Stages, []ConditionPreviewNode{{Leaf: 3}, {Leaf: 1}, {Leaf: 2}}) {
		t.Fatal("sequential stages changed")
	}
	gateOnly := `{"schemaVersion":2,"id":"only","revision":1,"deadlineMs":1,"leaves":[{"id":"secure","check":{"method":"tls","target":"https://secure.example.invalid/"}}],"gates":["secure"],"stages":[]}`
	value, err = PreviewConditions([]byte(gateOnly))
	if err != nil || !reflect.DeepEqual(value.Gates, []int{1}) || value.Stages == nil || len(value.Stages) != 0 {
		t.Fatal("gate-only preview was lost or became null")
	}
}

func TestRouteCheckConditionsPreviewRejectsInvalidAndNeverReturnsDefinition(t *testing.T) {
	preview, err := PreviewConditions([]byte(conditionsFixture))
	if err != nil {
		t.Fatal("synthetic definition rejected")
	}
	encoded, err := json.Marshal(preview)
	if err != nil || len(encoded) > ConditionsPreviewMaxBytes {
		t.Fatal("preview exceeded its closed output bound")
	}
	for _, forbidden := range []string{"hidden-profile", "example.invalid", "target", "method", "secure", "tcp", "https"} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatal("preview disclosed a definition value")
		}
	}
	for _, raw := range []string{
		`null`, conditionsFixture + `x`, strings.Repeat(" ", MaxBytes+1),
		strings.Replace(conditionsFixture, `"revision":9`, `"revision":9,"revision":9`, 1),
		strings.Replace(conditionsFixture, `"gates":["secure"]`, `"gates":[]`, 1),
		strings.Replace(conditionsFixture, `"deadlineMs":8000`, `"deadlineMs":12001`, 1),
		strings.Replace(conditionsFixture, `"method":"tcp"`, `"method":"unknown"`, 1),
		strings.Replace(conditionsFixture, `"leaf":"a"`, `"leaf":"missing"`, 1),
		strings.Replace(conditionsFixture, `"leaf":"b"`, `"leaf":"a"`, 1),
		strings.Replace(conditionsFixture, `"schemaVersion":2`, `"schemaVersion":2,"unexpected":true`, 1),
	} {
		value, err := PreviewConditions([]byte(raw))
		if err == nil || !reflect.DeepEqual(value, ConditionsPreview{}) {
			t.Fatal("invalid definition produced a preview")
		}
	}
}
