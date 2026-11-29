package deviceprovisioning

import (
	"encoding/json"
	"testing"

	"github.com/nd4y/syn443-control-plane/contracts"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

func TestRuntimeObservationViewContractMatchesUnknownAndReportedShapes(t *testing.T) {
	raw, e := contracts.Files.ReadFile("v1/control-openapi.json")
	if e != nil {
		t.Fatal(e)
	}
	var doc map[string]any
	if json.Unmarshal(raw, &doc) != nil {
		t.Fatal("control contract")
	}
	compiler := jsonschema.NewCompiler()
	base := "https://contracts.example.invalid/control-openapi.json"
	if e = compiler.AddResource(base, doc); e != nil {
		t.Fatal(e)
	}
	schema, e := compiler.Compile(base + "#/components/schemas/ConfigurationRuntimeObservation")
	if e != nil {
		t.Fatal(e)
	}
	report := &RuntimeObservationView{RuntimeObservation: enrollment.RuntimeObservation{Version: 1, Sequence: 1, Build: 74, Phase: "online", PolicyRevision: 1, EngineKnown: true, EngineActive: true, Network: "wifi", SampledAtMs: 1800000000000}, ReceivedAtMs: 1800000000000}
	for _, input := range []ConfigurationRuntimeObservation{{Device: "device-a", ObservedAtMs: 1800000000000, State: "none"}, {Device: "device-a", ObservedAtMs: 1800000000000, State: "recent", Report: report}, {Device: "device-a", ObservedAtMs: 1800000200000, State: "stale", Report: report}} {
		raw, _ := json.Marshal(input)
		var value map[string]any
		json.Unmarshal(raw, &value)
		if e = schema.Validate(value); e != nil {
			t.Fatal("runtime response schema", e)
		}
		value["unexpected"] = "synthetic-private-field"
		if schema.Validate(value) == nil {
			t.Fatal("extra runtime response member accepted")
		}
	}
}

func TestRuntimeRouteViewContractRequiresOptInShapeAndDisplayDeadline(t *testing.T) {
	raw, err := contracts.Files.ReadFile("v1/control-openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc any
	if err = json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	const base = "https://contracts.example.invalid/control-openapi.json"
	compiler := jsonschema.NewCompiler()
	if err = compiler.AddResource(base, doc); err != nil {
		t.Fatal(err)
	}
	schema, err := compiler.Compile(base + "#/components/schemas/ConfigurationRuntimeObservation")
	if err != nil {
		t.Fatal(err)
	}
	const now = 1_800_000_000_000
	report := &RuntimeObservationView{RuntimeObservation: enrollment.RuntimeObservation{Version: 2, Sequence: 1, Build: 74,
		Phase: "online", PolicyRevision: 1, EngineKnown: true, EngineActive: true, Network: "wifi", SampledAtMs: now,
		SelectedRoute: &enrollment.RuntimeRouteSelection{SelectorIndex: 2, MemberIndex: 0, ObservedAtMs: now}}, ReceivedAtMs: now}
	valid := ConfigurationRuntimeObservation{Device: "device-a", ObservedAtMs: now, State: "recent", Report: report,
		SelectedRouteValidUntilMs: now + 60_000}
	wire := func(t *testing.T) map[string]any {
		t.Helper()
		raw, err := json.Marshal(valid)
		var value map[string]any
		if err != nil || json.Unmarshal(raw, &value) != nil {
			t.Fatal("synthetic expected v2 view did not round trip", err)
		}
		return value
	}
	if err = schema.Validate(wire(t)); err != nil {
		t.Fatal("public contract does not admit its v2 view", err)
	}
	for _, tc := range []struct {
		name string
		edit func(map[string]any, map[string]any)
	}{
		{"missing display deadline", func(view, _ map[string]any) { delete(view, "selectedRouteValidUntilMs") }},
		{"stale version two", func(view, _ map[string]any) { view["state"] = "stale" }},
		{"version one with route", func(_, report map[string]any) { report["version"] = 1 }},
		{"version one with deadline", func(_, report map[string]any) { report["version"] = 1; delete(report, "selectedRoute") }},
		{"version two without route", func(_, report map[string]any) { delete(report, "selectedRoute") }},
		{"unbounded member", func(_, report map[string]any) { report["selectedRoute"].(map[string]any)["memberIndex"] = 256 }},
		{"unexpected route detail", func(_, report map[string]any) { report["selectedRoute"].(map[string]any)["proxy"] = "synthetic" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value := wire(t)
			tc.edit(value, value["report"].(map[string]any))
			if schema.Validate(value) == nil {
				t.Fatal("the public runtime schema accepted unauthorized route details")
			}
		})
	}
}
