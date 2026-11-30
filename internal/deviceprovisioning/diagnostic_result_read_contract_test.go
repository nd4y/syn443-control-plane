package deviceprovisioning

import (
	"encoding/json"
	"testing"

	"github.com/nd4y/syn443-control-plane/contracts"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

func TestDiagnosticResultReadContractClosesActionAndResult(t *testing.T) {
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
	action, err := compiler.Compile(base + "#/components/schemas/Action")
	if err != nil {
		t.Fatal(err)
	}
	view, err := compiler.Compile(base + "#/components/schemas/DiagnosticWindowCounterResult")
	if err != nil {
		t.Fatal(err)
	}
	window := identity.Hash([]byte("synthetic counter window"))
	payload := map[string]any{"id": "device-a", "windowId": window}
	request := map[string]any{"version": 1, "action": diagnosticWindowResultRead, "requestId": window, "payload": payload}
	if err = action.Validate(request); err != nil {
		t.Fatal("closed read action absent from the public contract", err)
	}
	delete(payload, "windowId")
	if action.Validate(request) == nil {
		t.Fatal("latest result read was admitted without an explicit window")
	}
	response := DiagnosticCounterResult{Device: "device-a", WindowID: window, ReceivedAtMs: 1800000000000,
		Counters: diagnosticResultCounters{EngineFailure: 3}}
	raw, err = json.Marshal(response)
	var value map[string]any
	if err != nil || json.Unmarshal(raw, &value) != nil {
		t.Fatal("bounded response did not round-trip", err)
	}
	if err = view.Validate(value); err != nil {
		t.Fatal("public contract does not admit the result shape", err)
	}
	value["bodyHash"] = window
	if view.Validate(value) == nil {
		t.Fatal("closed result admitted an extra body digest")
	}
}
