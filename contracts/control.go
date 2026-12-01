package contracts

import (
	"encoding/json"
	"fmt"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

const ControlSchemaURL = "https://contracts.example.invalid/control-openapi.json"

// NewControlCompiler registers the Control document and its locked linked
// schema from the same embedded files used by the API.
func NewControlCompiler() (*jsonschema.Compiler, error) {
	compiler := jsonschema.NewCompiler()
	for _, resource := range []struct {
		file string
		url  string
	}{
		{"v1/control-openapi.json", ControlSchemaURL},
		{"v1/support-assigned-route-diagnostic.schema.json",
			"https://syn443.example.invalid/contracts/v1/support-assigned-route-diagnostic.schema.json"},
	} {
		raw, err := Files.ReadFile(resource.file)
		if err != nil {
			return nil, err
		}
		var value any
		if err = json.Unmarshal(raw, &value); err != nil {
			return nil, fmt.Errorf("parse %s: %w", resource.file, err)
		}
		if err = compiler.AddResource(resource.url, value); err != nil {
			return nil, fmt.Errorf("register %s: %w", resource.file, err)
		}
	}
	return compiler, nil
}
