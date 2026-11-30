package main

import (
	"embed"
	"encoding/json"
	"errors"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

const cycloneDXSchemaURL = "http://cyclonedx.org/schema/bom-1.6.schema.json"

//go:embed schema/*.json schema/LICENSE schema/SHA256SUMS
var cycloneDXSchemaFiles embed.FS

var (
	errSBOMSchema       = errors.New("SBOM schema validation failed")
	cycloneDXSchemaOnce sync.Once
	cycloneDXSchema     *jsonschema.Schema
	cycloneDXSchemaErr  error
)

type noSBOMSchemaLoader struct{}

func (noSBOMSchemaLoader) Load(string) (any, error) {
	return nil, errSBOMSchema
}

func loadCycloneDXSchema() (*jsonschema.Schema, error) {
	cycloneDXSchemaOnce.Do(func() {
		compiler := jsonschema.NewCompiler()
		compiler.UseLoader(noSBOMSchemaLoader{})
		compiler.AssertFormat()
		for _, name := range []string{"bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"} {
			raw, err := cycloneDXSchemaFiles.ReadFile("schema/" + name)
			if err != nil {
				cycloneDXSchemaErr = errSBOMSchema
				return
			}
			var document any
			if json.Unmarshal(raw, &document) != nil || compiler.AddResource("http://cyclonedx.org/schema/"+name, document) != nil {
				cycloneDXSchemaErr = errSBOMSchema
				return
			}
		}
		var err error
		cycloneDXSchema, err = compiler.Compile(cycloneDXSchemaURL)
		if err != nil {
			cycloneDXSchemaErr = errSBOMSchema
		}
	})
	return cycloneDXSchema, cycloneDXSchemaErr
}

// validateSBOM checks the official pinned schema without network or file loading.
// The generator owns the narrower inventory/completeness policy. Diagnostics here
// never include invalid values, schema excerpts, or parser fragments.
func validateSBOM(data []byte) error {
	if len(data) == 0 || len(data) > maxJSON {
		return errSBOMSchema
	}
	var document map[string]any
	if json.Unmarshal(data, &document) != nil || document["specVersion"] != "1.6" {
		return errSBOMSchema
	}
	schema, err := loadCycloneDXSchema()
	if err != nil || schema.Validate(document) != nil {
		return errSBOMSchema
	}
	return nil
}
