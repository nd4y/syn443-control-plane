package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func schemaTestBOM() map[string]any {
	return map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
		"metadata": map[string]any{"lifecycles": []any{map[string]any{"phase": "post-build"}}},
		"components": []any{map[string]any{
			"type": "application", "name": "synthetic-runtime", "bom-ref": "runtime",
			"hashes": []any{map[string]any{"alg": "SHA-256", "content": strings.Repeat("a", 64)}},
		}},
		"compositions": []any{map[string]any{"aggregate": "incomplete", "assemblies": []any{"runtime"}}},
	}
}

func TestSBOMOfficialSchemaAcceptsMinimalAndPostBuildDocuments(t *testing.T) {
	if err := validateSBOM([]byte("{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\"}")); err != nil {
		t.Fatal("official minimal BOM rejected")
	}
	raw, err := json.Marshal(schemaTestBOM())
	if err != nil || validateSBOM(raw) != nil {
		t.Fatal("post-build incomplete BOM rejected")
	}
}

func TestSBOMOfficialSchemaRejectsInvalidFields(t *testing.T) {
	changes := map[string]func(map[string]any){
		"format":    func(bom map[string]any) { bom["bomFormat"] = "other" },
		"version":   func(bom map[string]any) { bom["specVersion"] = "1.5" },
		"required":  func(bom map[string]any) { delete(bom, "bomFormat") },
		"extra":     func(bom map[string]any) { bom["unknown"] = true },
		"component": func(bom map[string]any) { bom["components"].([]any)[0].(map[string]any)["type"] = "unsupported" },
		"component-name": func(bom map[string]any) {
			delete(bom["components"].([]any)[0].(map[string]any), "name")
		},
		"hash": func(bom map[string]any) {
			bom["components"].([]any)[0].(map[string]any)["hashes"] = []any{map[string]any{"alg": "SHA-256", "content": "invalid"}}
		},
		"hash-algorithm": func(bom map[string]any) {
			bom["components"].([]any)[0].(map[string]any)["hashes"] = []any{map[string]any{"alg": "unsupported", "content": strings.Repeat("a", 64)}}
		},
		"lifecycle": func(bom map[string]any) {
			bom["metadata"] = map[string]any{"lifecycles": []any{map[string]any{"phase": "unsupported"}}}
		},
		"incomplete": func(bom map[string]any) {
			bom["compositions"] = []any{map[string]any{"aggregate": "incomplete-unrecognized"}}
		},
		"timestamp-format": func(bom map[string]any) {
			bom["metadata"].(map[string]any)["timestamp"] = "synthetic-private-value"
		},
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			bom := schemaTestBOM()
			change(bom)
			raw, err := json.Marshal(bom)
			if err != nil {
				t.Fatal("could not encode schema fixture")
			}
			if err := validateSBOM(raw); err != errSBOMSchema {
				t.Fatal("invalid BOM did not return fixed schema failure")
			}
		})
	}
}

func TestSBOMOfficialSchemaBoundsAndRedactsInput(t *testing.T) {
	for _, raw := range [][]byte{nil, []byte("{\"synthetic-private-value\":"), []byte("[]"),
		[]byte("{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\"} {}"),
		[]byte(strings.Repeat(" ", maxJSON+1))} {
		if err := validateSBOM(raw); err != errSBOMSchema || err.Error() != "SBOM schema validation failed" {
			t.Fatal("invalid input did not return fixed schema failure")
		}
	}
	minimal := "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\"}"
	if validateSBOM([]byte(minimal+strings.Repeat(" ", maxJSON-len(minimal)))) != nil {
		t.Fatal("exact input byte limit rejected")
	}
}

func TestSBOMOfficialSchemaDependenciesResolveOffline(t *testing.T) {
	bom := schemaTestBOM()
	component := bom["components"].([]any)[0].(map[string]any)
	component["licenses"] = []any{map[string]any{"license": map[string]any{"id": "Apache-2.0"}}}
	raw, _ := json.Marshal(bom)
	if validateSBOM(raw) != nil {
		t.Fatal("official SPDX reference did not resolve offline")
	}
	component["licenses"] = []any{map[string]any{"license": map[string]any{"id": "synthetic-unknown-license"}}}
	raw, _ = json.Marshal(bom)
	if validateSBOM(raw) != errSBOMSchema {
		t.Fatal("unknown SPDX identifier accepted")
	}
	if _, err := (noSBOMSchemaLoader{}).Load("https://schema.example.invalid/not-bundled.json"); err != errSBOMSchema {
		t.Fatal("schema fallback was not denied")
	}
}

func TestSBOMOfficialSchemaFilesMatchPinnedContent(t *testing.T) {
	pins := map[string]string{
		"bom-1.6.schema.json":  "3e92dddbc30cf7f6a02b80f0942b1a4cfd4fb1c26f1dfc4310afa9d613cafb93",
		"jsf-0.82.schema.json": "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
		"LICENSE":              "6c29f22a4a7385285c6f579ec9f33c5e989f00739d6b257243a0b082ec9447ae",
		"spdx.schema.json":     "baa9d3bd1ed57b6751b0887edead6b5063ff53ff7429cf85d476c6c94af0166e",
	}
	manifest, err := cycloneDXSchemaFiles.ReadFile("schema/SHA256SUMS")
	if err != nil {
		t.Fatal("pinned schema checksum manifest missing")
	}
	lines := strings.Split(strings.TrimSuffix(string(manifest), "\n"), "\n")
	if len(lines) != len(pins) {
		t.Fatal("pinned schema manifest count differs")
	}
	seen := map[string]bool{}
	for _, line := range lines {
		fields := strings.Split(line, "  ")
		if len(fields) != 2 || pins[fields[1]] != fields[0] || seen[fields[1]] {
			t.Fatal("pinned schema manifest differs")
		}
		seen[fields[1]] = true
		raw, err := cycloneDXSchemaFiles.ReadFile("schema/" + fields[1])
		if err != nil {
			t.Fatal("pinned schema input missing")
		}
		hash := sha256.Sum256(raw)
		if hex.EncodeToString(hash[:]) != fields[0] {
			t.Fatal("pinned schema content differs")
		}
	}
}
