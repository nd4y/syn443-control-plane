package catalog

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestControlRouteDiagnosticSchemaReusesClosedAssignedProfile(t *testing.T) {
	schema, err := loadControlSchema()
	if err != nil {
		t.Fatal(err)
	}
	raw := `{"version":1,"action":"support.route-diagnostic.request","requestId":"synthetic-route-request-0001","payload":{"schemaVersion":1,"action":"runtime.diagnostics.route.v1","targetDevice":"synthetic-device","ttlSeconds":300,"routeRef":{"policyRevision":13,"contentHash":"` + strings.Repeat("1", 64) + `","outboundTag":"direct","profileId":"synthetic-check","profileRevision":4}}}`
	decode := func() map[string]any {
		var v map[string]any
		if json.Unmarshal([]byte(raw), &v) != nil {
			t.Fatal("synthetic schema input")
		}
		return v
	}
	if err = schema.Validate(decode()); err != nil {
		t.Fatal("existing closed route reference rejected", err)
	}
	for _, change := range []func(map[string]any){
		func(v map[string]any) { v["action"] = "support.route-diagnostic.execute" },
		func(v map[string]any) { v["version"] = float64(2) },
		func(v map[string]any) { v["payload"].(map[string]any)["targetDevice"] = "*" },
		func(v map[string]any) { v["payload"].(map[string]any)["ttlSeconds"] = float64(901) },
		func(v map[string]any) { v["payload"].(map[string]any)["url"] = "https://health.example.invalid" },
		func(v map[string]any) {
			v["payload"].(map[string]any)["routeRef"].(map[string]any)["profileRevision"] = float64(0)
		},
		func(v map[string]any) { v["payload"].(map[string]any)["routeRef"].(map[string]any)["checks"] = []any{} },
		func(v map[string]any) { delete(v["payload"].(map[string]any), "routeRef") },
	} {
		v := decode()
		change(v)
		if schema.Validate(v) == nil {
			t.Fatal("open or substituted route action accepted")
		}
	}
}
