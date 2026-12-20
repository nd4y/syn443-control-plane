package configuration

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/contracts"
)

func TestHTTPSBodyDigestBindsProfileAndFailover(t *testing.T) {
	check := OutboundCheck{Method: "https_body", Target: "https://service.example.invalid/health", ExpectedBodySHA256: strings.Repeat("a", 64)}
	settings := networkBase()
	settings.RouteChecks = []OutboundCheckPlan{{Outbound: "entry", Required: true, Profile: v2Profile(check)}}
	graph := networkGraph(t)
	initial, err := CompileNetwork(graph, settings)
	if err != nil || ValidateIssuedCheckPlans(initial) != nil {
		t.Fatal("valid profile rejected", err)
	}
	check.ExpectedBodySHA256 = strings.Repeat("b", 64)
	settings.RouteChecks[0].Profile.Leaves[0].Check = check
	updated, err := CompileNetwork(graph, settings)
	if err != nil || bytes.Equal(initial, updated) || ValidateIssuedCheckPlans(updated) != nil {
		t.Fatal("digest update lost in profile", err)
	}
	if ValidateIssuedCheckPlans(bytes.ReplaceAll(updated, []byte(check.ExpectedBodySHA256), []byte(""))) == nil {
		t.Fatal("empty issued digest accepted")
	}

	source := graphBase()
	source.Balancers["internal"] = Balancer{Type: "selector", Members: []string{"entry", "socks"}, Default: "entry"}
	graph, err = CompileGraph(source, defaultGraphResolver())
	if err != nil {
		t.Fatal(err)
	}
	settings = networkBase()
	settings.Rules = []RouteRule{{ID: "home", HostMatch: HostMatch{Domains: []string{"node.home.example.invalid"}}, Networks: []string{"tcp"}, Action: "route", Outbound: "internal"}}
	settings.RouteFailover = &RouteFailoverPlan{Selector: "internal", NetworkMode: "wifi", Intent: "INTERNAL"}
	for _, tag := range []string{"internal", "entry", "socks"} {
		settings.RouteChecks = append(settings.RouteChecks, OutboundCheckPlan{Outbound: tag, Required: tag == "internal", Checks: []OutboundCheck{check}})
	}
	if _, err := CompileNetwork(graph, settings); err != nil {
		t.Fatal("comparable body checks rejected", err)
	}
	settings.RouteChecks[1].Checks[0].ExpectedBodySHA256 = strings.Repeat("c", 64)
	if _, err := CompileNetwork(graph, settings); err == nil {
		t.Fatal("different bodies admitted as comparable evidence")
	}
}

func TestHTTPSBodyEmbeddedContractMatchesRouteChecks(t *testing.T) {
	compiler, err := contracts.NewControlCompiler()
	if err != nil {
		t.Fatal(err)
	}
	schema, err := compiler.Compile(contracts.ControlSchemaURL + "#/components/schemas/PlanOutboundChecks")
	if err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("a", 64)
	for _, predicate := range []struct {
		extra string
		valid bool
	}{
		{`"expected_body_sha256":"` + digest + `"`, true},
		{`"expected_body_sha256":null`, false},
		{`"expected_body_sha256":""`, false},
		{`"expected_body_sha256":"` + strings.ToUpper(digest) + `"`, false},
		{`"expected_body_sha256":"` + digest + `","http_method":"GET"`, false},
		{`"expected_body_sha256":"` + digest + `","expected_status":200`, false},
		{`"expected_body_sha256":"` + digest + `","extra":""`, false},
	} {
		check := `{"method":"https_body","target":"https://service.example.invalid/health",` + predicate.extra + `}`
		for _, form := range []string{`"checks":[` + check + `]`, `"profile":{"schemaVersion":2,"id":"health","revision":1,"deadlineMs":12000,"leaves":[{"id":"body","check":` + check + `}],"gates":[],"stages":[{"leaf":"body"}]}`} {
			raw := []byte(`{"outbound":"entry","required":true,` + form + `}`)
			var value any
			var row OutboundCheckPlan
			if json.Unmarshal(raw, &value) != nil || (schema.Validate(value) == nil) != predicate.valid || (json.Unmarshal(raw, &row) == nil) != predicate.valid {
				t.Fatal("OpenAPI and route check predicate differ")
			}
		}
	}
}
