package configuration

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func statusPredicates(t *testing.T, run func(*testing.T, OutboundCheck)) {
	t.Helper()
	for _, test := range []struct {
		method string
		code   int
	}{{"GET", 200}, {"HEAD", 302}} {
		t.Run(test.method, func(t *testing.T) {
			run(t, OutboundCheck{Method: "https_status", HTTPMethod: test.method, ExpectedStatus: test.code,
				Target: "https://status.example.invalid/ready"})
		})
	}
}

func statusSelectionCases(t *testing.T, run func(*testing.T, []OutboundCheck, bool)) {
	t.Helper()
	tcp := OutboundCheck{Method: "tcp", Target: "transport.example.invalid:443"}
	tls := OutboundCheck{Method: "tls", Target: "https://transport.example.invalid/"}
	body := OutboundCheck{Method: "https_body", Target: "https://service.example.invalid/check", ExpectedBodySHA256: strings.Repeat("a", 64)}
	noContent := OutboundCheck{Method: "https_204", Target: "https://service.example.invalid/no-content"}
	statusPredicates(t, func(t *testing.T, status OutboundCheck) {
		for _, test := range []struct {
			name   string
			checks []OutboundCheck
			accept bool
		}{
			{"alone", []OutboundCheck{status}, false},
			{"tcp", []OutboundCheck{tcp, status}, false},
			{"tls", []OutboundCheck{status, tls}, false},
			{"transport-only", []OutboundCheck{tcp, status, tls}, false},
			{"body", []OutboundCheck{status, body}, true},
			{"no-content", []OutboundCheck{noContent, status}, true},
		} {
			t.Run(test.name, func(t *testing.T) { run(t, test.checks, test.accept) })
		}
	})
}

func statusSelectorFixture(t *testing.T, checks []OutboundCheck) (CompiledGraph, NetworkSettings) {
	t.Helper()
	source := graphBase()
	source.Balancers["internal"] = Balancer{Type: "selector", Members: []string{"entry", "socks"}, Default: "entry"}
	graph, err := CompileGraph(source, defaultGraphResolver())
	if err != nil {
		t.Fatal(err)
	}
	settings := networkBase()
	settings.Rules = []RouteRule{{ID: "home", HostMatch: HostMatch{Domains: []string{"node.home.example.invalid"}},
		Networks: []string{"tcp"}, Action: "route", Outbound: "internal"}}
	settings.RouteFailover = &RouteFailoverPlan{Selector: "internal", NetworkMode: "wifi", Intent: "INTERNAL"}
	for _, tag := range []string{"internal", "entry", "socks"} {
		settings.RouteChecks = append(settings.RouteChecks, OutboundCheckPlan{
			Outbound: tag, Required: tag == "internal", Checks: slices.Clone(checks),
		})
	}
	return graph, settings
}

func TestInternalSelectorStatusRequiresIndependentEvidence(t *testing.T) {
	statusSelectionCases(t, func(t *testing.T, checks []OutboundCheck, accept bool) {
		graph, settings := statusSelectorFixture(t, checks)
		if _, err := routeChecks(graph, settings.RouteChecks); err != nil {
			t.Fatal("valid diagnostic predicates failed before selection", err)
		}
		if _, err := routeFailover(graph, settings); (err == nil) != accept {
			t.Fatal("selector evidence decision differs from expected result", err)
		}
		raw, err := CompileNetwork(graph, settings)
		if (err == nil) != accept || accept && ValidateIssuedCheckPlans(raw) != nil {
			t.Fatal("unexpected legacy selection at compilation or issuance", err)
		}
	})
}

func TestInternalSelectorIssuedStatusRejectsWeakenedSelectorOrMember(t *testing.T) {
	statusPredicates(t, func(t *testing.T, status OutboundCheck) {
		graph, settings := statusSelectorFixture(t, []OutboundCheck{status, {Method: "https_204", Target: "https://service.example.invalid/no-content"}})
		raw, err := CompileNetwork(graph, settings)
		if err != nil || ValidateIssuedCheckPlans(raw) != nil {
			t.Fatal("valid selector fixture rejected", err)
		}
		t.Run("inconsistent-member-order", func(t *testing.T) {
			root := adaptiveIssuedDecode(t, raw)
			root["route_failover"].(map[string]any)["members"] = []string{"socks", "entry"}
			if ValidateIssuedCheckPlans(adaptiveIssuedMarshal(t, root)) == nil {
				t.Fatal("unbound failover members")
			}
		})
		for _, tag := range []string{"internal", "entry", "socks", "all"} {
			t.Run(tag, func(t *testing.T) {
				root := adaptiveIssuedDecode(t, raw)
				for _, row := range root["route_checks"].([]any) {
					plan := row.(map[string]any)
					if tag == "all" || plan["outbound"] == tag {
						plan["checks"] = []OutboundCheck{status}
					}
				}
				if ValidateIssuedCheckPlans(adaptiveIssuedMarshal(t, root)) == nil {
					t.Fatal("independent issuance accepted a status-only replacement")
				}
			})
		}
	})
}

func TestAdaptiveInternalStatusRequiresIndependentEvidenceAtCompilationAndIssuance(t *testing.T) {
	// Check the raw authority boundary independently, even for programs that
	// cannot be emitted by this compiler.
	baseline := adaptiveIssuedFixture(t, 1, "INTERNAL")
	verify := func(t *testing.T, row OutboundCheckPlan, accept bool) {
		t.Helper()
		if row.Validate() != nil {
			t.Fatal("invalid diagnostic fixture")
		}
		plan, profiles := adaptiveCompilerFixture(t, 1, "INTERNAL")
		plan.Network.RouteChecks = []OutboundCheckPlan{row}
		compiled, err := CompileNetworkPlan(context.Background(), plan, adaptiveCompilerResolver(profiles))
		if (err == nil) != accept {
			t.Fatal("unexpected managed compilation result", err)
		}
		if accept && (ValidateAdaptiveIssuedEngine(compiled.EngineConfig) != nil || ValidateIssuedCheckPlans(compiled.EngineConfig) != nil) {
			t.Fatal("issued managed program lost independent evidence")
		}
		root := adaptiveIssuedDecode(t, baseline)
		root["route_checks"] = []OutboundCheckPlan{row}
		raw := adaptiveIssuedMarshal(t, root)
		if (ValidateAdaptiveIssuedEngine(raw) == nil) != accept || (ValidateIssuedCheckPlans(raw) == nil) != accept {
			t.Fatal("independent authority accepted or rejected the wrong managed program")
		}
	}
	statusSelectionCases(t, func(t *testing.T, checks []OutboundCheck, accept bool) {
		verify(t, OutboundCheckPlan{Outbound: "adaptive-foreign", Checks: checks}, accept)
		verify(t, OutboundCheckPlan{Outbound: "adaptive-foreign", Profile: v2Profile(checks...)}, accept)
	})
	t.Run("short-circuit", func(t *testing.T) {
		statusPredicates(t, func(t *testing.T, status OutboundCheck) {
			profile := v2Profile(status, OutboundCheck{Method: "https_body", Target: "https://service.example.invalid/check",
				ExpectedBodySHA256: strings.Repeat("b", 64)})
			profile.Stages = []OutboundCheckExpr{{Any: profile.Stages}}
			verify(t, OutboundCheckPlan{Outbound: "adaptive-foreign", Required: true, Profile: profile}, false)
		})
	})
}

func TestStandaloneStatusChecksRemainAvailableOutsideAutomaticSelection(t *testing.T) {
	statusPredicates(t, func(t *testing.T, status OutboundCheck) {
		for _, required := range []bool{false, true} {
			for _, plan := range []OutboundCheckPlan{
				{Outbound: "entry", Required: required, Checks: []OutboundCheck{status}},
				{Outbound: "entry", Required: required, Profile: v2Profile(status)},
			} {
				settings := networkBase()
				settings.RouteChecks = []OutboundCheckPlan{plan}
				raw, err := CompileNetwork(networkGraph(t), settings)
				if err != nil || ValidateIssuedCheckPlans(raw) != nil {
					t.Fatal("standalone diagnostic was restricted by the selection rule", err)
				}
				var issued struct {
					Plans []OutboundCheckPlan `json:"route_checks"`
				}
				if json.Unmarshal(raw, &issued) != nil || len(issued.Plans) != 1 ||
					issued.Plans[0].Required != required || !slices.Equal(issued.Plans[0].AllChecks(), []OutboundCheck{status}) {
					t.Fatal("standalone diagnostic predicate changed")
				}
			}
		}
	})
}
