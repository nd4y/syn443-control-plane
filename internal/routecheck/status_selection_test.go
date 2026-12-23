package routecheck

import "testing"

func TestStatusProofFollowsTheMandatoryStages(t *testing.T) {
	statusProfileCases(t, func(t *testing.T, plan Plan, accept bool) {
		if (plan.ValidateIntent("INTERNAL") == nil) != accept {
			t.Fatal("incorrect selection admission")
		}
	})
}

func TestRequiredStatusProofFollowsEveryProfileBranch(t *testing.T) {
	statusProfileCases(t, func(t *testing.T, plan Plan, accept bool) {
		plan.Required = true
		if (plan.Validate() == nil) != accept {
			t.Fatal("incorrect required path admission")
		}
	})
}

func statusProfileCases(t *testing.T, verify func(*testing.T, Plan, bool)) {
	t.Helper()
	status := Check{Method: "https_status", HTTPMethod: "GET", ExpectedStatus: 200, Target: "https://health.example.invalid/"}
	dial := Check{Method: "tcp", Target: "service.example.invalid:443"}
	empty := Check{Method: "https_204", Target: "https://health.example.invalid/empty"}
	banner := Check{Method: "ssh_banner", Target: "service.example.invalid:22"}
	for _, tc := range []struct {
		name   string
		checks []Check
		gates  []string
		stages []Expr
		accept bool
	}{
		{"status-only", []Check{status}, []string{}, []Expr{{Leaf: "a"}}, false},
		{"any", []Check{status, empty}, []string{}, []Expr{{Any: []Expr{{Leaf: "a"}, {Leaf: "b"}}}}, false},
		{"all", []Check{status, empty}, []string{}, []Expr{{All: []Expr{{Leaf: "a"}, {Leaf: "b"}}}}, true},
		{"status-gate", []Check{status, dial, empty}, []string{"a"}, []Expr{{Any: []Expr{{Leaf: "b"}, {Leaf: "c"}}}}, false},
		{"two-weak", []Check{status, dial, empty}, []string{}, []Expr{{Quorum: &Quorum{K: 2, Of: []Expr{{Leaf: "a"}, {Leaf: "b"}, {Leaf: "c"}}}}}, false},
		{"two-of-three", []Check{status, banner, empty}, []string{}, []Expr{{Quorum: &Quorum{K: 2, Of: []Expr{{Leaf: "a"}, {Leaf: "b"}, {Leaf: "c"}}}}}, true},
		{"nested-alternative", []Check{status, dial, empty}, []string{}, []Expr{{Any: []Expr{{All: []Expr{{Leaf: "a"}, {Leaf: "c"}}}, {Leaf: "b"}}}}, false},
		{"mandatory-gate", []Check{status, dial, empty}, []string{"c"}, []Expr{{Any: []Expr{{Leaf: "a"}, {Leaf: "b"}}}}, true},
		{"mandatory-stage", []Check{status, dial, empty}, []string{}, []Expr{{Any: []Expr{{Leaf: "a"}, {Leaf: "b"}}}, {Leaf: "c"}}, true},
		{"no-status", []Check{dial}, []string{}, []Expr{{Leaf: "a"}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profile := &Profile{SchemaVersion: 2, ID: "health", Revision: 1, DeadlineMs: 4000, Gates: tc.gates, Stages: tc.stages}
			for i, c := range tc.checks {
				profile.Leaves = append(profile.Leaves, Leaf{ID: []string{"a", "b", "c"}[i], Check: c})
			}
			plan := Plan{Outbound: "group", Profile: profile}
			if plan.Validate() != nil {
				t.Fatal("invalid diagnostic profile")
			}
			verify(t, plan, tc.accept)
		})
	}
}
