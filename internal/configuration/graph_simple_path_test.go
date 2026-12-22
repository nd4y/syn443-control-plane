package configuration

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/subscriptions"
)

func TestGraphRejectsRepeatedProfilesAcrossNestedChainsAndGroups(t *testing.T) {
	g := graphBase()
	g.Profiles["copy"] = graphRef("http")
	g.Chains["alias"] = Chain{DialOrder: []string{"copy", "direct"}}
	g.Balancers["pick"] = Balancer{Type: "selector", Members: []string{"socks", "entry"}, Default: "socks"}
	g.Balancers["probe"] = Balancer{Type: "urltest", Members: []string{"exit", "alias"}, URL: "https://health.example.invalid/204", IntervalSeconds: 30}
	g.Chains["tunnel"] = Chain{DialOrder: []string{"pick", "exit"}}
	g.NetBird = managedNetBird()
	g.NetBird.Mode, g.NetBird.Detour = "vless", "exit"
	g.Final = "direct" // A non-final chain must also be safe to select.
	if _, err := CompileGraph(g, defaultGraphResolver()); err != nil {
		t.Fatal("independent paths sharing a profile must be valid", err)
	}
	for _, tc := range []struct {
		name  string
		order []string
	}{
		{"different tags for one reference", []string{"entry", "copy"}},
		{"nested chain", []string{"tunnel", "entry", "exit"}},
		{"nested suffix", []string{"exit", "tunnel"}},
		{"nondefault entry", []string{"pick", "exit", "entry"}},
		{"nondefault exit", []string{"entry", "pick"}},
		{"overlap between alternatives", []string{"pick", "probe"}},
		{"alias of prefixed direct", []string{"alias", "entry"}},
		{"overlay underlay", []string{"home", "exit"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g.Chains["candidate"] = Chain{DialOrder: tc.order}
			if out, err := CompileGraph(g, defaultGraphResolver()); err != ErrInvalid || !reflect.DeepEqual(out, CompiledGraph{}) {
				t.Fatal("a selectable path repeated a proxy or returned partial output", err)
			}
		})
	}
}

func TestGraphAllowsSharedBranchesAndDistinguishesResolvedCredentials(t *testing.T) {
	g := graphBase()
	g.Profiles["other"] = ProfileReference{SourceID: "source-b", ProfileID: "source-b_http"}
	g.Chains["alternate"] = Chain{DialOrder: []string{"entry", "socks", "exit"}}
	g.Balancers["choose"] = Balancer{Type: "selector", Members: []string{"tunnel", "alternate"}}
	g.Chains["route"] = Chain{DialOrder: []string{"choose", "other"}}
	g.Final = "route"
	base := defaultGraphResolver()
	resolve := func(distinct bool) func(ProfileReference) (subscriptions.Profile, error) {
		return func(ref ProfileReference) (subscriptions.Profile, error) {
			if ref != g.Profiles["entry"] && ref != g.Profiles["other"] {
				return base(ref)
			}
			node := graphNode("http")
			node["tag"], node["username"], node["password"] = ref.ProfileID, "fixture-user", "fixture-first"
			if distinct && ref == g.Profiles["other"] {
				node["password"] = "fixture-second"
			}
			raw, _ := json.Marshal(node)
			return subscriptions.Profile{ID: ref.ProfileID, Kind: "http", Outbound: raw}, nil
		}
	}
	out, err := CompileGraph(g, resolve(true))
	if err != nil || out.Capabilities["route"].Hops != 4 {
		t.Fatal("independent branches or distinct resolved credentials were conflated", err)
	}
	nodes := graphOutbounds(t, out)
	if nodes["route"]["detour"] != "choose" || nodes["route"]["password"] != "fixture-second" || nodes["entry"]["password"] != "fixture-first" {
		t.Fatal("ordered path did not retain the separate profiles")
	}
	if out, err = CompileGraph(g, resolve(false)); err != ErrInvalid || !reflect.DeepEqual(out, CompiledGraph{}) {
		t.Fatal("an identical profile imported by another source bypassed simple-path validation", err)
	}
}

func TestGraphSimplePathUsesAll32ProfileSlots(t *testing.T) {
	g := Graph{Profiles: map[string]ProfileReference{}, Chains: map[string]Chain{}, Final: "route"}
	tags := make([]string, 32)
	for i := range tags {
		tags[i] = fmt.Sprintf("profile%02d", i)
	}
	resolve := addGraphVLESS(&g, tags...)
	g.Chains["last"] = Chain{DialOrder: []string{"profile31"}}
	g.Chains["route"] = Chain{DialOrder: []string{"profile00", "last"}}
	if out, err := CompileGraph(g, resolve); err != nil || out.Capabilities["route"].Hops != 2 {
		t.Fatal("distinct first and last profiles should fit", err)
	}
	g.Chains["route"] = Chain{DialOrder: []string{"profile31", "last"}}
	if out, err := CompileGraph(g, resolve); err != ErrInvalid || len(out.Outbounds) != 0 {
		t.Fatal("repeated last profile escaped detection", err)
	}
	g.Chains["route"] = Chain{DialOrder: []string{"profile00", "last"}}
	g.Profiles["extra"] = graphRef("vless")
	if _, err := CompileGraph(g, func(ref ProfileReference) (subscriptions.Profile, error) {
		t.Fatal("resolved a profile before rejecting an oversized graph")
		return resolve(ref)
	}); err != ErrInvalid {
		t.Fatal("33 profiles admitted", err)
	}
}

func TestAdaptiveSimplePathChecksEveryReachableHopAtCompilationAndIssuance(t *testing.T) {
	plan, profiles := adaptiveCompilerFixture(t, 4, "INTERNAL")
	raw, err := base64.RawURLEncoding.DecodeString(plan.Adaptive.MetadataB64)
	if err != nil {
		t.Fatal(err)
	}
	graph := adaptiveIssuedDecode(t, raw)
	templates := graph["templates"].([]any)
	templates[0].(map[string]any)["slots"] = [][]string{{"hop-000"}, {"hop-001", "hop-003"}, {"hop-002"}}
	graph["edges"] = []any{
		map[string]any{"from": "hop-000", "to": "hop-001", "features": []string{"TCP"}},
		map[string]any{"from": "hop-001", "to": "hop-002", "features": []string{"TCP"}},
		map[string]any{"from": "hop-000", "to": "hop-003", "features": []string{"TCP"}},
	}
	// hop-003 is a dead end in foreign but a valid exit for office. Neither
	// membership in an incomplete path nor a separate group is a repetition.
	graph["templates"] = append(templates, map[string]any{"id": "office", "slots": [][]string{{"hop-003"}}})
	graph["groups"] = append(graph["groups"].([]any), map[string]any{
		"id": "office", "intent": "INTERNAL", "features": []string{"TCP"}, "templates": []string{"office"},
	})
	plan.Adaptive.Groups["office"] = "adaptive-office"
	plan.Adaptive.MetadataB64 = base64.RawURLEncoding.EncodeToString(adaptiveIssuedMarshal(t, graph))
	plan.Network.RouteChecks = append(plan.Network.RouteChecks, OutboundCheckPlan{
		Outbound: "adaptive-office", Checks: []OutboundCheck{{Method: "ssh_banner", Target: "office.example.invalid:22"}},
	})
	plan.Graph.Profiles["outside"] = ProfileReference{"source-a", "source-a_profile-003"}
	checkAdaptiveOuterProfile(t, plan, profiles, 0, 1, 2)
}

func TestAdaptiveSimplePathIncludesLastOf500(t *testing.T) {
	plan, profiles := adaptiveCompilerFixture(t, 500, "NON_RU")
	ref := graphRef("http")
	profiles[ref] = subscriptions.Profile{ID: ref.ProfileID, Kind: "http", Outbound: adaptiveIssuedMarshal(t, graphNode("http"))}
	plan.Graph.Profiles["outside"] = ref
	checkAdaptiveOuterProfile(t, plan, profiles, 499)
}

func checkAdaptiveOuterProfile(t *testing.T, plan NetworkPlan, profiles map[ProfileReference]subscriptions.Profile, repeats ...int) {
	t.Helper()
	plan.Graph.Balancers["pick"] = Balancer{Type: "selector", Members: []string{"direct", "adaptive-foreign"}, Default: "direct"}
	plan.Graph.Chains["via"] = Chain{DialOrder: []string{"pick", "outside"}}
	plan.Graph.Final = "via"
	resolve := adaptiveCompilerResolver(profiles)
	base, err := CompileNetworkPlan(t.Context(), plan, resolve)
	if err != nil || ValidateAdaptiveIssuedEngine(base.EngineConfig) != nil || ValidateIssuedCheckPlans(base.EngineConfig) != nil {
		t.Fatal("distinct outer profile was rejected", err)
	}
	for _, i := range repeats {
		// Import an identical profile through another source and another tag.
		ref := ProfileReference{"source-b", "source-b_copy"}
		original := profiles[ProfileReference{"source-a", fmt.Sprintf("source-a_profile-%03d", i)}]
		profile := adaptiveIssuedDecode(t, original.Outbound)
		profile["tag"] = ref.ProfileID
		profiles[ref] = subscriptions.Profile{ID: ref.ProfileID, Kind: "http", Outbound: adaptiveIssuedMarshal(t, profile)}
		plan.Graph.Profiles["outside"] = ref
		if out, err := CompileNetworkPlan(t.Context(), plan, resolve); err != ErrInvalid || len(out.EngineConfig) != 0 {
			t.Fatal("compiler accepted repeated adaptive hop", i, err)
		}
		// Independently change just the detoured clone in the valid wire.
		root := adaptiveIssuedDecode(t, base.EngineConfig)
		for _, raw := range root["outbounds"].([]any) {
			node := raw.(map[string]any)
			if node["tag"] == "via" && node["detour"] == "pick" {
				node["server"] = profile["server"]
			}
		}
		forged := adaptiveIssuedMarshal(t, root)
		if ValidateAdaptiveIssuedEngine(forged) != ErrInvalid || ValidateIssuedCheckPlans(forged) != ErrInvalid {
			t.Fatal("independent issuer accepted repeated adaptive hop", i)
		}
	}
}
