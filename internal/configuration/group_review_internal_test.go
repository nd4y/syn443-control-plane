package configuration

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestGroupReviewInternalRoutes(t *testing.T) {
	set := func(path string, value any) Change {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return Change{Path: path, Operation: "set", Value: raw}
	}
	template := func(plan NetworkPlan) Layer {
		t.Helper()
		base := layer("base", "template", set("/schemaVersion", plan.SchemaVersion),
			set("/graph", plan.Graph), set("/network", plan.Network), set("/activation", plan.Activation))
		if plan.Adaptive != nil {
			base.Changes = append(base.Changes, set("/adaptive", plan.Adaptive))
		}
		return base
	}
	one := func(layers ...Layer) []LayerBundle {
		return []LayerBundle{{Device: "device-a", Layers: layers}}
	}

	// Both adaptive plans have identical group names. Only the validated
	// intent and its corresponding checks distinguish the internal route.
	internal, _ := adaptiveCompilerFixture(t, 1, "INTERNAL")
	public, _ := adaptiveCompilerFixture(t, 1, "NON_RU")
	publicBase := template(public)
	group := layer("team", "group", set("/adaptive", internal.Adaptive), set("/network/routeChecks", internal.Network.RouteChecks))
	device := layer("device-b", "device", set("/adaptive", public.Adaptive), set("/network/routeChecks", public.Network.RouteChecks))
	renamed := device
	renamed.ID = "device-c"
	recipients := []LayerBundle{
		{Device: "device-a", Layers: []Layer{publicBase, group}},
		{Device: "device-b", Layers: []Layer{device, group, publicBase}},
	}

	// The failover route uses a DNS name only, without any literal private
	// network, NetBird or home probe. The selector name conveys no intent.
	static := planBase()
	static.Graph.Balancers["pool"] = Balancer{Type: "selector", Members: []string{"entry", "socks"}, Default: "entry"}
	static.Network.Rules = []RouteRule{{ID: "service", HostMatch: HostMatch{Domains: []string{"node.example.invalid"}},
		Networks: []string{"tcp"}, Action: "route", Outbound: "pool"}}
	static.Network.RouteFailover = &RouteFailoverPlan{Selector: "pool", NetworkMode: "wifi", Intent: "INTERNAL"}
	for _, tag := range []string{"pool", "entry", "socks"} {
		static.Network.RouteChecks = append(static.Network.RouteChecks, OutboundCheckPlan{
			Outbound: tag, Required: tag == "pool", Checks: []OutboundCheck{{Method: "tcp", Target: "node.example.invalid:22"}},
		})
	}
	selector := template(static)
	removed := layer("device-a", "device", Change{Path: "/network/routeFailover", Operation: "delete"})
	misleading := planBase()
	misleading.Graph.Balancers["INTERNAL"] = static.Graph.Balancers["pool"]
	personal := template(netbirdPlan())

	both := NetworkImpactOptions{IncludeLiteralNetworks: true, IncludeInternalRoutes: true}
	type flags struct{ internalRoute, mesh bool }
	yes, no, mesh := []flags{{internalRoute: true}}, []flags{{}}, []flags{{mesh: true}}
	for _, tc := range []struct {
		name    string
		bundles []LayerBundle
		options NetworkImpactOptions
		want    []flags
		legacy  bool
		signed  []LayerBundle // a different manifest must never return even a partial result
	}{
		{name: "adaptive_internal", bundles: one(template(internal)), options: both, want: yes},
		{name: "adaptive_public", bundles: one(publicBase), options: both, want: no},
		{name: "selector_internal", bundles: one(selector), options: both, want: yes},
		{name: "misleading_name", bundles: one(template(misleading)), options: both, want: no},
		{name: "personal_mesh", bundles: one(personal), options: both, want: mesh},
		{name: "group_override", bundles: one(publicBase, group), options: both, want: yes},
		{name: "device_override", bundles: recipients, options: both, want: []flags{{internalRoute: true}, {}}},
		{name: "removed_failover", bundles: one(selector, removed), options: both, want: no},
		{name: "internal_only", bundles: one(selector), options: NetworkImpactOptions{IncludeInternalRoutes: true}, want: yes},
		{name: "opt_out", bundles: one(selector), want: yes},
		{name: "legacy", bundles: one(selector), legacy: true, want: yes},
		{name: "legacy_literals", bundles: one(personal), legacy: true, options: NetworkImpactOptions{IncludeLiteralNetworks: true}, want: mesh},
		{name: "wrong_hash", bundles: one(selector), options: both, signed: one(selector, removed)},
		{name: "changed_recipient", bundles: recipients, options: both, signed: []LayerBundle{
			recipients[0], {Device: renamed.ID, Layers: []Layer{renamed, group, publicBase}},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signed := tc.signed
			if signed == nil {
				signed = tc.bundles
			}
			digest, err := EffectiveNetworkPlanHash(t.Context(), signed)
			if err != nil {
				t.Fatal(err)
			}
			var got []GroupNetworkImpact
			if tc.legacy {
				got, err = ReviewGroupNetworkImpact(t.Context(), tc.bundles, digest, tc.options.IncludeLiteralNetworks)
			} else {
				got, err = ReviewNetworkImpact(t.Context(), tc.bundles, digest, tc.options)
			}
			if tc.signed != nil {
				if err != ErrInvalid || got != nil {
					t.Fatal("review must reject a different effective plan or recipient without returning any result")
				}
				return
			}
			if err != nil || len(got) != len(tc.want) {
				t.Fatal("unexpected recipient review result", err)
			}
			// Compare the entire wire shape independently of the response type.
			// No profile, check, hostname, group or adaptive metadata may escape.
			raw, err := json.Marshal(got)
			var entries []map[string]any
			if err != nil || json.Unmarshal(raw, &entries) != nil || len(entries) != len(tc.want) {
				t.Fatal("invalid review response")
			}
			for i, want := range tc.want {
				expected := map[string]any{"device": tc.bundles[i].Device, "netbird": want.mesh, "overlayDns": want.mesh, "homeProof": false}
				if tc.options.IncludeLiteralNetworks {
					expected["literalNetworks"] = map[string]any{"dnsAddress": false, "routePrefix": want.mesh}
				}
				if tc.options.IncludeInternalRoutes {
					expected["internalRoutes"] = want.internalRoute
				}
				if !reflect.DeepEqual(entries[i], expected) {
					t.Fatalf("unexpected or undisclosed dependency fields for recipient %d", i)
				}
			}
		})
	}
}

func TestGroupReviewPrivateProbeTargetsPerDevice(t *testing.T) {
	ctx := t.Context()
	set := func(path string, value any) Change {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal("cannot encode probe fixture")
		}
		return Change{Path: path, Operation: "set", Value: raw}
	}
	base := planBase()
	template := layer("base", "template", set("/schemaVersion", base.SchemaVersion),
		set("/graph", base.Graph), set("/network", base.Network), set("/activation", base.Activation))
	// Check arrays are replaced as a whole. Only device-b overrides the group.
	shared := planBase().Activation.Checks
	shared[0].Target = "https://[fd00:1::7]:8443/private-probe"
	group := layer("team", "group", set("/activation/checks", shared))
	override := layer("device-b", "device", set("/activation/checks", base.Activation.Checks))
	bundles := []LayerBundle{
		{Device: "device-a", Layers: []Layer{template, group}},
		{Device: "device-b", Layers: []Layer{override, group, template}},
	}
	if err := ValidateNetworkPlanProposal(ctx, bundles); err != nil {
		t.Fatal("probe fixture failed proposal validation")
	}
	for i, bundle := range bundles {
		_, plan, err := MergeNetworkPlan(ctx, bundle.Layers)
		if err != nil {
			t.Fatalf("cannot merge probe fixture for recipient %d", i)
		}
		compiled, err := CompileNetworkPlan(ctx, plan, defaultGraphResolver())
		want := shared
		if i == 1 {
			want = base.Activation.Checks
		}
		if err != nil || !reflect.DeepEqual(compiled.Activation.Checks, want) {
			t.Fatalf("unexpected compiled activation for recipient %d", i)
		}
	}
	digest, err := EffectiveNetworkPlanHash(ctx, bundles)
	if err != nil {
		t.Fatal("cannot hash probe fixture")
	}
	options := NetworkImpactOptions{IncludeLiteralNetworks: true, IncludeInternalRoutes: true}
	for _, requestProbes := range []bool{false, true} {
		options.IncludePrivateProbeTargets = requestProbes
		got, err := ReviewNetworkImpact(ctx, bundles, digest, options)
		if err != nil || len(got) != len(bundles) {
			t.Fatal("missing recipient review")
		}
		// Check the complete JSON to catch both leaked targets and explicit
		// nulls where older clients require the optional key to be absent.
		raw, err := json.Marshal(got)
		var entries []map[string]any
		if err != nil || json.Unmarshal(raw, &entries) != nil || len(entries) != len(bundles) {
			t.Fatal("invalid review response")
		}
		for i, entry := range entries {
			want := map[string]any{
				"device": bundles[i].Device, "netbird": false, "overlayDns": false, "homeProof": false,
				"internalRoutes": false, "literalNetworks": map[string]any{"dnsAddress": false, "routePrefix": false},
			}
			if requestProbes {
				want["privateProbeTargets"] = i == 0
			}
			if !reflect.DeepEqual(entry, want) {
				t.Fatalf("unexpected review fields for recipient %d with probe review %t", i, requestProbes)
			}
		}
	}

	bundles[1].Layers = []Layer{template, group}
	if got, err := ReviewNetworkImpact(ctx, bundles, digest, options); err != ErrInvalid || got != nil {
		t.Fatal("removing a probe override must invalidate the previous review")
	}
}
