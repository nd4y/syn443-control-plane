package configuration

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/policy"
)

// Compare the actual compiled engine with the credential-free device card.
// A missing node also changes the meaning of selector indices in reports.
func issuedGraphPath(t *testing.T, g Graph) map[string]policy.IssuedOutbound {
	t.Helper()
	resolver := graphResolver(map[string]map[string]any{
		"http": graphNode("http"), "socks": graphNode("socks"), "ssh": graphNode("ssh"), "vless": graphNode("vless"),
	})
	compiled, err := CompileGraph(g, resolver)
	if err != nil {
		t.Fatal(err)
	}
	again, err := CompileGraph(g, resolver)
	if err != nil || !reflect.DeepEqual(compiled, again) {
		t.Fatal("graph expansion changed across compilations", err)
	}
	settings := networkBase()
	settings.RequiredNetworks = []string{"tcp"}
	raw, err := CompileNetwork(compiled, settings)
	if err != nil {
		t.Fatal(err)
	}
	payload := policy.Payload{Operation: "configure", Revision: 1, EngineConfigB64: base64.RawURLEncoding.EncodeToString(raw)}
	view := payload.ConsoleSettings()
	if view == nil || view.RouteFinal != g.Final || len(view.Outbounds) != len(compiled.Outbounds) {
		t.Fatal("issued view lost an outbound or changed the final route")
	}
	byTag := make(map[string]policy.IssuedOutbound, len(view.Outbounds))
	for i, node := range view.Outbounds {
		var wire policy.IssuedOutbound
		if json.Unmarshal(compiled.Outbounds[i], &wire) != nil || node.Tag != wire.Tag || node.Type != wire.Type ||
			node.Detour != wire.Detour || node.Default != wire.Default || !slices.Equal(node.Members, wire.Members) {
			t.Fatalf("issued view changed outbound at index %d", i)
		}
		if _, duplicate := byTag[node.Tag]; duplicate || !id.MatchString(node.Tag) {
			t.Fatalf("invalid or duplicate tag at index %d", i)
		}
		byTag[node.Tag] = node
	}
	return byTag
}

func TestGraphLongChainNamesPreserveIssuedHopOrder(t *testing.T) {
	for _, size := range []int{51, 52, 64} {
		for _, count := range []int{3, 4} {
			t.Run(fmt.Sprintf("length-%d-hops-%d", size, count), func(t *testing.T) {
				name := strings.Repeat("x", size)
				g := graphBase()
				g.Profiles["shell"] = graphRef("ssh")
				order := []string{"entry", "socks", "exit"}
				kinds := []string{"http", "socks", "vless"}
				if count == 4 {
					order = []string{"entry", "socks", "shell", "exit"}
					kinds = []string{"http", "socks", "ssh", "vless"}
				}
				g.Chains = map[string]Chain{name: {DialOrder: order}}
				g.Final = name
				nodes := issuedGraphPath(t, g)
				previous := ""
				for i, kind := range kinds {
					tag := name
					switch {
					case i == 0:
						tag = "entry"
					case i < count-1:
						tag = fmt.Sprintf("syn443_mid_%d", i)
						if size == 51 {
							tag = fmt.Sprintf("syn443_hop_%s_%d", name, i)
						}
					}
					if hop := nodes[tag]; hop.Type != kind || hop.Detour != previous {
						t.Fatalf("wrong issued hop at position %d", i)
					}
					previous = tag
				}
			})
		}
	}
}

func TestGraphLongChainNamesKeepSelectorIndicesAndSharedPrefixesDistinct(t *testing.T) {
	prefix := strings.Repeat("a", 63)
	first, second := prefix+"x", prefix+"y"
	g := graphBase()
	g.Profiles["shell"] = graphRef("ssh")
	g.Balancers["inner"] = Balancer{Type: "selector", Members: []string{"socks", "shell"}, Default: "shell"}
	g.Balancers["outer"] = Balancer{Type: "selector", Members: []string{"inner"}, Default: "inner"}
	g.Chains = map[string]Chain{
		first:    {DialOrder: []string{"entry", "outer", "exit"}},
		second:   {DialOrder: []string{"entry", "socks", "exit"}},
		"stable": {DialOrder: []string{"entry", "outer"}},
	}
	g.Final = first
	nodes := issuedGraphPath(t, g)
	if nodes[first].Detour != "syn443_mid_1" || nodes[second].Detour != "syn443_mid_2" ||
		nodes["syn443_mid_2"].Detour != "entry" || nodes["syn443_mid_2"].Type != "socks" {
		t.Fatal("shared chain prefix merged distinct routes")
	}
	// Each nested selector allocates three branch names. Compact hop names
	// must not consume a branch number, even in an earlier sorted chain.
	for _, tc := range []struct{ selector, inner, socks, shell string }{
		{"syn443_mid_1", "syn443_expanded_1", "syn443_expanded_2", "syn443_expanded_3"},
		{"stable", "syn443_expanded_4", "syn443_expanded_5", "syn443_expanded_6"},
	} {
		outer, inner := nodes[tc.selector], nodes[tc.inner]
		if outer.Type != "selector" || outer.Default != tc.inner || !slices.Equal(outer.Members, []string{tc.inner}) ||
			inner.Type != "selector" || inner.Default != tc.shell || !slices.Equal(inner.Members, []string{tc.socks, tc.shell}) ||
			nodes[tc.socks].Type != "socks" || nodes[tc.shell].Type != "ssh" ||
			nodes[tc.socks].Detour != "entry" || nodes[tc.shell].Detour != "entry" {
			t.Fatal("nested selector numbering, order, default or detour changed")
		}
	}
}

func TestGraphRejectsOversizedAndReservedChainAliases(t *testing.T) {
	name := strings.Repeat("x", 64)
	for _, bad := range []string{name + "x", "syn443_mid_1"} {
		g := graphBase()
		g.Chains[name] = Chain{DialOrder: []string{"entry", "socks", "exit"}}
		g.Chains[bad] = Chain{DialOrder: []string{"entry", "exit"}}
		g.Final = name
		if got, err := CompileGraph(g, defaultGraphResolver()); !errors.Is(err, ErrInvalid) || len(got.Outbounds) != 0 {
			t.Fatal("invalid external tag escaped the reserved namespace or length bound", err)
		}
	}
}
