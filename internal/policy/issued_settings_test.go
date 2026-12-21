package policy

import (
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestConsoleSettingsProjectsOnlyCredentialFreeFields(t *testing.T) {
	payload := Payload{
		Operation: "configure", Revision: 21, AlgorithmRevision: BaselineAlgorithm,
		EngineConfigB64: base64.RawURLEncoding.EncodeToString([]byte(
			"{\"outbounds\":[{\"type\":\"vless\",\"tag\":\"proxy\",\"server\":\"server.example.invalid\",\"uuid\":\"synthetic-value\",\"tls\":{\"password\":\"synthetic-password\"}},{\"type\":\"selector\",\"tag\":\"select\",\"outbounds\":[\"proxy\"],\"default\":\"proxy\"}],\"route\":{\"final\":\"select\",\"rules\":[{\"domain\":[\"rule.example.invalid\"]}]},\"dns\":{\"final\":\"system\"}}")),
		Activation: Gate{TimeoutSeconds: 60, Checks: []Check{{Type: "https_204", Target: "https://example.invalid/synthetic", Required: true}}},
	}
	view := payload.ConsoleSettings()
	if view == nil || view.Revision != 21 || view.RouteFinal != "select" || view.RouteRuleCount != 1 ||
		view.DNSFinal != "system" || len(view.Outbounds) != 2 || view.Outbounds[1].Default != "proxy" ||
		len(view.Activation.Checks) != 1 || !view.Activation.Checks[0].Required {
		t.Fatalf("incorrect safe policy fields: %+v", view)
	}
	raw, err := json.Marshal(view)
	if err != nil || strings.Contains(string(raw), "synthetic") || strings.Contains(string(raw), "example.invalid") {
		t.Fatal("policy projection exposed private engine or check fields")
	}
	payload.Operation = "release"
	if payload.ConsoleSettings() != nil {
		t.Fatal("release policy exposed native settings")
	}
}

func TestConsoleSettingsCannotEraseAnUnrepresentableDetour(t *testing.T) {
	for _, detour := range []string{"syn443_hop_" + strings.Repeat("a", 52) + "_1", "invalid.tag"} {
		engine := `{"outbounds":[{"type":"http","tag":"entry"},{"type":"ssh","tag":"` + detour +
			`","detour":"entry"},{"type":"vless","tag":"exit","detour":"` + detour + `"}],"route":{"final":"exit"}}`
		p := Payload{Operation: "configure", EngineConfigB64: base64.RawURLEncoding.EncodeToString([]byte(engine))}
		if p.ConsoleSettings() != nil {
			t.Fatal("unrepresentable hop must never appear as a standalone exit")
		}
	}
}

func TestConsoleSettingsRejectsUnrepresentableSelectorPaths(t *testing.T) {
	name := strings.Repeat("x", 52)
	long := "syn443_hop_" + name + "_1"
	const prefix = `{"outbounds":[{"type":"http","tag":"entry"},{"type":"direct","tag":"direct"},`
	for _, tc := range []struct{ name, nodes string }{
		// Legacy [entry, socks, direct] ends in an alias with no detour.
		{"legacy-direct-alias", `{"type":"socks","tag":"` + long + `","detour":"entry"},` +
			`{"type":"selector","tag":"` + name + `","outbounds":["` + long + `"],"default":"` + long + `"}`},
		// Exercise each field independently, even without a matching long tag.
		{"known-hop", `{"type":"socks","tag":"` + long + `","detour":"entry"}`},
		{"detour", `{"type":"socks","tag":"exit","detour":"` + long + `"}`},
		{"default", `{"type":"selector","tag":"pick","outbounds":["entry","direct"],"default":"` + long + `"}`},
		{"selector-member", `{"type":"selector","tag":"pick","outbounds":["entry","` + long + `","direct"],"default":"direct"}`},
		{"urltest-member", `{"type":"urltest","tag":"pick","outbounds":["` + long + `","entry"]}`},
		{"empty-member", `{"type":"selector","tag":"pick","outbounds":["","direct"]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			engine := []byte(prefix + tc.nodes + `]}`)
			if !json.Valid(engine) {
				t.Fatal("malformed projection fixture")
			}
			p := Payload{Operation: "configure", EngineConfigB64: base64.RawURLEncoding.EncodeToString(engine)}
			if p.ConsoleSettings() != nil {
				t.Fatal("an incomplete selector path must not be projected")
			}
		})
	}
}

func TestConsoleSettingsKeepsSelectorOrderAtTagLimit(t *testing.T) {
	hop := "syn443_hop_" + strings.Repeat("x", 51) + "_1"
	engine := `{"outbounds":[{"type":"http","tag":"entry"},{"type":"socks","tag":"` + hop + `","detour":"entry"},` +
		`{"type":"urltest","tag":"auto","outbounds":["` + hop + `","entry"]},` +
		`{"type":"selector","tag":"pick","outbounds":["auto","` + hop + `"],"default":"` + hop + `"}],"route":{"final":"pick"}}`
	p := Payload{Operation: "configure", EngineConfigB64: base64.RawURLEncoding.EncodeToString([]byte(engine))}
	view := p.ConsoleSettings()
	if view == nil || view.RouteFinal != "pick" || len(view.Outbounds) != 4 {
		t.Fatal("valid selector path lost at the 64-character boundary")
	}
	nodes := view.Outbounds
	if nodes[0].Tag != "entry" || nodes[1].Tag != hop || nodes[1].Detour != "entry" ||
		nodes[2].Tag != "auto" || nodes[2].Default != "" || !slices.Equal(nodes[2].Members, []string{hop, "entry"}) ||
		nodes[3].Tag != "pick" || nodes[3].Default != hop || !slices.Equal(nodes[3].Members, []string{"auto", hop}) {
		t.Fatal("issued order, upstream or default changed")
	}
}

func TestIssuedNetBirdProjectsOnlyExplicitTransportAndManagedNamespace(t *testing.T) {
	project := func(outbounds string) *IssuedSettings {
		t.Helper()
		p := Payload{Operation: "configure", EngineConfigB64: base64.RawURLEncoding.EncodeToString([]byte(`{"outbounds":[` + outbounds + `]}`))}
		view := p.ConsoleSettings()
		if view == nil {
			t.Fatal("lost existing inventory")
		}
		return view
	}
	const authorized = `"type":"netbird","tag":"mesh","management_url":"https://secret.example.invalid","hostname":"private-fixture"`
	const managed = `,"managed":{"overlayId":"overlay-a","networkId":"network-a","resourceId":"resource-a","setupReference":"private-fixture","identityEpoch":7,"setupVersion":1}`
	for _, tc := range []struct{ fields, mode string }{
		{`"connection_mode":"direct"`, "direct"},
		{`"connection_mode":"vless","detour":"entry"`, "vless"},
	} {
		view := project(`{"type":"vless","tag":"entry"},{` + authorized + "," + tc.fields + managed + "}")
		if view.NetBird == nil || *view.NetBird != (IssuedOverlay{Tag: "mesh", Transport: tc.mode, OverlayID: "overlay-a", ResourceID: "resource-a", NetworkID: "network-a"}) {
			t.Fatal("missing public projection", tc.mode)
		}
		raw, err := json.Marshal(view)
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{"private-fixture", "example.invalid", "setupReference", "identityEpoch", "management_url", "setupVersion"} {
			if strings.Contains(string(raw), bad) {
				t.Fatal("unexpected field", bad)
			}
		}
	}
	for _, body := range []string{
		"{" + authorized + "}",
		"{" + authorized + `,"connection_mode":"vless"}`,
		"{" + authorized + `,"connection_mode":{},"managed":"unrelated"}`,
		"{" + authorized + `,"connection_mode":"direct","managed":false}`,
		`{"type":"vless","tag":"entry","managed":"vendor-metadata"}`,
		"{" + authorized + `,"connection_mode":"direct","detour":"entry"}`,
		"{" + authorized + `,"connection_mode":"vless","detour":"mesh"}`,
		"{" + authorized + `,"connection_mode":"direct","managed":{"networkId":"network-a","resourceId":"unsafe.example.invalid"}}`,
		"{" + authorized + `,"connection_mode":"direct"},{"type":"netbird","tag":"mesh-b","connection_mode":"direct"}`,
		`{"type":"vless","tag":"entry","connection_mode":"direct","netbird":{"tag":"entry","transport":"direct"}}`,
	} {
		if project(body).NetBird != nil {
			t.Fatal("invented a managed network or transport")
		}
	}
	if view := project("{" + authorized + `,"connection_mode":"direct"}`); view.NetBird == nil || view.NetBird.NetworkID != "" {
		t.Fatal("unmanaged connection acquired a network")
	}
}
