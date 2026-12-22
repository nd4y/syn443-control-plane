package binding

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

func TestV1WireSeparatesProviderModelAndSingleActiveNetwork(t *testing.T) {
	if NetBird.CheckV1(NetBirdEngine) != nil || NetBird.CheckV1("") != ErrUnsupported ||
		Tailscale.CheckV1(NetBirdEngine) != ErrNotImplemented || ZeroTier.CheckV1("") != ErrNotImplemented ||
		ProviderType("overlay.future").CheckV1(NetBirdEngine) != ErrUnsupported {
		t.Fatal("provider admission")
	}
	const node = `{"type":"netbird","tag":"mesh","management_url":"https://api.example.invalid","managed":{"overlayId":"mesh","resourceId":"resource-a","networkId":"network-a","identityEpoch":1,"setupReference":"","setupVersion":0}}`
	const direct = `{"type":"direct","tag":"local"}`
	examine := func(doc string) ([]map[string]json.RawMessage, error) {
		t.Helper()
		var root map[string]json.RawMessage
		if json.Unmarshal([]byte(doc), &root) != nil {
			t.Fatal("invalid synthetic JSON")
		}
		return OutboundsV1(root)
	}
	wrap := func(items string) string { return `{"outbounds":[` + items + `]}` }
	for _, data := range []string{
		`{}`, `{"other":{"type":"netbird"}}`, wrap(direct), wrap(node),
		wrap(strings.Repeat(direct+",", 63) + node), wrap(strings.Repeat(direct+",", 64) + direct),
		`{"outbounds":[` + node + `,{"type":"selector","outbounds":["mesh"]}],"dns":{"servers":[{"type":"netbird","outbound":"mesh"}]}}`,
	} {
		if _, err := examine(data); err != nil {
			t.Fatal("valid network rejected", err)
		}
	}
	nodes, err := examine(wrap(direct + "," + node))
	if err != nil || len(nodes) != 2 || !ValidCatalogueHop(nodes[0]) || ValidCatalogueHop(nodes[1]) {
		t.Fatal("adaptive catalogue acquired a managed identity")
	}
	for _, doc := range []string{
		`{"Outbounds":[]}`, `{"outbound\u017f":[]}`, `{"outbounds":null}`, `{"outbounds":false}`, wrap(`{"type":null}`),
		wrap(node + "," + node), wrap(node + "," + strings.NewReplacer("network-a", "network-b", "mesh", "another").Replace(node)),
		wrap(strings.Repeat(direct+",", 64) + node), wrap(`{"type":"netbird"}`), wrap(`{"type":"direct","\u017fetup_key":null}`),
		wrap(`{"type":"direct","eng\u0131neRef":null}`), wrap(`{"type":"direct","credent\u0130al_pending":false}`), wrap(`{"type":"direct","managed":{}}`),
		wrap(strings.Replace(node, `"management_url"`, `"Management_URL"`, 1)),
		wrap(strings.Replace(node, `"networkId"`, `"NetworkID"`, 1)),
		wrap(strings.Replace(node, `"networkId"`, `"extra":false,"networkId"`, 1)),
	} {
		if nodes, err := examine(doc); err == nil || nodes != nil {
			t.Fatal("ambiguous document admitted")
		}
	}
	for _, kind := range []string{"", "NETBIRD", "netb\u0130rd", "netb\u0131rd", " netbird", "overlay.netbird", "tailscale", "overlay.tailscale", "tail\u017fcale", "zerotier", "OVERLAY.ZEROTIER", "overlay.other"} {
		if _, err := examine(wrap(strings.Replace(direct, "direct", kind, 1))); err == nil {
			t.Fatal("non-wire type admitted")
		}
	}
	for _, field := range []string{"type", "management_url", "managed", "setup_key", "state_directory", "managed_namespace", "credential_pending", "recover_existing", "providerType", "engineRef", "identityRef", "providerConfig"} {
		for _, key := range []string{field, strings.ToUpper(field)} {
			if key == "type" || key == "management_url" || key == "managed" {
				continue
			}
			if _, err := examine(wrap(`{"` + key + `":null,` + node[1:])); err == nil {
				t.Fatal("runtime field or alias accepted", key)
			}
		}
	}
}

func TestLocalHoldFieldsRejectedBeforeOverlayReservation(t *testing.T) {
	const peer = `{"type":"netbird","tag":"mesh","management_url":"https://overlay.example.invalid",` +
		`"managed":{"overlayId":"mesh","resourceId":"resource-a","networkId":"network-a","identityEpoch":1,"setupReference":"","setupVersion":0},`
	accept := func(doc string) bool {
		t.Helper()
		var root map[string]json.RawMessage
		if json.Unmarshal([]byte(doc), &root) != nil {
			t.Fatal("invalid fixture")
		}
		_, err := OutboundsV1(root)
		return err == nil
	}
	wrap := func(node string) string { return `{"outbounds":[` + node + `]}` }
	modes := []string{
		`"connection_mode":"direct"`,
		`"connection_mode":"vless","detour":"exit"`,
		`"connection_mode":"direct","restricted_detour":"exit","direct_return_ipv4":"8.8.4.4"`,
	}
	for _, mode := range modes {
		if !accept(wrap(peer + mode + "}")) {
			t.Fatal("valid managed peer rejected", mode)
		}
	}
	const plain = `{"type":"vless","tag":"hold_for_path","transport":{"headers":{"X-Hold-For-Path":"hold_identity_evidence"}}}`
	var hop map[string]json.RawMessage
	if !accept(wrap(plain)) || json.Unmarshal([]byte(plain), &hop) != nil || !ValidCatalogueHop(hop) {
		t.Fatal("ordinary values or longer keys were treated as local fields")
	}
	for _, key := range []string{"hold_for_path", "HOLD_FOR_PATH", "holdForPath", "Hold-For-Path",
		"hold_identity_evidence", "HOLD_IDENTITY_EVIDENCE", "holdIdentityEvidence", "hold-identity-evidence",
		"hold\u0130dentityEvidence", "hold_\u0131dentity_evidence"} {
		if !IsLocalNetBirdField(key) {
			t.Fatal("unreserved local field", key)
		}
		for _, value := range []string{"null", "false", "true", `"synthetic"`} {
			member := `"` + key + `":` + value
			if accept("{"+member+"}") || accept(`{"route":{"rules":[{`+member+`}]}}`) {
				t.Fatal("local field accepted outside outbounds", key)
			}
			for _, mode := range modes {
				if accept(wrap(peer + mode + "," + member + "}")) {
					t.Fatal("local field accepted on managed peer", key, mode)
				}
			}
			for _, node := range []string{`{"type":"direct",` + member + "}", `{"type":"vless","transport":{"headers":{` + member + `}}}`} {
				var candidate map[string]json.RawMessage
				if json.Unmarshal([]byte(node), &candidate) != nil || accept(wrap(node)) || ValidCatalogueHop(candidate) {
					t.Fatal("local field accepted in ordinary or adaptive outbound", key)
				}
			}
		}
	}
}

func TestDirectReturnIPv4RequiresMarkedManagedPeerBeforeReservation(t *testing.T) {
	const grant = `"direct_return_ipv4":"8.8.4.4"`
	const peer = `{"type":"netbird","tag":"mesh","management_url":"https://overlay.example.invalid",` +
		`"managed":{"overlayId":"mesh","resourceId":"resource-a","networkId":"network-a","identityEpoch":1,"setupReference":"","setupVersion":0},` +
		`"connection_mode":"direct","restricted_detour":"gateway",` + grant + `}`
	accept := func(doc string) bool {
		t.Helper()
		root := map[string]json.RawMessage{"outbounds": json.RawMessage("[" + doc + "]")}
		nodes, err := OutboundsV1(root)
		return err == nil && len(nodes) == 1
	}
	if !accept(peer) || !accept(strings.Replace(peer, ","+grant, "", 1)) {
		t.Fatal("valid managed template rejected")
	}
	for _, invalid := range []string{
		strings.Replace(peer, `"restricted_detour":"gateway",`, "", 1),
		strings.Replace(peer, `"direct"`, `"vless"`, 1),
		strings.Replace(peer, grant, `"detour":null,`+grant, 1),
		strings.Replace(peer, "8.8.4.4", netip.AddrFrom4([4]byte{100, 64, 0, 1}).String(), 1),
		strings.Replace(peer, "overlay.example.invalid", "overlay.example.invalid:443", 1),
		strings.Replace(peer, "overlay.example.invalid", "local", 1),
		strings.Replace(peer, "overlay.example.invalid", "8.8.4.4", 1),
		strings.Replace(peer, "overlay.example.invalid", "overlay.example.invalid.", 1),
		strings.Replace(peer, "overlay.example.invalid", strings.Repeat("a", 64)+".invalid", 1),
	} {
		if accept(invalid) {
			t.Fatal("invalid direct return template accepted")
		}
	}
	for _, field := range []string{"direct_return_ipv4", "DIRECT_RETURN_IPV4", "directReturnIPv4", "Direct-Return-IPv4", "d\u0131rectReturnIPv4"} {
		if field != "direct_return_ipv4" && accept(strings.Replace(peer, "direct_return_ipv4", field, 1)) {
			t.Fatal("return alias accepted", field)
		}
		for _, kind := range []string{"direct", "vless"} {
			doc := `{"type":"` + kind + `","` + field + `":"8.8.4.4"}`
			var hop map[string]json.RawMessage
			if json.Unmarshal([]byte(doc), &hop) != nil || accept(doc) || ValidCatalogueHop(hop) {
				t.Fatal("return target on non-overlay transport", kind, field)
			}
		}
		if accept(`{"type":"vless","transport":[{"` + field + `":null}]}`) {
			t.Fatal("nested return target accepted", field)
		}
	}
}

func TestPanelNamesCannotActAsTransportTypes(t *testing.T) {
	check := func(kind string, allowed bool) {
		t.Helper()
		raw, err := json.Marshal(kind)
		if err != nil {
			t.Fatal(err)
		}
		hop := map[string]json.RawMessage{"type": raw, "tag": json.RawMessage(`"panel.x-ui"`)}
		list, err := json.Marshal([]any{hop})
		if err != nil {
			t.Fatal(err)
		}
		nodes, err := OutboundsV1(map[string]json.RawMessage{"outbounds": list})
		if allowed {
			if err != nil || len(nodes) != 1 || !ValidCatalogueHop(hop) {
				t.Fatalf("transport %q from a panel rejected", kind)
			}
		} else if err != ErrUnsupported || nodes != nil || ValidCatalogueHop(hop) {
			t.Fatalf("panel %q admitted as transport", kind)
		}
	}
	for _, kind := range []string{
		"panel.x-ui", "panel.3x-ui", "panel.remnawave", " Panel.Future ", "PANEL.", "x-ui", "3x-ui",
		"\tx-UI\n", " 3X-U\u0130 ", "X-U\u0131", "PaNeL.3x-u\u0131",
	} {
		check(kind, false)
	}
	for _, kind := range []string{"http", "socks", "vless", "ssh", "direct"} {
		check(kind, true)
	}
}

func TestMaterializedReferenceAndCanonicalOrigin(t *testing.T) {
	const template = `{"management_url":"https://api.example.invalid","managed":{"overlayId":"mesh","resourceId":"resource-a","networkId":"network-a","identityEpoch":1,"setupReference":"REFERENCE","setupVersion":9007199254740991}}`
	valid := strings.Replace(template, "REFERENCE", strings.Repeat("A", 43), 1)
	accept := func(raw string) bool {
		t.Helper()
		var node map[string]json.RawMessage
		if json.Unmarshal([]byte(raw), &node) != nil {
			t.Fatal("synthetic wire syntax")
		}
		return MaterializedV1(node)
	}
	if !accept(valid) || !accept(strings.Replace(valid, "api.example.invalid", "API.EXAMPLE.INVALID:443/", 1)) {
		t.Fatal("maximum valid setup version and canonical origins")
	}
	for _, bad := range []string{
		`{}`, template, strings.Replace(valid, "https://", "http://", 1),
		strings.Replace(valid, "https://", "HTTPS://", 1),
		strings.Replace(valid, "api.example.invalid", "bad..example.invalid", 1),
		strings.Replace(valid, strings.Repeat("A", 43), strings.Repeat("_", 43), 1),
		strings.Replace(valid, "9007199254740991", "9007199254740992", 1),
		strings.Replace(valid, "network-a", "network/other", 1),
		strings.Replace(valid, `"identityEpoch":1`, `"identityEpoch":0`, 1),
	} {
		if accept(bad) {
			t.Fatal("unbound metadata")
		}
	}
	for _, bad := range []string{
		"", "https://invalid host", "https://[fe80::1%25zone]", "https://example.invalid:0",
		"HTTPS://api.example.invalid", "Https://api.example.invalid", "https://bad..example.invalid",
		"https://-bad.example.invalid", "https://bad-.example.invalid", "https://example.123",
		"https://999.999.999.999", "https://%C3%A9.example.invalid", "https://[api.example.invalid]",
		"https://[1.2.3.4]", "https://[2001:db8:::1]", "https://example.invalid..",
	} {
		if _, err := ManagementOrigin(bad); err == nil {
			t.Fatal("bad origin")
		}
	}
	for raw, want := range map[string]string{
		"https://EXAMPLE.INVALID:443/":      "https://example.invalid",
		"https://[::1]:8443/":               "https://[::1]:8443",
		"https://[2001:0DB8::1]/":           "https://[2001:0db8::1]",
		"https://localhost":                 "https://localhost",
		"https://192.0.2.1":                 "https://192.0.2.1",
		"https://api_test.example.invalid.": "https://api_test.example.invalid.",
		"https://xn--bcher-kva.invalid/":    "https://xn--bcher-kva.invalid",
	} {
		if origin, err := ManagementOrigin(raw); err != nil || origin != want {
			t.Fatal("origin normalization")
		}
	}
}
