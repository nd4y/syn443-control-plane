package subscriptions

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func salt() []byte { return bytes.Repeat([]byte{7}, 32) }
func authURI(scheme, host, query string) string {
	u := url.URL{Scheme: scheme, Host: host, RawQuery: query, User: url.UserPassword("synthetic", "password")}
	return u.String()
}
func syntheticID() string {
	return strings.Repeat("1", 8) + "-" + strings.Repeat("2", 4) + "-4" + strings.Repeat("3", 3) + "-8" + strings.Repeat("4", 3) + "-" + strings.Repeat("5", 12)
}
func proxy(kind string) map[string]any {
	m := map[string]any{"type": kind, "tag": "Example", "server": "proxy.example.invalid", "server_port": json.Number("443")}
	switch kind {
	case "socks":
		m["version"] = "5"
	case "vless":
		m["uuid"] = syntheticID()
	case "ssh":
		m["user"] = "synthetic-user"
		m["password"] = "synthetic-only-password"
		m["host_key"] = "ssh-ed25519 synthetic-public-host-key"
	}
	return m
}
func document(m ...map[string]any) []byte {
	b, _ := json.Marshal(map[string]any{"outbounds": m})
	return b
}
func TestTransportHeadersReserveRestrictedDetourOnlyAsKey(t *testing.T) {
	for _, kind := range []string{"ws", "xhttp"} {
		for _, name := range []string{
			"X-Source", "restricted_detour", "Restricted_Detour", "restr\u0130cted_detour",
			"direct_return_ipv4", "DIRECT_RETURN_IPV4", "directReturnIPv4", "d\u0131rectReturnIPv4",
			"direct-return-ipv4", "DIRECT-RETURN-\u0130PV4",
		} {
			row := proxy("vless")
			const value = "restricted_detour direct_return_ipv4"
			row["transport"] = map[string]any{"type": kind, "path": "/transport", "headers": map[string]string{name: value}}
			got, err := Import("source-a", salt(), "singbox", document(row))
			if name == "X-Source" {
				if err != nil || len(got) != 1 || !bytes.Contains(got[0].Outbound, []byte(value)) {
					t.Fatal("ordinary header value changed or rejected", kind)
				}
			} else if err == nil || len(got) != 0 {
				t.Fatal("reserved header accepted", kind, name)
			}
		}
	}
}

func TestSubscriptionHoldFieldsAreReservedOnlyAsKeys(t *testing.T) {
	const value = "hold_for_path hold_identity_evidence holdForPath holdIdentityEvidence"
	const yaml = "proxies: [{name: hold_for_path, type: http, server: proxy.example.invalid, port: 443}]\n"
	profiles := imported(t, "mihomo", []byte(yaml+"metadata: [{X-Hold-For-Path: hold_identity_evidence}]\n"))
	if len(profiles) != 1 || profiles[0].Name != "hold_for_path" {
		t.Fatal("ordinary YAML values were changed")
	}
	for _, key := range []string{"hold_for_path", "HoldForPath", "HOLD-FOR-PATH", "hold_identity_evidence",
		"holdIdentityEvidence", "HOLD-IDENTITY-EVIDENCE", "hold_\u0130dentity_evidence", "hold\u0131dentityEvidence"} {
		for _, kind := range []string{"ws", "xhttp"} {
			row := proxy("vless")
			headers := map[string]any{"X-Hold-Identity-Evidence": value}
			row["transport"] = map[string]any{"type": kind, "headers": headers, "path": "/hold_for_path"}
			got := imported(t, "singbox", document(row))
			if ValidateOutbound(row) != nil || len(got) != 1 || !bytes.Contains(got[0].Outbound, []byte(value)) {
				t.Fatal("ordinary header or path rejected", kind)
			}
			headers[key] = value
			bad, err := Import("source-a", salt(), "singbox", document(proxy("http"), row))
			if ValidateOutbound(row) == nil || err == nil || bad != nil {
				t.Fatal("local header accepted or partially imported", kind, key)
			}
		}
		for format, raw := range map[string]string{
			"singbox": `{"metadata":[{"` + key + `":null}],` + string(document(proxy("http"))[1:]),
			"xray":    `{"` + key + `":false,"outbounds":[{"protocol":"http","settings":{"servers":[{"address":"proxy.example.invalid","port":443}]}}]}`,
			"mihomo":  yaml + "metadata: [{" + key + ": false}]\n",
		} {
			if got, err := Import("source-a", salt(), format, []byte(raw)); !errors.Is(err, ErrInvalid) || got != nil {
				t.Fatal("local source field accepted", format, key)
			}
		}
	}
}

func TestSubscriptionHoldFieldsLeaveDiscardedOutboundsInert(t *testing.T) {
	for _, kind := range []string{"direct", "block", "dns", "selector", "urltest", "freedom", "blackhole"} {
		format := "singbox"
		source := document(proxy("http"), map[string]any{"type": kind, "hold_for_path": true})
		if kind == "freedom" || kind == "blackhole" {
			format = "xray"
			source = []byte(`{"outbounds":[{"protocol":"http","settings":{"servers":[{"address":"proxy.example.invalid","port":443}]}},` +
				`{"protocol":"` + kind + `","holdIdentityEvidence":"discarded"}]}`)
		}
		got := imported(t, format, source)
		if len(got) != 1 || got[0].Kind != "http" || bytes.Contains(got[0].Outbound, []byte(`"hold_for_path"`)) ||
			bytes.Contains(got[0].Outbound, []byte(`"holdIdentityEvidence"`)) {
			t.Fatal("discarded outbound affected saved profiles", kind)
		}
	}
}

func TestVLESSExplicitNetworkMustSelectAPayloadTransport(t *testing.T) {
	for _, value := range []string{"", " ", "both", "TCP"} {
		row := proxy("vless")
		row["network"] = value
		profiles, err := Import("source-a", salt(), "singbox", document(proxy("http"), row))
		if !errors.Is(err, ErrUnsupported) || len(profiles) != 0 {
			t.Fatal("an explicit unsupported payload network allowed a partial import", err)
		}
	}
	for _, value := range []string{"tcp", "udp"} {
		row := proxy("vless")
		row["network"] = value
		p := imported(t, "singbox", document(row))[0]
		var fields map[string]any
		if json.Unmarshal(p.Outbound, &fields) != nil || fields["network"] != value {
			t.Fatal("import changed a supported payload network")
		}
	}
}

func imported(t *testing.T, format string, raw []byte) []Profile {
	t.Helper()
	p, e := Import("source-a", salt(), format, raw)
	if e != nil {
		t.Fatal(e)
	}
	return p
}

func TestFormatsAndTransportPreservation(t *testing.T) {
	for _, kind := range []string{"http", "socks", "ssh", "vless"} {
		t.Run(kind, func(t *testing.T) {
			m := proxy(kind)
			p := imported(t, "singbox", document(m))
			if len(p) != 1 || p[0].Kind != kind || !strings.HasPrefix(p[0].ID, "source-a_") {
				t.Fatal("profile identity")
			}
			if bytes.Contains([]byte(fmt.Sprintf("%v %#v", p[0], p[0])), []byte("synthetic-only-password")) {
				t.Fatal("sensitive formatting")
			}
		})
	}
	uri := "vless://" + syntheticID() + "@proxy.example.invalid:443?security=tls&sni=cover.example.invalid&alpn=h2%2Ch3&type=xhttp&mode=stream-one&path=%2Ftransport&host=cdn.example.invalid&fp=chrome#First"
	p := imported(t, "uri", []byte(uri))
	var m map[string]any
	json.Unmarshal(p[0].Outbound, &m)
	tls := m["tls"].(map[string]any)
	transport := m["transport"].(map[string]any)
	if transport["mode"] != "stream-one" || transport["path"] != "/transport" || tls["server_name"] != "cover.example.invalid" || len(tls["alpn"].([]any)) != 2 {
		t.Fatal("transport/TLS lost")
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(uri))
	q := imported(t, "base64", []byte(encoded))
	if p[0].ID != q[0].ID {
		t.Fatal("base64 changed profile")
	}
	for _, raw := range []string{authURI("https", "proxy.example.invalid:8443", ""), authURI("socks5", "proxy.example.invalid:1080", ""), "socks4a://proxy.example.invalid:1080", authURI("ssh", "proxy.example.invalid:22", "hostKey=ssh-ed25519%20synthetic-key")} {
		imported(t, "uri", []byte(raw))
	}
	for _, transport := range []string{"ws", "grpc"} {
		suffix := "&type=ws&host=cdn.example.invalid&path=%2Fws"
		if transport == "grpc" {
			suffix = "&type=grpc&serviceName=service"
		}
		imported(t, "uri", []byte("vless://"+syntheticID()+"@proxy.example.invalid:443?security=tls"+suffix))
	}
	reality := "vless://" + syntheticID() + "@proxy.example.invalid:443?security=reality&type=tcp&pbk=" + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)) + "&sid=0123&fp=chrome"
	imported(t, "uri", []byte(reality))
}

func TestStableIDsAndNoCrossSourceCredentialOracle(t *testing.T) {
	a, b := proxy("http"), proxy("socks")
	first := imported(t, "singbox", document(a, b))
	a["tag"] = "Renamed"
	b["tag"] = "Other renamed"
	second := imported(t, "singbox", document(b, a))
	if first[0].ID != second[1].ID || first[1].ID != second[0].ID {
		t.Fatal("rename/reorder changed IDs")
	}
	other, e := Import("source-b", salt(), "singbox", document(a))
	if e != nil || other[0].ID == first[0].ID {
		t.Fatal("cross source identity collision")
	}
	other, e = Import("source-a", bytes.Repeat([]byte{8}, 32), "singbox", document(a))
	if e != nil || other[0].ID == first[0].ID {
		t.Fatal("private salt missing")
	}
	if _, e = Import("source-a", salt(), "singbox", document(a, a)); !errors.Is(e, ErrAmbiguous) {
		t.Fatal("ambiguous duplicates accepted")
	}
	a["password"] = "rotated-synthetic-password"
	other = imported(t, "singbox", document(a))
	if other[0].ID == first[0].ID {
		t.Fatal("credential change bypassed candidate reconciliation")
	}
}

func TestUntrustedFullConfigImportsProfilesOnly(t *testing.T) {
	var calls atomic.Int32
	trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer trap.Close()
	want := imported(t, "singbox", document(proxy("http")))[0]
	for _, tc := range []struct{ format, template string }{
		{"singbox", `{
			"log":{"output":%[1]q},
			"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":8888}],
			"dns":{"servers":[{"type":"https","server":"dns.example.invalid"}]},
			"experimental":{"clash_api":{"external_controller":"127.0.0.1:9090","external_ui":%[1]q}},
			"route":{"final":"outside","rule_set":[{"type":"remote","tag":"remote","url":%[2]q}]},
			"outbounds":[{"type":"direct","tag":"outside"},{"type":"selector","tag":"group","outbounds":["outside"]},
				{"type":"http","tag":"Example","server":"proxy.example.invalid","server_port":443},
				{"type":"urltest","url":%[2]q,"outbounds":["Example"]}]
		}`},
		{"xray", `{
			"log":{"access":%[1]q},
			"inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":8888}],
			"api":{"tag":"local","services":["HandlerService"]},
			"dns":{"servers":["dns.example.invalid"]},
			"routing":{"rules":[{"type":"field","domain":["ext:fixture.dat:all"],"outboundTag":"outside"}]},
			"observatory":{"probeURL":%[2]q,"subjectSelector":["Example"]},
			"outbounds":[{"protocol":"freedom","tag":"outside"},
				{"protocol":"http","tag":"Example","settings":{"servers":[{"address":"proxy.example.invalid","port":443}]}},
				{"protocol":"blackhole"},{"protocol":"dns"}]
		}`},
		{"mihomo", `
mixed-port: 8888
external-controller: "127.0.0.1:9090"
external-ui: %[1]q
dns: {enable: true, nameserver: [dns.example.invalid]}
script: {code: "fixture-only"}
rule-providers: {remote: {type: http, url: %[2]q, path: %[1]q}}
proxy-providers: {other: {type: http, url: %[2]q, path: %[1]q}}
proxy-groups: [{name: outside, type: select, proxies: [DIRECT]}]
rules: ["RULE-SET,remote,outside", "MATCH,outside"]
proxies: [{name: Example, type: http, server: proxy.example.invalid, port: 443}]
`},
	} {
		t.Run(tc.format, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "ignored")
			raw := []byte(fmt.Sprintf(tc.template, path, trap.URL))
			before := bytes.Clone(raw)
			got := imported(t, tc.format, raw)
			if len(got) != 1 || got[0].ID != want.ID || got[0].Kind != "http" || got[0].Name != "Example" ||
				!bytes.Equal(got[0].Outbound, want.Outbound) {
				t.Fatal("provider controls changed the profile-only result")
			}
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) || calls.Load() != 0 || !bytes.Equal(raw, before) {
				t.Fatal("import wrote a file, requested a provider URL or mutated the source")
			}
		})
	}
}

func TestProfileControlsRejectTheWholeSubscription(t *testing.T) {
	const server = `"address":"proxy.example.invalid","port":443`
	const xray = `{"protocol":"http","settings":{"servers":[{` + server + `}]}}`
	const mihomo = `proxies: [{type: http, server: proxy.example.invalid, port: 443}, `
	for _, tc := range []struct{ name, format, raw string }{
		{"detour", "singbox", `{"outbounds":[{"type":"http","server":"proxy.example.invalid","server_port":443},
			{"type":"socks","server":"other.example.invalid","server_port":1080,"detour":"outside"}]}`},
		{"tls-path", "xray", `{"outbounds":[` + xray + `,{"protocol":"http","settings":{"servers":[{` + server + `}]},
			"streamSettings":{"security":"tls","tlsSettings":{"certificates":[{"certificateFile":"fixture.pem"}]}}}]}`},
		{"socket-options", "xray", `{"outbounds":[` + xray + `,{"protocol":"http","settings":{"servers":[{` + server + `}]},
			"streamSettings":{"sockopt":{"dialerProxy":"outside"}}}]}`},
		{"script", "mihomo", mihomo + `{type: http, server: other.example.invalid, port: 443, script: fixture}]`},
		{"dialer", "mihomo", mihomo + `{type: http, server: other.example.invalid, port: 443, dialer-proxy: outside}]`},
		{"key-reference", "mihomo", mihomo + `{type: ssh, server: other.example.invalid, port: 22, username: fixture, host-key: fixture, private-key: "file:///fixture"}]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Import("source-a", salt(), tc.format, []byte(tc.raw))
			if !errors.Is(err, ErrUnsupported) || got != nil {
				t.Fatal("profile control must reject the source before returning any profiles", err)
			}
		})
	}
}

func TestInlineTrustMaterialRejectsReferencesAndPreservesBytes(t *testing.T) {
	block := string(pem.EncodeToMemory(&pem.Block{Type: "FIXTURE", Bytes: []byte{255, 255, 255}}))
	for _, field := range []string{"private_key", "certificate"} {
		t.Run(field, func(t *testing.T) {
			node := proxy("ssh")
			target := node
			if field == "certificate" {
				node = proxy("http")
				target = map[string]any{"enabled": true}
				node["tls"] = target
			}
			for _, ref := range []string{" File:///fixture ", "content://fixture/item", "https://example.invalid/item",
				"/synthetic/key.pem", "../fixture", "fixture\r\nfile:///fixture", "fixture\n../fixture", "~/fixture", `C:\fixture`, `\\fixture\item`} {
				for _, value := range []any{ref, []string{"fixture", ref}} {
					target[field] = value
					got, err := Import("source-a", salt(), "singbox", document(proxy("socks"), node))
					if !errors.Is(err, ErrUnsupported) || got != nil {
						t.Fatal("reference accepted in inline material", err)
					}
				}
			}
			for _, value := range []any{"/+AB", "//AB", block, strings.Split(strings.TrimSpace(block), "\n")} {
				target[field] = value
				got := imported(t, "singbox", document(node))[0]
				want := maps.Clone(node)
				want["tag"] = got.ID
				encoded, err := json.Marshal(want)
				if err != nil || !bytes.Equal(encoded, got.Outbound) {
					t.Fatal("inline material changed")
				}
			}
		})
	}
}

func TestJSONAndURIFailClosed(t *testing.T) {
	bad := []struct{ format, raw string }{
		{"singbox", `{"outbounds":[{"type":"direct"},{"type":"dns"},{"type":"selector"}]}`},
		{"xray", `{"outbounds":[{"protocol":"freedom"},{"protocol":"blackhole"},{"protocol":"dns"}]}`},
		{"mihomo", `proxy-groups: [{name: outside, type: select, proxies: [DIRECT]}]`},
		{"singbox", `{"outbounds":[],"outbounds":[]}`}, {"singbox", `{"outbounds":[]}`}, {"singbox", `{"outbounds":[null]}`},
		{"singbox", `{"outbounds":[{"type":"vmess"}]}`}, {"singbox", `{"outbounds":[{"type":"http","server":"proxy.example.invalid","server_port":1,"password_path":"/untrusted"}]}`},
		{"singbox", `{"outbounds":[{"type":"http","server":"proxy.example.invalid","server_port":1.5}]}`},
		{"singbox", `{"outbounds":[{"type":"http","server":"proxy.example.invalid","server_port":1,"tls":{"enabled":true,"insecure":true}}]}`},
		{"singbox", `{"outbounds":[{"type":"http","server":"proxy.example.invalid","server_port":1,"tls":{"enabled":true,"certificate_path":"/untrusted"}}]}`},
		{"singbox", `{"outbounds":[{"type":"http","server":"proxy.example.invalid","server_port":65536}]}`},
		{"singbox", `{"outbounds":[{"type":"http","server":"proxy.example.invalid","server_port":1,"username":false}]}`},
		{"uri", "<html>temporary error</html>"}, {"base64", "not!base64"}, {"uri", authURI("ssh", "proxy.example.invalid:22", "")},
		{"uri", "socks5://proxy.example.invalid"}, {"uri", "http://proxy.example.invalid:0"}, {"uri", "http://proxy.example.invalid:80?file=unsafe"},
		{"uri", "vless://" + syntheticID() + "@proxy.example.invalid:443?type=ws&type=grpc"},
		{"uri", "vless://" + syntheticID() + "@proxy.example.invalid:443?type=grpc&path=ignored"},
		{"uri", "vless://" + syntheticID() + "@proxy.example.invalid:443?security=tls&pbk=ignored"},
		{"uri", "vless://" + syntheticID() + "@proxy.example.invalid:443?security=bogus"},
		{"uri", "vless://" + syntheticID() + "@proxy.example.invalid:443?type=unsupported"},
		{"singbox", strings.Repeat("[", 26) + "0" + strings.Repeat("]", 26)},
		{"singbox", `{"outbounds":[],"unused":1e9999}`},
	}
	for i, c := range bad {
		p, e := Import("source-a", salt(), c.format, []byte(c.raw))
		if e == nil || p != nil {
			t.Fatalf("case%d admitted invalid/partial source", i)
		}
		if strings.Contains(e.Error(), "proxy.example.invalid") || strings.Contains(e.Error(), syntheticID()) {
			t.Fatal("error disclosed source")
		}
	}
	for _, s := range []string{"", "bad/source", strings.Repeat("a", 49)} {
		if _, e := Import(s, salt(), "uri", []byte("http://proxy.example.invalid")); e == nil {
			t.Fatal("source namespace accepted")
		}
	}
	if _, e := Import("source-a", nil, "uri", []byte("http://proxy.example.invalid")); e == nil {
		t.Fatal("missing salt")
	}
	if _, e := Import("source-a", salt(), "singbox", bytes.Repeat([]byte{' '}, MaxBytes+1)); e == nil {
		t.Fatal("size limit")
	}
}

func TestDecodedURIFieldsMustRemainUTF8(t *testing.T) {
	const address = "second.example.invalid:8080"
	const suffix = "@" + address
	for _, format := range []string{"uri", "base64"} {
		t.Run(format, func(t *testing.T) {
			encode := func(line string) []byte {
				raw := []byte("http://first.example.invalid:443\n" + line)
				if format == "base64" {
					return []byte(base64.StdEncoding.EncodeToString(raw))
				}
				return raw
			}
			for _, line := range []string{
				"http://%FF:test" + suffix,
				"http://test:%FE" + suffix,
				"http://test:%FF" + suffix,
				"http://" + address + "#%FF",
				"vless://" + syntheticID() + suffix + "?type=xhttp&path=%2F%FF",
				"ssh://user" + suffix + "?hostKey=ssh-ed25519%20fixture&privateKey=fixture&privateKeyPassphrase=%FF",
			} {
				if got, err := Import("source-a", salt(), format, encode(line)); !errors.Is(err, ErrInvalid) || got != nil {
					t.Fatal("invalid decoded bytes must reject all profiles", err)
				}
			}
			good := imported(t, format, encode("http://%C3%A9:%E2%82%AC"+suffix+"#%C3%A4"))
			var out map[string]any
			if len(good) != 2 || good[1].Name != "ä" || json.Unmarshal(good[1].Outbound, &out) != nil ||
				out["username"] != "é" || out["password"] != "€" {
				t.Fatal("decoded UTF-8 changed")
			}
		})
	}
}

func TestMihomoPortMustBeIntegerBeforeConversion(t *testing.T) {
	source := func(port string) []byte {
		return []byte("weight: 1.5\nproxies: [{type: http, server: proxy.example.invalid, port: " + port + "}]")
	}
	if len(imported(t, "mihomo", source("443"))) != 1 {
		t.Fatal("valid integer rejected")
	}
	for _, p := range []string{"443.0", "443.0000000000000000001", "443.5", "0", "65536"} {
		if got, err := Import("source-a", salt(), "mihomo", source(p)); !errors.Is(err, ErrInvalid) || got != nil {
			t.Fatal("invalid port survived conversion", err)
		}
	}
}

func TestXrayUserFieldBoundary(t *testing.T) {
	const first = `{"protocol":"http","settings":{"servers":[{"address":"first.example.invalid","port":443}]}}`
	for _, tc := range []struct{ name, protocol, extra string }{
		{"vless-email", "vless", `,"email":"fixture"`},
		{"vless-empty", "vless", `,"email":""`},
		{"vless-level", "vless", `,"level":7`},
		{"vless-object", "vless", `,"level":{"unknown":1}`},
		{"http-level", "http", `,"level":0`},
		{"socks-level", "socks", `,"level":1`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, auth, stream := "servers", `"user":"fixture","pass":"synthetic"`, ""
			if tc.protocol == "vless" {
				key, auth = "vnext", `"id":"`+syntheticID()+`","encryption":"none"`
				stream = `,"streamSettings":{"network":"xhttp","xhttpSettings":{"path":"/edge","mode":"packet-up"}}`
			}
			source := func(extra string) []byte {
				return []byte(fmt.Sprintf(`{"outbounds":[%s,{"protocol":%q,"settings":{%q:[{"address":"second.example.invalid","port":443,"users":[{%s%s}]}]}%s}]}`,
					first, tc.protocol, key, auth, extra, stream))
			}
			clean := imported(t, "xray", source(""))
			if len(clean) != 2 || clean[1].Kind != tc.protocol {
				t.Fatal("supported Xray user missing")
			}
			got, err := Import("source-a", salt(), "xray", source(tc.extra))
			if !errors.Is(err, ErrUnsupported) || got != nil {
				t.Fatal("unsupported user field must reject the entire import", err)
			}
		})
	}
}

func TestXrayAndMihomo(t *testing.T) {
	x := map[string]any{"outbounds": []any{map[string]any{"protocol": "vless", "tag": "Xray", "settings": map[string]any{"vnext": []any{map[string]any{"address": "proxy.example.invalid", "port": 443, "users": []any{map[string]any{"id": syntheticID(), "encryption": "none"}}}}}, "streamSettings": map[string]any{"network": "xhttp", "security": "tls", "tlsSettings": map[string]any{"serverName": "cover.example.invalid", "alpn": []string{"h2", "h3"}}, "xhttpSettings": map[string]any{"path": "/transport", "mode": "packet-up"}}}, map[string]any{"protocol": "freedom"}}}
	raw, _ := json.Marshal(x)
	p := imported(t, "xray", raw)
	if p[0].Kind != "vless" || !bytes.Contains(p[0].Outbound, []byte("packet-up")) {
		t.Fatal("Xray transport dropped")
	}
	y := []byte("proxies:\n  - name: YAML\n    type: vless\n    server: proxy.example.invalid\n    port: 443\n    uuid: " + syntheticID() + "\n    tls: true\n    servername: cover.example.invalid\n    network: xhttp\n    xhttp-opts:\n      path: /transport\n      mode: packet-up\nrules: [MATCH,DIRECT]\n")
	p = imported(t, "mihomo", y)
	if p[0].Kind != "vless" || !bytes.Contains(p[0].Outbound, []byte("packet-up")) {
		t.Fatal("YAML transport lost")
	}
	for _, raw := range []string{"proxies: []", "proxies: !unsafe []", "proxies: &loop [*loop]", "proxies: []\nproxies: []", "proxies: []\n---\nproxies: []", "proxies: []\nunused: .nan", "proxies: []\nmerge: {<<: {unsafe: yes}}"} {
		if _, e := Import("source-a", salt(), "mihomo", []byte(raw)); e == nil {
			t.Fatal("unsafe YAML accepted")
		}
	}
}

func TestMihomoRejectsCustomTagsOnValidProfiles(t *testing.T) {
	const valid = "proxies: [{name: Edge, type: http, server: proxy.example.invalid, port: 443}]"
	profiles, err := Import("source-a", salt(), "mihomo", []byte(valid))
	if err != nil || len(profiles) != 1 || profiles[0].Name != "Edge" || profiles[0].Kind != "http" {
		t.Fatal("untagged control did not import a working profile", err)
	}
	for _, test := range []struct {
		node string
		want error
	}{
		{"[", ErrInvalid},
		{"{", ErrInvalid},
		{"proxy.example.invalid", ErrUnsupported},
	} {
		tagged := strings.Replace(valid, test.node, "!custom "+test.node, 1)
		got, err := Import("source-a", salt(), "mihomo", []byte(tagged))
		if !errors.Is(err, test.want) || len(got) != 0 {
			t.Fatal("custom YAML tag did not reject the full profile", test.node, err)
		}
	}
}

func TestProfileCountBoundary(t *testing.T) {
	var lines []string
	for i := 0; i < MaxProfiles; i++ {
		lines = append(lines, fmt.Sprintf("http://node%d.example.invalid:80", i))
	}
	if p, e := Import("source-a", salt(), "uri", []byte(strings.Join(lines, "\n"))); e != nil || len(p) != MaxProfiles {
		t.Fatal("valid boundary")
	}
	if _, e := Import("source-a", salt(), "uri", []byte(strings.Join(append(lines, "http://overflow.example.invalid:80"), "\n"))); e == nil {
		t.Fatal("profile cap")
	}
}

func TestSSHHostPinBoundaries(t *testing.T) {
	const pin = "ssh-ed25519 synthetic-host-key\r\n"
	limit := strings.Repeat("é", 4096)
	keys := make([]any, 16)
	for i := range keys {
		keys[i] = pin
	}
	node := proxy("ssh")
	delete(node, "password")
	node["private_key"] = "fixture\nfixture"
	for _, valid := range []any{pin, keys, limit} {
		node["host_key"] = valid
		profile := imported(t, "singbox", document(node))[0]
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(profile.Outbound, &fields); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"host_key", "private_key"} {
			expected, _ := json.Marshal(node[name])
			if !bytes.Equal(fields[name], expected) {
				t.Fatal("SSH import changed", name)
			}
		}
	}
	for i, bad := range []any{
		nil, 42, "", "\u0085", " \t\r\n ", []any{}, append(keys, pin), []any{pin, 42},
		"first\x00second", "first\rsecond", "first\nsecond", []any{pin, "first\r\nsecond"}, limit + "\n",
	} {
		node["host_key"] = bad
		if ValidateOutbound(node) != ErrInvalid {
			t.Fatalf("invalid SSH host pin accepted in validation case %d", i)
		}
		if profiles, err := Import("source-a", salt(), "singbox", document(proxy("http"), node)); !errors.Is(err, ErrInvalid) || len(profiles) != 0 {
			t.Fatalf("invalid SSH host pin allowed a partial import in case %d", i)
		}
	}
}

func TestEquivalentProviderFormatsAndInlineSSHTrust(t *testing.T) {
	// Independent provider formats must yield the same source-scoped connection.
	uri := authURI("http", "proxy.example.invalid:443", "")
	m := proxy("http")
	m["username"] = "synthetic"
	m["password"] = "password"
	x := map[string]any{"outbounds": []any{map[string]any{"protocol": "http", "settings": map[string]any{"servers": []any{map[string]any{"address": "proxy.example.invalid", "port": 443, "users": []any{map[string]any{"user": "synthetic", "pass": "password"}}}}}}}}
	xraw, _ := json.Marshal(x)
	y := []byte("proxies:\n  - name: Other label\n    type: http\n    server: proxy.example.invalid\n    port: 443\n    username: synthetic\n    password: password\n")
	want := imported(t, "uri", []byte(uri))[0]
	for _, c := range []struct {
		format string
		raw    []byte
	}{{"singbox", document(m)}, {"xray", xraw}, {"mihomo", y}} {
		got := imported(t, c.format, c.raw)[0]
		if got.ID != want.ID || !bytes.Equal(got.Outbound, want.Outbound) {
			t.Fatal("provider conversion changed connection")
		}
	}
	for _, kind := range []string{"socks5", "ssh"} {
		fields := "    username: synthetic\n    password: password\n"
		if kind == "ssh" {
			fields += "    host-key: [ssh-ed25519 synthetic-public-key]\n"
		}
		imported(t, "mihomo", []byte("proxies:\n  - type: "+kind+"\n    server: proxy.example.invalid\n    port: 443\n"+fields))
	}
	key := proxy("ssh")
	delete(key, "password")
	key["private_key"] = []string{"synthetic-inline-key"}
	key["private_key_passphrase"] = "synthetic-passphrase"
	key["host_key_algorithms"] = []string{"ssh-ed25519"}
	key["client_version"] = "SSH-2.0-synthetic"
	imported(t, "singbox", document(key))
	for _, kind := range []string{"ws", "grpc"} {
		m := proxy("vless")
		tr := map[string]any{"type": kind}
		if kind == "ws" {
			tr["path"] = "/ws"
			tr["headers"] = map[string]any{"Host": []string{"cdn.example.invalid"}}
			tr["max_early_data"] = json.Number("1024")
			tr["early_data_header_name"] = "Sec-WebSocket-Protocol"
		} else {
			tr["service_name"] = "service"
		}
		m["transport"] = tr
		imported(t, "singbox", document(m))
	}
}

func TestNestedSecurityAndAdapterRejections(t *testing.T) {
	for _, mutate := range []func(map[string]any){
		func(m map[string]any) { m["server"] = "invalid host" }, func(m map[string]any) { m["server_port"] = json.Number("-1") },
		func(m map[string]any) { m["tls"] = true }, func(m map[string]any) { m["tls"] = map[string]any{"enabled": false} },
		func(m map[string]any) { m["tls"] = map[string]any{"enabled": true, "alpn": []any{false}} },
		func(m map[string]any) {
			m["tls"] = map[string]any{"enabled": true, "utls": map[string]any{"enabled": true, "fingerprint": false}}
		},
		func(m map[string]any) {
			m["tls"] = map[string]any{"enabled": true, "reality": map[string]any{"enabled": true, "public_key": "not-a-key"}}
		},
		func(m map[string]any) {
			m["transport"] = map[string]any{"type": "ws", "headers": map[string]any{"Host": "bad\r\nheader"}}
		},
		func(m map[string]any) { m["transport"] = map[string]any{"type": "xhttp", "mode": "unknown-mode"} },
		func(m map[string]any) { m["transport"] = map[string]any{"type": "grpc", "unrecognized": true} },
		func(m map[string]any) {
			m["transport"] = map[string]any{"type": "ws", "max_early_data": json.Number("65537")}
		},
		func(m map[string]any) { m["flow"] = "unsupported" }, func(m map[string]any) { m["packet_encoding"] = "unsupported" },
	} {
		m := proxy("vless")
		mutate(m)
		if p, e := Import("source-a", salt(), "singbox", document(m)); e == nil || p != nil {
			t.Fatal("unsafe nested field accepted")
		}
	}
	for _, raw := range []string{
		`{"outbounds":[{"protocol":"vless","settings":{"vnext":[]}}]}`,
		`{"outbounds":[{"protocol":"http","settings":{"servers":[{"address":"proxy.example.invalid","port":443}]},"streamSettings":{"network":"ws","wsSettings":{}}}]}`,
		`{"outbounds":[{"protocol":"http","settings":{"servers":[{"address":"proxy.example.invalid","port":443}]},"streamSettings":{"security":"tls","tlsSettings":{"allowInsecure":true}}}]}`,
		`{"outbounds":[{"protocol":"http","settings":{"servers":[{"address":"proxy.example.invalid","port":443}]},"proxySettings":{"tag":"untrusted"}}]}`,
	} {
		if _, e := Import("source-a", salt(), "xray", []byte(raw)); e == nil {
			t.Fatal("unsupported Xray controls accepted")
		}
	}
	for _, raw := range []string{
		"proxies: [{type: vmess}]", "proxies: [{type: http, server: proxy.example.invalid, port: 443, unknown: value}]",
		"proxies: [{type: http, server: proxy.example.invalid, port: 443, tls: true, skip-cert-verify: true}]",
		"proxies: [{type: http, server: proxy.example.invalid, port: 443, servername: ignored.example.invalid}]",
	} {
		if _, e := Import("source-a", salt(), "mihomo", []byte(raw)); e == nil {
			t.Fatal("unsupported YAML controls accepted")
		}
	}
	if _, e := Assess([]Profile{{ID: strings.Repeat("x", 129)}}, []Profile{{ID: "safe"}}, nil); e == nil {
		t.Fatal("unbounded profile ID")
	}
}

func FuzzSubscriptionJSON(f *testing.F) {
	f.Add(document(proxy("http")))
	f.Add([]byte(`{"outbounds":[]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 65536 {
			return
		}
		p, e := Import("source-a", salt(), "singbox", raw)
		if e == nil {
			if len(p) < 1 || len(p) > MaxProfiles {
				t.Fatal("unbounded result")
			}
			for _, p := range p {
				if !json.Valid(p.Outbound) {
					t.Fatal("invalid output")
				}
			}
		}
	})
}
