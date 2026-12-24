package enrollment

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

// Keep field spellings and duplicates intact. URLTest runs independently of
// route_checks, and the HTTP entry transports the VLESS stream, not raw UDP.
func issuedUDPProbeEngine(t *testing.T, fields, extra string, members ...string) []byte {
	t.Helper()
	tags, err := json.Marshal(members)
	if err != nil {
		t.Fatal(err)
	}
	if fields != "" {
		fields = "," + fields
	}
	if extra != "" {
		extra = "," + extra
	}
	raw := []byte(`{"outbounds":[
        {"tag":"entry","type":"http","server":"entry.example.invalid","server_port":8080},
        {"tag":"exit","type":"vless","server":"exit.example.invalid","server_port":443,"detour":"entry","uuid":"00000000-0000-0000-0000-000000000001"},
        {"tag":"local","type":"direct"},
        {"tag":"auto","type":"urltest","url":"https://health.example.invalid/check","outbounds":` + string(tags) + fields + `}` + extra + `],"route":{"final":"auto"}}`)
	if !json.Valid(raw) {
		t.Fatal("invalid test engine JSON")
	}
	return raw
}

func checkPreparedAndSignedUDPProbe(t *testing.T, engine []byte, allowed bool) {
	t.Helper()
	if (configuration.ValidateIssuedCheckPlans(engine) == nil) != allowed {
		t.Error("unexpected issued probe decision")
	}
	prepared, payload, now := configuredPreparation(t)
	if err := applyPreparedConfiguration(&payload, prepared, payload.RequiredCapabilities, now); err != nil {
		t.Fatal("invalid initial assignment", err)
	}
	before, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	prepared.EngineConfig = engine
	err = applyPreparedConfiguration(&payload, prepared, payload.RequiredCapabilities, now)
	encoded := base64.RawURLEncoding.EncodeToString(engine)
	sum := sha256.Sum256(engine)
	hash := hex.EncodeToString(sum[:])
	if allowed {
		if err != nil || payload.EngineConfigB64 != encoded || payload.ContentHash != hash {
			t.Fatal("valid prepared probe rejected or changed", err)
		}
	} else {
		if !errors.Is(err, identity.ErrInvalid) {
			t.Error("invalid probe did not fail at the preparation boundary")
		}
		if after, e := json.Marshal(payload); e != nil || !bytes.Equal(before, after) {
			t.Error("invalid probe modified the previous assignment")
		}
		// Bypass preparation with a matching digest. Signing must reject the
		// probe itself even when the rest of the assignment is valid.
		payload.EngineConfigB64, payload.ContentHash = encoded, hash
	}
	if (payload.Validate(now) == nil) != allowed {
		t.Error("unexpected policy validation decision")
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const kid = "fixture-root"
	signed, err := policy.Sign(raw, kid, key, payload.TargetDevice, payload.Revision, now)
	if !allowed {
		if err == nil || signed != "" {
			t.Fatal("invalid UDP probe received a signed assignment")
		}
		return
	}
	if err != nil {
		t.Fatal("valid UDP probe rejected by signer", err)
	}
	verified, err := policy.VerifyBound(signed, map[string]*ecdsa.PublicKey{kid: &key.PublicKey},
		payload.TargetDevice, payload.KeyThumbprint, now)
	if err != nil || verified.EngineConfigB64 != encoded || verified.ContentHash != hash {
		t.Fatal("signed assignment lost the exact probe configuration", err)
	}
}

func TestPreparedAndSignedXHTTPCarriersWithoutUDPProbe(t *testing.T) {
	const stream = `{"tag":"stream","type":"vless","server":"stream.example.invalid","server_port":443,
        "uuid":"00000000-0000-0000-0000-000000000003","detour":"entry",
        "tls":{"enabled":true,"server_name":"stream.example.invalid","alpn":["h2","h3"]},
        "transport":{"type":"xhttp","mode":"stream-up"}}`
	const socks = `{"tag":"relay","type":"socks","version":"5","server":"relay.example.invalid","server_port":1080}`
	const mixed = `{"tag":"mixed","type":"selector","default":"relay","outbounds":["relay","entry"]}`
	const download = `"download":{"server":"down.example.invalid","server_port":443,"tls":{"enabled":true,"alpn":"h3"}}`
	h3 := strings.Replace(stream, `["h2","h3"]`, `["h3","h2"]`, 1)
	split := strings.Replace(stream, `"mode":"stream-up"`, `"mode":"stream-up",`+download, 1)
	for _, tc := range []struct {
		name, exit string
		allowed    bool
	}{
		{"h2-first-over-http", stream, true},
		{"h3-first-over-http", h3, false},
		{"h3-string-over-http", strings.Replace(h3, `["h3","h2"]`, `"h3"`, 1), false},
		{"h3-over-socks5", strings.Replace(h3, `"entry"`, `"relay"`, 1), true},
		{"h3-over-mixed-selector", strings.Replace(h3, `"entry"`, `"mixed"`, 1) + "," + mixed, false},
		{"h3-without-detour", strings.Replace(h3, `"detour":"entry",`, "", 1), true},
		{"download-inherits-http", split, false},
		{"download-over-socks5", strings.Replace(split, `"download":{`, `"download":{"detour":"relay",`, 1), true},
		{"invalid-second-alpn", strings.Replace(stream, `["h2","h3"]`, `["h2",null]`, 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nodes := socks + "," + tc.exit
			t.Run("standalone", func(t *testing.T) {
				engine := []byte(`{"outbounds":[{"tag":"entry","type":"http","server":"entry.example.invalid","server_port":8080},` +
					nodes + `],"route":{"final":"stream"}}`)
				checkPreparedAndSignedUDPProbe(t, engine, tc.allowed)
			})
			t.Run("absent", func(t *testing.T) {
				checkPreparedAndSignedUDPProbe(t, issuedUDPProbeEngine(t, "", nodes, "exit", "stream"), tc.allowed)
			})
			t.Run("disabled", func(t *testing.T) {
				checkPreparedAndSignedUDPProbe(t, issuedUDPProbeEngine(t, `"udp_url":""`, nodes, "exit", "stream"), tc.allowed)
			})
		})
	}
}

func TestPreparedAndSignedExplicitTCPProbeWithoutURLTest(t *testing.T) {
	const relay = `{"tag":"relay","type":"socks","version":"5","server":"relay.example.invalid","server_port":1080,"network":"udp"}`
	const pool = relay + `,
        {"tag":"local","type":"direct"},
        {"tag":"alias","type":"direct","detour":"relay"},
        {"tag":"mixed","type":"selector","default":"local","outbounds":["local","alias"]}`
	for _, tc := range []struct {
		name, nodes, outbound string
		required, allowed     bool
	}{
		{"udp-only", relay, "relay", true, false},
		{"optional-udp-only", relay, "relay", false, false},
		{"tcp-only", strings.Replace(relay, `"udp"`, `"tcp"`, 1), "relay", true, true},
		{"default-network", strings.Replace(relay, `,"network":"udp"`, "", 1), "relay", true, true},
		{"nested-udp-only", pool, "mixed", true, false},
		{"unrelated-udp-only", pool, "local", true, true},
		{"udp-only-missing-prefix", strings.Replace(relay, `"network"`, `"detour":"missing","network"`, 1), "relay", true, false},
		{"udp-only-before-duplicate", relay + `,{"tag":"relay","type":"direct"}`, "relay", true, false},
		{"udp-only-after-duplicate", `{"tag":"relay","type":"direct"},` + relay, "relay", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := fmt.Sprintf(`{"outbounds":[%s],"route":{"final":%q},
                "route_checks":[{"outbound":%q,"required":%t,"checks":[{"method":"tcp","target":"probe.example.invalid:443"}]}]}`,
				tc.nodes, tc.outbound, tc.outbound, tc.required)
			checkPreparedAndSignedUDPProbe(t, []byte(raw), tc.allowed)
		})
	}
}

func TestPreparedAndSignedURLTestMemberBounds(t *testing.T) {
	// A static assignment can predate the graph compiler's 16-member
	// limit. Count the group itself against the device's 64-node budget.
	engine := func(count int, fields, checks, lastNetwork string) []byte {
		members := make([]string, count)
		nodes := make([]string, count)
		for i := range count {
			members[i] = fmt.Sprintf(`"exit%d"`, i)
			network := ""
			if i == count-1 {
				network = lastNetwork
			}
			nodes[i] = fmt.Sprintf(`{"tag":%s,"type":"vless","server":"exit%d.example.invalid","server_port":443,"uuid":"00000000-0000-0000-0000-000000000001"%s}`, members[i], i, network)
		}
		group := `{"tag":"auto","type":"urltest","url":"https://health.example.invalid/check","outbounds":[` + strings.Join(members, ",") + `]` + fields + `}`
		return []byte(`{"outbounds":[` + strings.Join(nodes, ",") + `,` + group + `],"route":{"final":"auto"}` + checks + `}`)
	}
	const dns = `,"udp_url":"udp://192.0.2.53:53"`
	const checks = `,"route_checks":[{"outbound":"auto","required":true,"checks":[{"method":"tcp","target":"probe.example.invalid:443"}]}]`
	for _, tc := range []struct {
		name                        string
		count                       int
		fields, checks, lastNetwork string
		allowed                     bool
	}{
		{"static", 17, "", "", "", true},
		{"disabled-dns", 17, `,"udp_url":""`, "", "", true},
		{"full-graph", 63, "", "", "", true},
		{"last-exit-udp-only", 63, "", "", `,"network":"udp"`, false},
		{"graph-overflow", 64, "", "", "", false},
		{"dns-limit", 16, dns, "", "", true},
		{"dns-overflow", 17, dns, "", "", false},
		{"plan-limit", 16, "", checks, "", true},
		{"plan-overflow", 17, "", checks, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkPreparedAndSignedUDPProbe(t, engine(tc.count, tc.fields, tc.checks, tc.lastNetwork), tc.allowed)
		})
	}
	for _, count := range []int{16, 17} {
		t.Run(fmt.Sprintf("nested-selector-%d", count), func(t *testing.T) {
			// Only the URLTest itself may exceed the static selector limit.
			raw := bytes.Replace(engine(count, "", "", ""), []byte(`"outbounds":["exit0"`),
				[]byte(`"outbounds":["pool"]},{"tag":"pool","type":"selector","outbounds":["exit0"`), 1)
			checkPreparedAndSignedUDPProbe(t, raw, count == 16)
		})
	}
}

func TestPreparedAndSignedURLTestUDPRequiresUsableExit(t *testing.T) {
	const probe = `"udp_url":"udp://[2001:db8::53]:53?name=probe.example.invalid."`
	const tcp = `{"tag":"tcp","type":"vless","server":"stream.example.invalid","server_port":443,"network":"tcp","uuid":"00000000-0000-0000-0000-000000000002"}`
	const legacy = `{"tag":"legacy","type":"socks","version":"4a","server":"legacy.example.invalid","server_port":1080}`
	const socksUDP = `{"tag":"relay","type":"socks","version":"5","server":"relay.example.invalid","server_port":1080,"network":"udp"}`
	const mixed = socksUDP + `,
        {"tag":"alias","type":"direct","detour":"relay"},
        {"tag":"mixed","type":"selector","default":"exit","outbounds":["exit","alias"]}`
	const alias = `{"tag":"alias","type":"direct","detour":"exit"}`
	const xhttpPool = `{"tag":"stream","type":"vless","server":"stream.example.invalid","server_port":443,
        "uuid":"00000000-0000-0000-0000-000000000003","detour":"entry",
        "tls":{"enabled":true,"server_name":"stream.example.invalid","alpn":["h2","h3"]},
        "transport":{"type":"xhttp","path":"/","mode":"auto"}},
        {"tag":"pool","type":"selector","default":"exit","outbounds":["exit","stream"]}`
	const download = `{"server":"download.example.invalid","server_port":443,"detour":"entry","tls":{"enabled":true,"alpn":["h2"]}}`
	h3 := strings.Replace(download, `"h2"`, `"h3"`, 1)
	split := func(mode, leg string) string {
		return strings.Replace(xhttpPool, `"mode":"auto"`, `"mode":`+mode+`,"download":`+leg, 1)
	}
	for _, tc := range []struct {
		name, fields, extra string
		members             []string
		allowed             bool
	}{
		{"absent", "", tcp, []string{"entry", "tcp"}, true},
		{"disabled", `"udp_url":""`, tcp, []string{"entry", "tcp"}, true},
		// The autonomous HTTP probe always visits every URLTest member.
		{"socks-udp-only", "", socksUDP, []string{"exit", "relay"}, false},
		{"socks-udp-only-disabled", `"udp_url":""`, socksUDP, []string{"exit", "relay"}, false},
		{"socks-udp-only-nested", "", mixed, []string{"mixed"}, false},
		{"socks-udp-only-unrelated", "", mixed, []string{"exit"}, true},
		{"socks-tcp-only", "", strings.Replace(socksUDP, `"udp"`, `"tcp"`, 1), []string{"exit", "relay"}, true},
		{"socks-default-disabled", `"udp_url":""`, strings.Replace(socksUDP, `,"network":"udp"`, "", 1), []string{"exit", "relay"}, true},
		{"tcp-only", probe, tcp, []string{"entry", "tcp"}, false},
		{"http-to-vless", probe, tcp, []string{"entry", "tcp", "exit"}, true},
		{"missing-tcp", probe, strings.Replace(tcp, `"network":"tcp"`, `"network":"udp"`, 1), []string{"tcp", "exit"}, false},
		{"network-alias", probe, strings.Replace(tcp, `"network":"tcp"`, `"network":"tcp","Network":"tcp"`, 1), []string{"tcp", "exit"}, false},
		{"members-alias", probe + `,"Outbounds":["exit"]`, "", []string{"exit"}, false},
		{"alias-to-vless", probe, alias, []string{"alias"}, true},
		{"alias-to-http", probe, `{"tag":"alias","type":"direct","detour":"entry"}`, []string{"exit", "alias"}, false},
		{"xhttp-h2-over-http", probe, xhttpPool, []string{"pool"}, true},
		{"xhttp-string-alpn", probe, strings.Replace(xhttpPool, `["h2","h3"]`, `"h2"`, 1), []string{"pool"}, true},
		{"xhttp-empty-alpn", probe, strings.Replace(xhttpPool, `["h2","h3"]`, `[]`, 1), []string{"pool"}, true},
		{"xhttp-null-alpn", probe, strings.Replace(xhttpPool, `["h2","h3"]`, `null`, 1), []string{"pool"}, false},
		{"xhttp-null-alpn-item", probe, strings.Replace(xhttpPool, `"h3"`, `null`, 1), []string{"pool"}, false},
		{"xhttp-h3-over-http", probe, strings.Replace(xhttpPool, `"h2","h3"`, `"h3","h2"`, 1), []string{"pool"}, false},
		// Change only ALPN, then only the download detour. Both controls
		// must work so the failure isolates HTTP CONNECT's lack of UDP.
		{"xhttp-h2-download-over-http", probe, split(`"auto"`, download), []string{"pool"}, true},
		{"xhttp-null-download-alpn", probe, split(`"auto"`, strings.Replace(download, `["h2"]`, `null`, 1)), []string{"pool"}, false},
		{"xhttp-null-download-item", probe, split(`"auto"`, strings.Replace(download, `["h2"]`, `["h2",null]`, 1)), []string{"pool"}, false},
		{"xhttp-h3-download-over-http", probe, split(`"auto"`, h3), []string{"pool"}, false},
		{"xhttp-h3-download-over-direct", probe, split(`"auto"`, strings.Replace(h3, `"entry"`, `"local"`, 1)), []string{"pool"}, true},
		{"stream-up-with-download", probe, split(`"stream-up"`, download), []string{"pool"}, true},
		{"stream-one-with-download", probe, split(`"stream-one"`, download), []string{"pool"}, false},
		{"stream-one-trimmed", probe, split(`"\u0085stream-one\u00a0"`, download), []string{"pool"}, false},
		{"stream-one-null-download", probe, split(`"stream-one"`, `null`), []string{"pool"}, true},
		{"invalid-upload-mode", probe, split(`null`, download), []string{"pool"}, false},
		{"empty-download", probe, split(`"stream-up"`, `{}`), []string{"pool"}, false},
		{"download-without-host", probe, split(`"stream-up"`, `{"server_port":443}`), []string{"pool"}, false},
		{"download-without-port", probe, split(`"stream-up"`, `{"server":"download.example.invalid"}`), []string{"pool"}, false},
		{"download-port-type", probe, split(`"stream-up"`, `{"server":"download.example.invalid","server_port":"443"}`), []string{"pool"}, false},
		{"download-port-overflow", probe, split(`"stream-up"`, `{"server":"download.example.invalid","server_port":65536}`), []string{"pool"}, false},
		{"download-mode", probe, split(`"stream-up"`, `{"server":"download.example.invalid","server_port":65535,"mode":"stream-one"}`), []string{"pool"}, true},
		{"download-mode-alias", probe, split(`"stream-up"`, `{"server":"download.example.invalid","server_port":65535,"Mode":"stream-one"}`), []string{"pool"}, false},
		{"download-mode-type", probe, split(`"stream-up"`, `{"server":"download.example.invalid","server_port":65535,"mode":false}`), []string{"pool"}, false},
		{"socks5-over-http", probe, `{"tag":"socks","type":"socks","version":"5","server":"relay.example.invalid","server_port":1080,"detour":"entry"}`, []string{"exit", "socks"}, false},
		{"socks4a-advertises-udp", probe, legacy, []string{"exit", "legacy"}, false},
		{"socks4a-tcp-only", probe, strings.Replace(legacy, `"version"`, `"network":"tcp","version"`, 1), []string{"exit", "legacy"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkPreparedAndSignedUDPProbe(t, issuedUDPProbeEngine(t, tc.fields, tc.extra, tc.members...), tc.allowed)
		})
	}
	// Count the longer XHTTP branch plus VLESS. The URLTest and selector
	// do not add proxy hops, and a short default cannot hide a fifth hop.
	const prefixes = `{"tag":"up2","type":"http","server":"up2.example.invalid","server_port":8080,"detour":"entry"},
		{"tag":"up3","type":"http","server":"up3.example.invalid","server_port":8080,"detour":"up2"},
		{"tag":"up4","type":"http","server":"up4.example.invalid","server_port":8080,"detour":"up3"},
		{"tag":"down1","type":"http","server":"down1.example.invalid","server_port":8080},
		{"tag":"down2","type":"http","server":"down2.example.invalid","server_port":8080,"detour":"down1"},
		{"tag":"down3","type":"http","server":"down3.example.invalid","server_port":8080,"detour":"down2"},
		{"tag":"down4","type":"http","server":"down4.example.invalid","server_port":8080,"detour":"down3"}`
	for _, tc := range []struct {
		name, upload, receive string
		allowed               bool
	}{
		{"four-parallel-hops", "up3", "down3", true},
		{"fifth-upload-hop", "up4", "down3", false},
		{"fifth-download-hop", "up3", "down4", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			leg := strings.Replace(download, `"entry"`, `"`+tc.receive+`"`, 1)
			nodes := strings.Replace(split(`"stream-up"`, leg), `"entry"`, `"`+tc.upload+`"`, 1)
			checkPreparedAndSignedUDPProbe(t, issuedUDPProbeEngine(t, probe, nodes+","+prefixes, "pool"), tc.allowed)
		})
	}
	for _, kind := range []string{"selector", "urltest"} {
		t.Run(kind, func(t *testing.T) {
			pool := `{"tag":"pool","type":"` + kind + `","outbounds":["entry","exit"]`
			if kind == "selector" {
				pool += `,"default":"exit"`
			}
			pool += `}`
			// An eligible default can change. A separate guaranteed UDP
			// candidate suffices when the other possible choice is skipped.
			checkPreparedAndSignedUDPProbe(t, issuedUDPProbeEngine(t, probe, pool, "pool"), false)
			checkPreparedAndSignedUDPProbe(t, issuedUDPProbeEngine(t, probe, pool, "pool", "local"), true)
			both := alias + "," + strings.Replace(pool, `"entry"`, `"alias"`, 1)
			checkPreparedAndSignedUDPProbe(t, issuedUDPProbeEngine(t, probe, both, "pool"), true)
		})
	}
}

func TestPreparedAndSignedURLTestUDPValidatesLiteralAndQuestion(t *testing.T) {
	label := strings.Repeat("a", 63)
	maxName := strings.Repeat(label+".", 3) + strings.Repeat("b", 61)
	for _, tc := range []struct {
		name, target string
		allowed      bool
	}{
		{"default-port", "udp://192.0.2.53", true},
		{"min-port", "udp://192.0.2.53:1/", true},
		{"max-port", "udp://[::1]:65535", true},
		{"mapped", "udp://[::ffff:192.0.2.53]/?name=probe.example.invalid.", true},
		{"single-label", "udp://[2001:db8::53]?name=probe", true},
		{"max-name", "udp://192.0.2.53?name=" + maxName, true},
		{"encoded-dot", "udp://192.0.2.53?name=test%2Einvalid", true},
		{"wrong-scheme", "tcp://192.0.2.53", false},
		{"uppercase-scheme", "UDP://192.0.2.53", false},
		{"hostname", "udp://resolver.example.invalid", false},
		{"missing-authority", "udp:///192.0.2.53", false},
		{"userinfo", "udp://user@192.0.2.53", false},
		{"fragment", "udp://192.0.2.53/#", false},
		{"path", "udp://192.0.2.53/dns", false},
		{"empty-port", "udp://[::1]:", false},
		{"zero-port", "udp://192.0.2.53:0", false},
		{"large-port", "udp://[::1]:65536", false},
		{"zero-padded-ipv4", "udp://192.0.2.053", false},
		{"bracketed-ipv4", "udp://[192.0.2.53]", false},
		{"unbracketed-ipv6", "udp://2001:db8::1", false},
		{"zone", "udp://[fe80::1%25test]", false},
		{"any-v4", "udp://0.0.0.0", false},
		{"any-v6", "udp://[::]", false},
		{"multicast-v4", "udp://224.0.0.1", false},
		{"multicast-v6", "udp://[ff02::1]", false},
		{"empty-name", "udp://192.0.2.53?name=", false},
		{"empty-query", "udp://192.0.2.53?", false},
		{"long-name", "udp://192.0.2.53?name=" + maxName + ".", false},
		{"long-label", "udp://192.0.2.53?name=" + label + "x.invalid", false},
		{"empty-label", "udp://192.0.2.53?name=test..invalid", false},
		{"leading-dot", "udp://192.0.2.53?name=.invalid", false},
		{"multiple-names", "udp://192.0.2.53?name=one&name=two", false},
		{"unknown-key", "udp://192.0.2.53?other=two", false},
		{"encoded-slash", "udp://192.0.2.53?name=test%2Finvalid", false},
		{"encoded-nul", "udp://192.0.2.53?name=test%00invalid", false},
		{"invalid-escape", "udp://192.0.2.53?name=test%ZZ", false},
		{"literal-plus", "udp://192.0.2.53?name=test+invalid", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fields := `"udp_url":"` + tc.target + `"`
			checkPreparedAndSignedUDPProbe(t, issuedUDPProbeEngine(t, fields, "", "local"), tc.allowed)
		})
	}
	for name, fields := range map[string]string{
		"number":    `"udp_url":53`,
		"null":      `"udp_url":null`,
		"case":      `"UDP_URL":"udp://192.0.2.53"`,
		"ambiguous": `"udp_url":"udp://192.0.2.53","Udp_Url":""`,
		"duplicate": `"udp_url":"udp://192.0.2.53","udp_url":""`,
	} {
		t.Run(name, func(t *testing.T) {
			checkPreparedAndSignedUDPProbe(t, issuedUDPProbeEngine(t, fields, "", "local"), false)
		})
	}
}

func TestIssuedURLTestUDPRequiresIPv6OnEveryScheduledBranch(t *testing.T) {
	// Isolate the transport decision from provisioning a managed overlay.
	const mesh = `{"type":"netbird","tag":"mesh"}`
	for _, branch := range []string{"mesh", "selector", "urltest"} {
		t.Run(branch, func(t *testing.T) {
			nodes := mesh
			if branch != "mesh" {
				nodes += `,{"type":"` + branch + `","tag":"` + branch + `","outbounds":["local","mesh"]}`
			}
			for _, tc := range []struct {
				target  string
				allowed bool
			}{
				{"udp://192.0.2.53", true},
				{"udp://[2001:db8::53]", false},
				{"udp://[::ffff:192.0.2.53]", false},
			} {
				raw := issuedUDPProbeEngine(t, `"udp_url":"`+tc.target+`"`, nodes, branch, "exit")
				if (configuration.ValidateIssuedCheckPlans(raw) == nil) != tc.allowed {
					t.Error("IPv4-only member did not constrain the DNS server family")
				}
			}
		})
	}
}
