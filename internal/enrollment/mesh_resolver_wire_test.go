package enrollment

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestPreparedStaticMeshDNSResolverWire(t *testing.T) {
	// All documents contain the same peer, selectors and named destination.
	// The mixed selector starts on the private branch, but can change later.
	const nodes = preparedMeshNode + `,
        {"type":"direct","tag":"direct"},
        {"type":"selector","tag":"alias","outbounds":["mesh"],"default":"mesh"},
        {"type":"selector","tag":"mixed","outbounds":["alias","direct"],"default":"alias"}`
	const zone = `{"action":"route","domain_suffix":["home.example.invalid"],"server":"resolver"}`
	const privateZone = `{"action":"route","domain_suffix":["home.example.invalid"],"server":"private"}`

	for _, transport := range []struct {
		name           string
		port           int
		encrypted, web bool
	}{
		{"udp", 53, false, false},
		{"tcp", 53, false, false},
		{"tls", 853, true, false},
		{"https", 443, true, true},
		{"quic", 853, true, false},
		{"h3", 443, true, true},
	} {
		cases := []string{"alias", "final", "mixed", "ipv6", "bootstrap", "physical_ipv6"}
		if transport.encrypted {
			cases = append(cases, "insecure", "disabled", "certificate", "certificate_path", "disable_sni", "missing_tls")
		} else {
			cases = append(cases, "unexpected_tls")
		}
		if transport.web {
			cases = append(cases, "missing_path", "query_path")
		}
		for _, name := range cases {
			t.Run(transport.name+"_"+name, func(t *testing.T) {
				// A TLS name authenticates a numeric endpoint. It must not
				// introduce a separate lookup through the system resolver.
				resolver := map[string]any{
					"tag": "resolver", "type": transport.name,
					"server": "192.0.2.53", "server_port": transport.port, "detour": "alias",
				}
				secure := map[string]any{"enabled": true, "server_name": "wire.example.invalid"}
				if transport.encrypted {
					resolver["tls"] = secure
				}
				if transport.web {
					resolver["path"] = "/dns-query"
				}

				rules, final := zone, "syn443_dns_system"
				allow := false
				switch name {
				case "alias":
					allow = true
				case "final":
					rules, final = "", "resolver"
					allow = true
				case "mixed":
					resolver["detour"] = "mixed"
				case "ipv6", "physical_ipv6":
					// Keep the private name on native SDK DNS in both cases.
					// Only the IPv4-only detour differs between the two.
					rules, final = privateZone, "resolver"
					resolver["server"] = "2001:db8::53"
					if name == "physical_ipv6" {
						delete(resolver, "detour")
						allow = true
					}
				case "bootstrap":
					resolver["domain_resolver"] = "syn443_dns_system"
				case "insecure", "disable_sni":
					secure[name] = true
				case "disabled":
					secure["enabled"] = false
				case "certificate":
					secure["certificate"] = []string{"fixture-root"}
				case "certificate_path":
					secure["certificate_path"] = "/fixture/root.pem"
				case "missing_tls":
					delete(resolver, "tls")
				case "unexpected_tls":
					resolver["tls"] = secure
				case "missing_path":
					delete(resolver, "path")
				case "query_path":
					resolver["path"] = "/dns-query?dns=unexpected"
				default:
					t.Fatal("unknown resolver fixture")
				}

				encoded, err := json.Marshal(resolver)
				if err != nil {
					t.Fatal("cannot encode static resolver fixture")
				}
				// Deliberately keep whitespace and the original key order.
				// checkPreparedStaticMeshDNS checks the exact encoded payload
				// on acceptance and an untouched candidate on rejection.
				raw := []byte(`{"outbounds":[` + nodes + `],
                    "route":{"rules":[{"action":"route","domain":["files.home.example.invalid"],"outbound":"mesh"}],"final":"direct"},
                    "dns":{"strategy":"prefer_ipv4","servers":[
                        {"type":"local","tag":"syn443_dns_system"},
                        {"type":"netbird","tag":"private","outbound":"mesh"},
                        ` + string(encoded) + `],
                        "rules":[` + rules + `],"final":"` + final + `"}}`)
				original := bytes.Clone(raw)
				checkPreparedStaticMeshDNS(t, raw, allow)
				if !bytes.Equal(raw, original) {
					t.Fatal("mesh DNS issuance modified the prepared bytes")
				}
			})
		}
	}
}
