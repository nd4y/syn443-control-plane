package policy

import (
	"strings"
	"testing"
)

func TestCellularDetectionGrantRequiresIndependentPublicTLSChecks(t *testing.T) {
	const control = `{"address":"8.8.8.8","hostname":"control.example.invalid","port":443,"path":"/probe"}`
	const first = `{"address":"1.1.1.1","hostname":"one.example.invalid","port":443,"path":"/probe"}`
	const second = `{"address":"9.9.9.9","hostname":"two.example.invalid","port":443,"path":"/probe","spkiSha256":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`
	const valid = `{"control":` + control + `,"comparisons":[` + first + `,` + second + `]}`
	if !ValidCellularDetectionJSON([]byte(valid)) {
		t.Fatal("valid detector grant denied")
	}
	for name, raw := range map[string]string{
		"embedded line feed":       strings.Replace(valid, "AAAAAAAA", `AAAA\nAAAA`, 1),
		"embedded carriage return": strings.Replace(valid, "AAAAAAAA", `AAAA\rAAAA`, 1),
		"loopback address":         strings.Replace(valid, "8.8.8.8", "127.0.0.1", 1),
		"mapped address":           strings.Replace(valid, "8.8.8.8", "::ffff:8.8.8.8", 1),
		"documentation address":    strings.Replace(valid, "8.8.8.8", "192.0.2.1", 1),
		"missing comparison":       strings.Replace(valid, first+",", "", 1),
		"reused address":           strings.Replace(valid, "1.1.1.1", "8.8.8.8", 1),
		"reused TLS name":          strings.Replace(valid, "one.example.invalid", "control.example.invalid", 1),
		"invalid TLS name":         strings.Replace(valid, "control.example.invalid", "8.8.8.8", 1),
		"query":                    strings.Replace(valid, "/probe", "/probe?x=y", 1),
		"redirect-like path":       strings.Replace(valid, "/probe", "//other.example.invalid", 1),
		"traversal":                strings.Replace(valid, "/probe", "/a/../probe", 1),
		"null pin":                 strings.Replace(valid, `"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"`, "null", 1),
		"duplicate field":          strings.Replace(valid, `"port":443`, `"port":443,"port":444`, 1),
		"extra field":              strings.Replace(valid, `"port":443`, `"port":443,"redirect":true`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if ValidCellularDetectionJSON([]byte(raw)) {
				t.Fatal("invalid detector grant accepted")
			}
		})
	}
}
