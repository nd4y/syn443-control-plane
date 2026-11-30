package enrollment

import (
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestDiagnosticCounterBodyIsClosedAndBounded(t *testing.T) {
	window := identity.Hash([]byte("synthetic diagnostic window"))
	valid := `{"windowId":"` + window + `","counters":{"lifecycle":4096,"recovery":0,"network":0,"dns":0,"transport":0,"engine":0,"engine_failure":0}}`
	id, counters, err := decodeDiagnosticResult([]byte(valid))
	if err != nil || id != window || counters != [7]int{4096} {
		t.Fatal("maximum valid count did not decode", err)
	}
	for name, body := range map[string]string{
		"unknown top-level": strings.Replace(valid, `"counters"`, `"trace":"other","counters"`, 1),
		"duplicate root":    strings.Replace(valid, `"counters"`, `"windowId":"`+window+`","counters"`, 1),
		"unknown counter":   strings.Replace(valid, `"network"`, `"ip"`, 1),
		"null counter":      strings.Replace(valid, `"dns":0`, `"dns":null`, 1),
		"missing counter":   strings.Replace(valid, `,"dns":0`, "", 1),
		"duplicate counter": strings.Replace(valid, `"dns":0`, `"dns":0,"dns":0`, 1),
		"negative counter":  strings.Replace(valid, `"dns":0`, `"dns":-1`, 1),
		"float counter":     strings.Replace(valid, `"dns":0`, `"dns":0.0`, 1),
		"exponent counter":  strings.Replace(valid, `"dns":0`, `"dns":0e0`, 1),
		"overflowed total":  strings.Replace(valid, `"dns":0`, `"dns":1`, 1),
		"oversized counter": strings.Replace(valid, "4096", "4097", 1),
		"invalid window":    strings.Replace(valid, window, "example.invalid", 1),
		"oversized body":    valid + strings.Repeat(" ", maxDiagnosticResultBody),
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := decodeDiagnosticResult([]byte(body)); err != identity.ErrInvalid {
				t.Fatal("invalid counter body admitted", err)
			}
		})
	}
}
