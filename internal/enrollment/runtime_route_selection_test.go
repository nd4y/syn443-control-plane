package enrollment

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/policy"
)

func TestRuntimeRouteObservationV2ClosedShapeAndTimeBounds(t *testing.T) {
	const sample = 1_800_000_000_000
	base := RuntimeObservation{Version: 2, Sequence: 1, Build: 74, Phase: "online", PolicyRevision: 1,
		EngineKnown: true, EngineActive: true, Network: "wifi", SampledAtMs: sample,
		SelectedRoute: &RuntimeRouteSelection{SelectorIndex: 0, MemberIndex: 255, ObservedAtMs: sample - 60_000}}
	encoded, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeRuntimeObservation(encoded)
	if err != nil || got.SelectedRoute == nil || *got.SelectedRoute != *base.SelectedRoute {
		t.Fatal("the valid closed v2 report or its boundary was rejected", err)
	}
	for _, tc := range []struct{ key, replacement string }{
		{`"version":2`, `"version":1`},
		{`"version":2`, `"version":3`},
		{`"phase":"online"`, `"phase":"recovering"`},
		{`"engineActive":true`, `"engineActive":false`},
		{`"selectorIndex":0,`, ``},
		{`"selectorIndex":0`, `"selectorIndex":null`},
		{`"selectorIndex":0`, `"selectorIndex":0,"selectorIndex":0`},
		{`"selectorIndex":0`, `"SelectorIndex":0`},
		{`"selectorIndex":0`, `"selectorIndex":-1`},
		{`"memberIndex":255`, `"memberIndex":256`},
		{`"memberIndex":255`, `"memberIndex":0`},
		{`"memberIndex":255`, `"memberIndex":255.0`},
		{`"memberIndex":255`, `"memberIndex":255,"proxy":"synthetic-excess"`},
		{`"observedAtMs":1799999940000`, `"observedAtMs":1799999939999`},
		{`"observedAtMs":1799999940000`, `"observedAtMs":1800000000001`},
	} {
		bad := strings.Replace(string(encoded), tc.key, tc.replacement, 1)
		if bad == string(encoded) {
			t.Fatal("test edit did not apply")
		}
		if _, err := DecodeRuntimeObservation([]byte(bad)); err == nil {
			t.Fatal("invalid route selection shape or time was admitted", tc.key, tc.replacement)
		}
	}
}

func TestRuntimeRouteSelectionRequiresUniqueIssuedProjectionSlots(t *testing.T) {
	selector := RuntimeRouteSelection{SelectorIndex: 1, MemberIndex: 0}
	const member = `{"tag":"member","type":"vless"}`
	const group = `{"tag":"selector","type":"selector","outbounds":["member"]}`
	projection := func(nodes string) []byte {
		return []byte(`{"revision":1,"outbounds":[` + nodes + `]}`)
	}
	if !selector.inIssuedSettings(projection(member+","+group), 1) {
		t.Fatal("declared current selector member was not accepted")
	}
	for _, nodes := range []string{
		member + "," + group + "," + member,
		member + "," + group + "," + group,
		member + "," + group + strings.Repeat(`,{"tag":"synthetic-unused","type":"socks"}`, 255),
		member + "," + strings.Replace(group, `["member"]`, `["other"]`, 1),
		member + "," + strings.Replace(group, `"type":"selector"`, `"type":"urltest"`, 1),
	} {
		if selector.inIssuedSettings(projection(nodes), 1) {
			t.Fatal("ambiguous, unissued or incompatible selection was admitted")
		}
	}
}

func TestRuntimeRouteSelectionInteropFixture(t *testing.T) {
	const engine = `{"outbounds":[{"type":"unprojected_fixture","tag":"fixture_unprojected"},{"type":"http","tag":"fixture_member","server":"one.example.invalid","server_port":443},{"type":"http","tag":"fixture_other","server":"two.example.invalid","server_port":443},{"type":"selector","tag":"fixture_selector","outbounds":["fixture_member","fixture_other"],"default":"fixture_other"}],"route":{"final":"fixture_selector"}}`
	const selectorTag, memberTag = "fixture_selector", "fixture_member"
	const now = 1_800_000_000_000
	payload := policy.Payload{Operation: "configure", Revision: 1, EngineConfigB64: base64.RawURLEncoding.EncodeToString([]byte(engine))}
	issued := payload.ConsoleSettings()
	if issued == nil {
		t.Fatal("the fixture has no credential-free projection")
	}
	selected := RuntimeRouteSelection{SelectorIndex: -1, MemberIndex: -1, ObservedAtMs: now - 1_000}
	for i, node := range issued.Outbounds {
		switch node.Tag {
		case selectorTag:
			selected.SelectorIndex = i
		case memberTag:
			selected.MemberIndex = i
		}
	}
	if selected.SelectorIndex != 2 || selected.MemberIndex != 0 {
		t.Fatal("the fixture no longer exercises projection reindexing")
	}
	issuedRaw, err := json.Marshal(issued)
	if err != nil || !selected.inIssuedSettings(issuedRaw, payload.Revision) {
		t.Fatal("the generated tuple is not in the issued projection", err)
	}
	report := RuntimeObservation{Version: 2, Sequence: 1, Build: 74, Phase: "online", PolicyRevision: payload.Revision,
		EngineKnown: true, EngineActive: true, Network: "wifi", SampledAtMs: now, SelectedRoute: &selected}
	reportRaw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeRuntimeObservation(reportRaw); err != nil {
		t.Fatal("the generated v2 observation did not pass the real decoder", err)
	}
	output := os.Getenv("SYN443_RUNTIME_SELECTOR_INTEROP_OUTPUT")
	input := os.Getenv("SYN443_RUNTIME_SELECTOR_INTEROP_VALIDATE")
	if output == "" && input == "" {
		return
	}
	if os.Getenv("GITHUB_ACTIONS") != "true" || (output != "" && input != "") ||
		(output != "" && !filepath.IsAbs(output)) || (input != "" && !filepath.IsAbs(input)) {
		t.Fatal("one explicit synthetic Actions interop path is required")
	}
	if input != "" {
		info, err := os.Lstat(input)
		if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > maxRuntimeObservationBody {
			t.Fatal("the Kotlin observation is missing or unbounded", err)
		}
		raw, err := os.ReadFile(input)
		if err != nil {
			t.Fatal(err)
		}
		received, err := DecodeRuntimeObservation(raw)
		if err != nil || !reflect.DeepEqual(received, report) {
			t.Fatal("Kotlin does not emit the exact supported Go observation", err)
		}
		var compact bytes.Buffer
		if err := json.Compact(&compact, raw); err != nil {
			t.Fatal(err)
		}
		const selector = `"selectorIndex":2`
		for _, suffix := range []string{`,"selectorIndex":2`, `,"SelectorIndex":2`} {
			body := strings.Replace(compact.String(), selector, selector+suffix, 1)
			if body == compact.String() {
				t.Fatal("the interop negative fixture did not change")
			}
			if _, err := DecodeRuntimeObservation([]byte(body)); err == nil {
				t.Fatal("Go accepted a duplicate or aliased Kotlin selection")
			}
		}
		return
	}
	vector := struct {
		SchemaVersion int             `json:"schemaVersion"`
		EngineHex     string          `json:"engineHex"`
		SelectorTag   string          `json:"selectorTag"`
		MemberTag     string          `json:"memberTag"`
		Report        json.RawMessage `json:"report"`
	}{1, hex.EncodeToString([]byte(engine)), selectorTag, memberTag, reportRaw}
	raw, err := json.Marshal(vector)
	if err != nil || len(raw)+1 > 64*1024 {
		t.Fatal("the interop fixture is invalid or oversized", err)
	}
	file, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, writeErr := file.Write(append(raw, '\n'))
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		t.Fatal("could not save the interop fixture", writeErr, closeErr)
	}
}
