package supportarchive

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func remoteManifestFixture(t *testing.T, content map[string][]byte) []byte {
	t.Helper()
	var doc manifestWire
	if err := json.Unmarshal(syntheticManifest(t, content), &doc); err != nil {
		t.Fatal(err)
	}
	complete := false
	doc.Complete = &complete
	for i := range doc.Components {
		row := &doc.Components[i]
		if row.State == "available" {
			row.Reason = "projection_only"
		} else if remoteMemberValidators[row.Name] == nil {
			row.Reason = "unsupported"
		}
	}
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func remoteArchiveFixture(t *testing.T, contents map[string][]byte, preview []byte) []byte {
	t.Helper()
	var entries []syntheticEntry
	for _, name := range names {
		if body, exists := contents[name]; exists {
			entries = append(entries, syntheticEntry{name, body, 0x800})
		}
	}
	return syntheticZIP(t, append(entries, syntheticEntry{manifestName, preview, 0x800})...)
}

func TestRemoteArchiveAcceptsAndroidProjectionSubset(t *testing.T) {
	content := map[string][]byte{
		"versions.json": []byte(`{"schemaVersion":1,"versionName":"0.9.131-wifi-recovery","versionCode":159,"sdk":35,"engineBuilds":{
		 "schemaVersion":1,"singBoxRevision":"` + strings.Repeat("a", 40) + `","netBirdRevision":"` + strings.Repeat("b", 40) + `"}}`),
		"capabilities.json": []byte(`{"schemaVersion":1,"collection":"offline_allowlist_projection","maxEvents":64,
		 "effectiveConfig":"ready_engine_projection","nativeStacks":"unsupported"}`),
		"health.json": []byte(`{"schemaVersion":1,"phase":"Online","reason":"required_https_ok","desiredOn":true,
		 "generation":9007199254740991,"engineActive":true,"physicalLink":{"transport":"WIFI","ipv4Default":true,"homeProof":"verified"},
		 "policy":{"activationGeneration":0},"routeHealth":{"running":true,"requiredReady":false,
		  "counts":{"reported":70,"inspected":64,"unknown":2,"states":{"working":62}}}}`),
		"overlay.json": []byte(`{"schemaVersion":1,"active":false,"mode":"vless","snapshotAgeMs":42,"sampled_at_ms":1234,
		 "peer_state":{"connection_unknown":false,"management_connected":true,"metadata_unknown":true},
		 "diagnostics":{"stale":true,"state":"partial","counts":{"reported":2,"inspected":2,"unknown":0,"states":{"no_reply":1,"reply":1}}}}`),
		"crashes.json": []byte(`{"schemaVersion":1,"state":"available","exits":[{"kind":"signal","at":1,"status":255},{"kind":"anr","at":3}]}`),
	}
	manifest := remoteManifestFixture(t, content)
	raw := remoteArchiveFixture(t, content, manifest)
	got, err := VerifyRemoteFrame(raw, hash(raw), manifest)
	if err != nil || got != (Frame{Bytes: len(raw), PresentComponents: 5}) {
		t.Fatal("Android projection subset or fixed withheld rows were rejected", err)
	}
	if original, err := VerifyFrame(raw, hash(raw), manifest); err != nil || original != got {
		t.Fatal("remote admission changed structural frame metadata", err)
	}
}

func TestRemoteArchiveAllowsAndroidOptionalAndEmptyObservations(t *testing.T) {
	for name, body := range map[string]string{
		"versions.json": `{"schemaVersion":1,"versionName":"1.2.3","versionCode":2147483647,"sdk":9999}`,
		"health.json":   `{"schemaVersion":1,"phase":"unknown","reason":"unknown","routeHealth":{}}`,
		"overlay.json": `{"schemaVersion":1,"active":false,"peer_state":{"connection_unknown":true,"metadata_unknown":true},
		 "diagnostics":{"state":"no_peers","counts":{"reported":0,"inspected":0,"unknown":0,"states":{}}}}`,
		"crashes.json": `{"schemaVersion":1,"state":"available","exits":[]}`,
	} {
		t.Run(name, func(t *testing.T) {
			content := map[string][]byte{name: []byte(body)}
			manifest := remoteManifestFixture(t, content)
			raw := remoteArchiveFixture(t, content, manifest)
			if got, err := VerifyRemoteFrame(raw, hash(raw), manifest); err != nil || got.PresentComponents != 1 || got.Complete {
				t.Fatal("a present partial Android observation was rejected", err)
			}
		})
	}
}

func TestRemoteArchiveRejectsUnvalidatedMembersAndManifestSubstitution(t *testing.T) {
	for _, name := range []string{"effective-config.json", "events.jsonl", "checks.json", "native-stacks.json"} {
		t.Run(name, func(t *testing.T) {
			content := map[string][]byte{name: []byte("{}")}
			manifest := remoteManifestFixture(t, content)
			raw := remoteArchiveFixture(t, content, manifest)
			if _, err := VerifyFrame(raw, hash(raw), manifest); err != nil {
				t.Fatal("fixture no longer proves separate structural acceptance", err)
			}
			if got, err := VerifyRemoteFrame(raw, hash(raw), manifest); err != ErrInvalid || got != (Frame{}) {
				t.Fatal("unvalidated member reached remote admission")
			}
		})
	}
	body := []byte(`{"schemaVersion":1,"phase":"Off","reason":"user_stop"}`)
	content := map[string][]byte{"health.json": body}
	valid := remoteManifestFixture(t, content)
	for name, manifest := range map[string][]byte{
		"not projected": bytes.Replace(valid, []byte(`"projection_only"`), []byte(`"none"`), 1),
		"wrong state":   bytes.Replace(valid, []byte(`"available"`), []byte(`"truncated"`), 1),
		"open key":      append([]byte(`{"annotation":"synthetic",`), valid[1:]...),
		"wrong case":    bytes.Replace(valid, []byte(`"schemaVersion"`), []byte(`"SchemaVersion"`), 1),
	} {
		t.Run(name, func(t *testing.T) {
			raw := remoteArchiveFixture(t, content, manifest)
			if got, err := VerifyRemoteFrame(raw, hash(raw), manifest); err != ErrInvalid || got != (Frame{}) {
				t.Fatal("substituted manifest passed remote admission")
			}
		})
	}
	var doc manifestWire
	if err := json.Unmarshal(valid, &doc); err != nil {
		t.Fatal(err)
	}
	doc.Components[0], doc.Components[1] = doc.Components[1], doc.Components[0]
	reordered, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	raw := remoteArchiveFixture(t, content, reordered)
	if _, err := VerifyFrame(raw, hash(raw), valid); err != nil {
		t.Fatal("structural typed preview comparison changed", err)
	}
	if _, err := VerifyRemoteFrame(raw, hash(raw), valid); err != ErrInvalid {
		t.Fatal("actual manifest bypassed ordered Android shape")
	}
	raw = remoteArchiveFixture(t, content, valid)
	if _, err := VerifyRemoteFrame(raw, hash(raw), reordered); err != ErrInvalid {
		t.Fatal("substituted preview bypassed ordered Android shape")
	}
	content["overlay.json"] = []byte(`{"schemaVersion":1,"active":false}`)
	valid = remoteManifestFixture(t, content)
	raw = syntheticZIP(t, syntheticEntry{"overlay.json", content["overlay.json"], 0x800},
		syntheticEntry{"health.json", body, 0x800}, syntheticEntry{manifestName, valid, 0x800})
	if _, err := VerifyFrame(raw, hash(raw), valid); err != nil {
		t.Fatal("structural member order changed", err)
	}
	if _, err := VerifyRemoteFrame(raw, hash(raw), valid); err != ErrInvalid {
		t.Fatal("substituted ZIP member order bypassed Android framing")
	}
}

func TestRemoteArchiveRejectsNonAndroidProjectionShapes(t *testing.T) {
	for _, tc := range []struct{ label, name, body string }{
		{"arbitrary version text", "versions.json", `{"schemaVersion":1,"versionName":"https://example.invalid","versionCode":1,"sdk":9}`},
		{"version exceeds int", "versions.json", `{"schemaVersion":1,"versionName":"1.2.3","versionCode":2147483648,"sdk":9}`},
		{"missing engine revision", "versions.json", `{"schemaVersion":1,"versionName":"1.2.3","versionCode":1,"sdk":9,"engineBuilds":{"schemaVersion":1}}`},
		{"engine nested unknown", "versions.json", `{"schemaVersion":1,"versionName":"1.2.3","versionCode":1,"sdk":9,
		 "engineBuilds":{"schemaVersion":1,"singBoxRevision":"` + strings.Repeat("a", 40) + `",
		 "netBirdRevision":"` + strings.Repeat("b", 40) + `","privateBuild":"synthetic"}}`},
		{"capabilities claimed", "capabilities.json", `{"schemaVersion":1,"collection":"offline_allowlist_projection","maxEvents":64,
		 "effectiveConfig":"ready_engine_projection","nativeStacks":"available"}`},
		{"camel case changed", "health.json", `{"schemaVersion":1,"Phase":"Online","reason":"required_https_ok"}`},
		{"free reason", "health.json", `{"schemaVersion":1,"phase":"Online","reason":"synthetic endpoint text"}`},
		{"null boolean", "health.json", `{"schemaVersion":1,"phase":"Off","reason":"user_stop","engineActive":null}`},
		{"float integer", "health.json", `{"schemaVersion":1,"phase":"Off","reason":"user_stop","generation":1.0}`},
		{"overflow integer", "health.json", `{"schemaVersion":1,"phase":"Off","reason":"user_stop","generation":9007199254740992}`},
		{"physical link when off", "health.json", `{"schemaVersion":1,"phase":"Off","reason":"user_stop","desiredOn":false,
		 "physicalLink":{"transport":"WIFI"}}`},
		{"home proof on cellular", "health.json", `{"schemaVersion":1,"phase":"Online","reason":"required_https_ok","desiredOn":true,
		 "physicalLink":{"transport":"CELLULAR","homeProof":"verified"}}`},
		{"route count mismatch", "health.json", `{"schemaVersion":1,"phase":"Online","reason":"required_https_ok",
		 "routeHealth":{"counts":{"reported":65,"inspected":64,"unknown":0,"states":{"working":63}}}}`},
		{"route state smuggling", "health.json", `{"schemaVersion":1,"phase":"Online","reason":"required_https_ok",
		 "routeHealth":{"counts":{"reported":1,"inspected":1,"unknown":0,"states":{"synthetic":1}}}}`},
		{"overlay no observation", "overlay.json", `{"schemaVersion":1}`},
		{"overlay contradictory connection", "overlay.json", `{"schemaVersion":1,"peer_state":{"connection_unknown":true,"management_connected":true}}`},
		{"overlay suppressed counts", "overlay.json", `{"schemaVersion":1,"diagnostics":{"metadata_unknown":true,"state":"unavailable",
		 "counts":{"reported":0,"inspected":0,"unknown":0,"states":{}}}}`},
		{"overlay duplicates", "overlay.json", `{"schemaVersion":1,"peer_state":{"metadata_unknown":false,"metadata_unknown":true}}`},
		{"exit disallowed for state", "crashes.json", `{"schemaVersion":1,"state":"unsupported","exits":[]}`},
		{"missing exit time", "crashes.json", `{"schemaVersion":1,"state":"available","exits":[{"kind":"signal","status":1}]}`},
		{"null exits", "crashes.json", `{"schemaVersion":1,"state":"available","exits":null}`},
		{"status for Java crash", "crashes.json", `{"schemaVersion":1,"state":"available","exits":[{"kind":"java_crash","at":1,"status":1}]}`},
		{"raw stack field", "crashes.json", `{"schemaVersion":1,"state":"available","exits":[{"kind":"native_crash","at":1,"trace":"synthetic"}]}`},
	} {
		t.Run(tc.label, func(t *testing.T) {
			content := map[string][]byte{tc.name: []byte(tc.body)}
			manifest := remoteManifestFixture(t, content)
			raw := remoteArchiveFixture(t, content, manifest)
			if _, err := VerifyFrame(raw, hash(raw), manifest); err != nil {
				t.Fatal("fixture no longer verifies structural separation", err)
			}
			if got, err := VerifyRemoteFrame(raw, hash(raw), manifest); err != ErrInvalid || got != (Frame{}) {
				t.Fatal("non-Android projection reached remote admission")
			}
		})
	}
}
