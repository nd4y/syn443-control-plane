package supportarchive

import (
	"fmt"
	"strings"
	"testing"
)

func TestArchiveGetUsesOneCanonicalCommandAddressAndSeparateGrant(t *testing.T) {
	f, vectors := archiveAuthorizationFixtureForTest(t)
	if GetGrant != "support.archive.get" || GetGrant == RequestGrant || GetGrant == DownloadAction {
		t.Fatal("archive state has no distinct read grant")
	}
	for _, device := range []string{f.command.TargetDevice, "A0_b-xyz", strings.Repeat("D", 64)} {
		wire := []byte(`{"commandId":"` + f.command.CommandID + `","targetDevice":"` + device + `"}`)
		got, err := DecodeGet(wire)
		if err != nil || got.CommandID != f.command.CommandID || got.TargetDevice != device {
			t.Fatal("valid command address rejected")
		}
		for _, output := range []string{fmt.Sprint(got), fmt.Sprintf("%+v", &got), fmt.Sprintf("%#v", got)} {
			if output != "ArchiveGetRequest([redacted])" {
				t.Fatal("command address escaped the redacted log representation")
			}
		}
		if _, err := DecodeRequest(wire); err != ErrInvalid {
			t.Fatal("state lookup accepted as archive creation")
		}
	}
	for kind, wire := range vectors.Documents {
		if value, err := DecodeGet(wire); err != ErrInvalid || value != (GetRequest{}) {
			t.Fatal("an authorization document was accepted as an address", kind)
		}
	}
}

func TestArchiveGetRejectsOpenAmbiguousAndNoncanonicalPayloads(t *testing.T) {
	command := `"commandId":"` + strings.Repeat("A", 43) + `"`
	device := `"targetDevice":"fixture_1"`
	valid := "{" + command + "," + device + "}"
	if _, err := DecodeGet([]byte(valid)); err != nil {
		t.Fatal("invalid test fixture")
	}
	for index, wire := range []string{
		"", "null", "{}", "[]", "[" + valid + "]", valid + "{}", valid + "\n", " " + valid,
		strings.Repeat(" ", MaxDocumentBytes) + valid, valid[:len(valid)-1], valid + "\x00",
		"{" + command + "}", "{" + device + "}", "{" + device + "," + command + "}",
		"{" + command + "," + command + "," + device + "}",
		"{" + command + "," + device + "," + device + "}",
		"{" + command + ", " + device + "}",
		strings.Replace(valid, "commandId", "commandID", 1),
		strings.Replace(valid, "targetDevice", "target_device", 1),
		strings.Replace(valid, "commandId", `\u0063ommandId`, 1),
		strings.Replace(valid, "fixture_1", `\u0066ixture_1`, 1),
		strings.Replace(valid, "fixture_1", "\xff", 1),
	} {
		if got, err := DecodeGet([]byte(wire)); err != ErrInvalid || got != (GetRequest{}) {
			t.Fatal("invalid framing or fields returned a command address", index)
		}
	}
	for _, extra := range []string{`"state":"stored"`, `"action":"diagnostic.archive.upload.v1"`,
		`"schemaVersion":1`, `"ttlSeconds":300`, `"TargetDevice":"fixture_1"`, `"targetKind":"device"`} {
		if got, err := DecodeGet([]byte("{" + command + "," + extra + "," + device + "}")); err != ErrInvalid || got != (GetRequest{}) {
			t.Fatal("state lookup accepted extra fields")
		}
	}
	for _, value := range []string{"null", "true", "42", "[]", "{}", `""`} {
		for _, wire := range []string{`{"commandId":` + value + "," + device + "}", "{" + command + `,"targetDevice":` + value + "}"} {
			if got, err := DecodeGet([]byte(wire)); err != ErrInvalid || got != (GetRequest{}) {
				t.Fatal("wrong field type or empty identifier accepted")
			}
		}
	}
}

func TestArchiveGetIdentifierRulesMatchArchiveCreation(t *testing.T) {
	f, _ := archiveAuthorizationFixtureForTest(t)
	check := func(command, device string, valid bool) {
		t.Helper()
		got, err := DecodeGet([]byte(`{"commandId":"` + command + `","targetDevice":"` + device + `"}`))
		if valid {
			if err != nil || got.CommandID != command || got.TargetDevice != device {
				t.Fatal("valid identifier pair rejected")
			}
		} else if err != ErrInvalid || got != (GetRequest{}) {
			t.Fatal("invalid identifier pair returned a command address")
		}
	}
	for _, device := range []string{"*", "seven77", strings.Repeat("x", 65), "device/1", "device.1", "device 1", "device_я"} {
		request := f.request
		request.TargetDevice = device
		if request.Validate() == nil {
			t.Fatal("invalid device fixture")
		}
		check(f.command.CommandID, device, false)
	}
	prefix := strings.Repeat("a_", 21)
	for _, last := range "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" {
		command := f.command
		command.CommandID = prefix + string(last)
		check(command.CommandID, f.request.TargetDevice, command.Validate() == nil)
	}
	for _, command := range []string{prefix, prefix + "AA", prefix + "A=", prefix + "B", prefix[1:] + "/A"} {
		check(command, f.request.TargetDevice, false)
	}
}
