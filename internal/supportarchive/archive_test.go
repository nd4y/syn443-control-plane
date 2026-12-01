package supportarchive

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"hash/crc32"
	"testing"
)

type syntheticEntry struct {
	name  string
	body  []byte
	flags uint16
}

func syntheticManifest(t *testing.T, content map[string][]byte) []byte {
	t.Helper()
	rows := make([]map[string]any, 0, len(names))
	for _, name := range names {
		row := map[string]any{"name": name, "state": "missing", "reason": "unavailable", "bytes": 0, "sha256": nil}
		if body, exists := content[name]; exists {
			row["state"], row["reason"], row["bytes"], row["sha256"] = "available", "none", len(body), hash(body)
		}
		rows = append(rows, row)
	}
	out, err := json.Marshal(map[string]any{"schemaVersion": 1, "product": "SYN443", "complete": len(content) == len(names), "components": rows})
	if err != nil {
		t.Fatal("cannot serialize synthetic manifest")
	}
	return out
}

func syntheticZIP(t *testing.T, entries ...syntheticEntry) []byte {
	t.Helper()
	var data bytes.Buffer
	writer := zip.NewWriter(&data)
	for _, entry := range entries {
		size := uint64(len(entry.body))
		dst, err := writer.CreateRaw(&zip.FileHeader{
			Name: entry.name, Flags: entry.flags, Method: zip.Store, ReaderVersion: 20,
			CRC32: crc32.ChecksumIEEE(entry.body), CompressedSize64: size, UncompressedSize64: size,
		})
		if err != nil {
			t.Fatal("cannot prepare synthetic stored entry")
		}
		if _, err := dst.Write(entry.body); err != nil {
			t.Fatal("cannot write synthetic stored entry")
		}
	}
	if writer.Close() != nil {
		t.Fatal("cannot finalize synthetic ZIP")
	}
	return data.Bytes()
}

func TestArchiveFrameMatchesApprovedContentAndTypedManifest(t *testing.T) {
	health := []byte(`{"schemaVersion":1,"online":false}`)
	preview := syntheticManifest(t, map[string][]byte{"health.json": health})
	archive := syntheticZIP(t, syntheticEntry{"health.json", health, 0x800}, syntheticEntry{manifestName, preview, 0x800})
	padding := append([]byte("  "), preview...)
	got, err := VerifyFrame(archive, hash(archive), padding)
	if err != nil || got != (Frame{Bytes: len(archive), PresentComponents: 1}) {
		t.Fatal("approved partial archive could not be verified", err)
	}
	if got.String() != "SupportArchiveFrame([redacted])" || got.GoString() != got.String() {
		t.Fatal("frame logging is not closed")
	}
	if _, err := VerifyFrame(archive, hash([]byte("synthetic alternate archive")), preview); err != ErrInvalid {
		t.Fatal("alternate preview digest was accepted")
	}
	swapped := syntheticManifest(t, map[string][]byte{"health.json": []byte("{}")})
	if _, err := VerifyFrame(archive, hash(archive), swapped); err != ErrInvalid {
		t.Fatal("changed preview was accepted")
	}
	content := make(map[string][]byte, len(names))
	var entries []syntheticEntry
	for _, name := range names {
		content[name] = []byte{}
		entries = append(entries, syntheticEntry{name, content[name], 0x800})
	}
	full := syntheticManifest(t, content)
	all := syntheticZIP(t, append(entries, syntheticEntry{manifestName, full, 0x800})...)
	if got, err := VerifyFrame(all, hash(all), full); err != nil || !got.Complete || got.PresentComponents != len(names) {
		t.Fatal("complete archive could not be verified", err)
	}
}

func TestArchiveFrameRejectsWrongMembersCRCAndOpenZipFraming(t *testing.T) {
	data := []byte("{}")
	preview := syntheticManifest(t, map[string][]byte{"checks.json": data})
	entry := syntheticEntry{"checks.json", data, 0x800}
	last := syntheticEntry{manifestName, preview, 0x800}
	valid := syntheticZIP(t, entry, last)
	changed := append([]byte(nil), valid...)
	changed[30+len(entry.name)] ^= 1
	withTrailing := append(append([]byte(nil), valid...), 0)
	withExtraEntry := syntheticZIP(t, entry, syntheticEntry{"unknown.json", data, 0}, last)
	withTraversal := syntheticZIP(t, syntheticEntry{"../checks.json", data, 0}, last)
	withDescriptor := syntheticZIP(t, syntheticEntry{"checks.json", data, 8}, last)
	for name, payload := range map[string][]byte{
		"below minimum": nil, "above maximum": make([]byte, MaxArchiveBytes+1),
		"duplicate": syntheticZIP(t, entry, entry, last), "unknown member": withExtraEntry, "traversal": withTraversal,
		"reordered manifest": syntheticZIP(t, last, entry), "missing confirmed row": syntheticZIP(t, last),
		"missing manifest": syntheticZIP(t, entry), "CRC mismatch": changed,
		"trailing bytes": withTrailing, "descriptor": withDescriptor,
	} {
		t.Run(name, func(t *testing.T) {
			if frame, err := VerifyFrame(payload, hash(payload), preview); err != ErrInvalid || frame != (Frame{}) {
				t.Fatal("unexpected frame acceptance")
			}
		})
	}
}

func TestArchiveFrameManifestHashAndLimitsAreClosed(t *testing.T) {
	body := []byte("{}")
	preview := syntheticManifest(t, map[string][]byte{"health.json": body})
	archive := syntheticZIP(t, syntheticEntry{"health.json", body, 0}, syntheticEntry{manifestName, preview, 0})
	tooLarge := make([]byte, maxComponentBytes+1)
	largeManifest := syntheticManifest(t, map[string][]byte{"health.json": tooLarge})
	total := make(map[string][]byte)
	for _, name := range names[:5] {
		total[name] = make([]byte, maxComponentBytes)
	}
	for name, bad := range map[string][]byte{
		"extra field":         append([]byte(`{"extra":false,`), preview[1:]...),
		"duplicate":           append([]byte(`{"complete":false,`), preview[1:]...),
		"false completeness":  bytes.Replace(preview, []byte(`"complete":false`), []byte(`"complete":true`), 1),
		"null completeness":   bytes.Replace(preview, []byte(`"complete":false`), []byte(`"complete":null`), 1),
		"missing bytes":       bytes.Replace(preview, []byte(`"bytes":0,`), nil, 1),
		"non-integer bytes":   bytes.Replace(preview, []byte(`"bytes":0,`), []byte(`"bytes":0.0,`), 1),
		"invalid reason":      bytes.Replace(preview, []byte(`"unavailable"`), []byte(`"synthetic-free-text"`), 1),
		"changed field case":  bytes.Replace(preview, []byte(`"schemaVersion"`), []byte(`"SchemaVersion"`), 1),
		"bad digest":          bytes.Replace(preview, []byte(hash(body)), []byte("synthetic"), 1),
		"absent digest":       bytes.Replace(preview, []byte(`,"sha256":null`), nil, 1),
		"oversized component": largeManifest, "oversized manifest": bytes.Repeat([]byte(" "), MaxManifestBytes+1),
		"oversized total": syntheticManifest(t, total),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := VerifyFrame(archive, hash(archive), bad); err != ErrInvalid {
				t.Fatal("malformed approval metadata was accepted")
			}
		})
	}
	if _, err := VerifyFrame(archive, "0000", preview); err != ErrInvalid {
		t.Fatal("non-SHA-256 preview hash was accepted")
	}
}
