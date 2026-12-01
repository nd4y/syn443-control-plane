package supportarchive

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

type uploadVector struct {
	SchemaVersion                                                                                int
	Purpose, ConfirmationUtf8, ManifestHex, ZIPHex, HeaderHex, FrameHex, UploadHash, ReceiptUtf8 string
	Confirmation                                                                                 DeviceConfirmation
	Receipt                                                                                      UploadReceipt
	IssuedAtMs, ExpiresAtMs, NowMs                                                               int64
}

func wireVector(t *testing.T) (uploadVector, []byte) {
	t.Helper()
	raw, err := os.ReadFile("../../contracts/v1/support-archive-upload-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v uploadVector
	if json.Unmarshal(raw, &v) != nil || v.SchemaVersion != 1 || v.Purpose != "synthetic-framing-only-not-a-valid-remote-archive" {
		t.Fatal("invalid closed synthetic wire vector")
	}
	body, err := hex.DecodeString(v.FrameHex)
	if err != nil {
		t.Fatal(err)
	}
	return v, body
}
func assembleWire(t *testing.T, c, m, z []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := WriteUpload(&out, c, m, z); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}
func confirmationFor(t *testing.T, c DeviceConfirmation, m, z []byte) []byte {
	t.Helper()
	c.ArchiveBytes = len(z)
	c.ZIPSHA256 = hash(z)
	c.ManifestSHA256 = hash(m)
	raw, err := uploadCanonical(c)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestArchiveUploadWireMatchesFixedPortableVector(t *testing.T) {
	v, body := wireVector(t)
	parts, err := ParseUpload(body)
	if err != nil {
		t.Fatal(err)
	}
	if parts.Confirmation != v.Confirmation || string(parts.ConfirmationBytes) != v.ConfirmationUtf8 ||
		hex.EncodeToString(body[:UploadHeaderBytes]) != v.HeaderHex || hex.EncodeToString(parts.Manifest) != v.ManifestHex || hex.EncodeToString(parts.Archive) != v.ZIPHex {
		t.Fatal("portable segments or header mismatch")
	}
	if got := assembleWire(t, parts.ConfirmationBytes, parts.Manifest, parts.Archive); !bytes.Equal(got, body) {
		t.Fatal("encoder changed portable frame")
	}
	digest, err := UploadHash(parts.ConfirmationBytes, parts.Manifest, parts.Archive)
	if err != nil || digest != v.UploadHash || digest != identity.Hash(body) {
		t.Fatal("full body hash disagrees with existing DPoP hash", err)
	}
	receipt, err := EncodeUploadReceipt(v.Receipt)
	if err != nil || string(receipt) != v.ReceiptUtf8 || ValidateUploadReceipt(v.Receipt, body, v.IssuedAtMs, v.ExpiresAtMs, v.NowMs) != nil {
		t.Fatal("portable receipt mismatch", err)
	}
	// Empty synthetic ZIP + {} manifest is deliberately not a remote archive.
	if _, err := VerifyRemoteFrame(parts.Archive, parts.Confirmation.ZIPSHA256, parts.Manifest); err == nil {
		t.Fatal("wire-only vector bypassed full content validation")
	}
}

func TestArchiveUploadWireRejectsAmbiguousFraming(t *testing.T) {
	_, body := wireVector(t)
	for n := 0; n < len(body); n++ {
		if _, err := ParseUpload(body[:n]); err == nil {
			t.Fatalf("truncation accepted at%d", n)
		}
	}
	cases := map[string]func([]byte) []byte{
		"magic":          func(b []byte) []byte { b[0] ^= 1; return b },
		"version":        func(b []byte) []byte { binary.BigEndian.PutUint16(b[8:10], 2); return b },
		"reserved":       func(b []byte) []byte { b[11] = 1; return b },
		"version-endian": func(b []byte) []byte { binary.LittleEndian.PutUint16(b[8:10], 1); return b },
		"length-endian": func(b []byte) []byte {
			for at := 12; at < 24; at += 4 {
				n := binary.BigEndian.Uint32(b[at : at+4])
				binary.LittleEndian.PutUint32(b[at:at+4], n)
			}
			return b
		},
		"length-overflow": func(b []byte) []byte {
			for at := 12; at < 24; at += 4 {
				binary.BigEndian.PutUint32(b[at:at+4], ^uint32(0))
			}
			return b
		},
		"zero-confirmation": func(b []byte) []byte { binary.BigEndian.PutUint32(b[12:16], 0); return b },
		"zero-manifest":     func(b []byte) []byte { binary.BigEndian.PutUint32(b[16:20], 0); return b },
		"short-zip":         func(b []byte) []byte { binary.BigEndian.PutUint32(b[20:24], 21); return b },
		"trailing":          func(b []byte) []byte { return append(b, 0) },
		"padding":           func(b []byte) []byte { return append(b, make([]byte, 8)...) },
		"prefixed":          func(b []byte) []byte { return append([]byte{0}, b...) },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseUpload(change(bytes.Clone(body))); err == nil {
				t.Fatal("ambiguous binary frame accepted")
			}
		})
	}
}

func TestArchiveUploadWireRequiresExactCanonicalConfirmation(t *testing.T) {
	_, body := wireVector(t)
	parts, err := ParseUpload(body)
	if err != nil {
		t.Fatal(err)
	}
	alternate, _ := json.Marshal(parts.Confirmation)
	cases := map[string][]byte{
		"field-order":      alternate,
		"whitespace":       append([]byte(" "), parts.ConfirmationBytes...),
		"trailing-newline": append(bytes.Clone(parts.ConfirmationBytes), '\n'),
		"escape":           bytes.Replace(parts.ConfirmationBytes, []byte("approved"), []byte(`\u0061pproved`), 1),
		"duplicate":        append([]byte(`{"schemaVersion":1,`), parts.ConfirmationBytes[1:]...),
		"extension":        append([]byte(`{"timestamp":1,`), parts.ConfirmationBytes[1:]...),
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			// Assemble rejected raw bytes directly so decoder, not just encoder, runs.
			b := append(bytes.Clone(body[:UploadHeaderBytes]), c...)
			b = append(b, parts.Manifest...)
			b = append(b, parts.Archive...)
			binary.BigEndian.PutUint32(b[12:16], uint32(len(c)))
			if _, err := ParseUpload(b); err == nil {
				t.Fatal("alternate confirmation encoding accepted")
			}
			var out bytes.Buffer
			if WriteUpload(&out, c, parts.Manifest, parts.Archive) == nil || out.Len() != 0 {
				t.Fatal("invalid input wrote bytes")
			}
		})
	}
	for _, which := range []string{"manifest", "zip", "size"} {
		t.Run(which, func(t *testing.T) {
			c, m, z := bytes.Clone(parts.ConfirmationBytes), bytes.Clone(parts.Manifest), bytes.Clone(parts.Archive)
			if which == "manifest" {
				m[0] ^= 1
			} else if which == "zip" {
				z[0] ^= 1
			} else {
				c = bytes.Replace(c, []byte(`"archiveBytes":22`), []byte(`"archiveBytes":23`), 1)
			}
			var out bytes.Buffer
			if WriteUpload(&out, c, m, z) == nil || out.Len() != 0 {
				t.Fatal("substituted bytes accepted")
			}
			raw := append(bytes.Clone(body[:UploadHeaderBytes]), c...)
			raw = append(raw, m...)
			raw = append(raw, z...)
			binary.BigEndian.PutUint32(raw[12:16], uint32(len(c)))
			if _, err := ParseUpload(raw); err == nil {
				t.Fatal("substitution accepted by raw frame parser")
			}
		})
	}
}

func TestArchiveUploadWireBoundsAndBorrowedOwnership(t *testing.T) {
	v, body := wireVector(t)
	if UploadHeaderBytes != 24 || MaxUploadBytes != 541720 || MaxUploadReceiptBytes != 1024 {
		t.Fatal("fixed wire limits drifted")
	}
	m, z := bytes.Repeat([]byte{'m'}, MaxManifestBytes), bytes.Repeat([]byte{'z'}, MaxArchiveBytes)
	c := confirmationFor(t, v.Confirmation, m, z)
	maximum := assembleWire(t, c, m, z)
	parts, err := ParseUpload(maximum)
	if err != nil {
		t.Fatal(err)
	}
	if cap(parts.ConfirmationBytes) != len(parts.ConfirmationBytes) || cap(parts.Manifest) != len(parts.Manifest) || cap(parts.Archive) != len(parts.Archive) {
		t.Fatal("borrowed segments can overwrite neighbors via append")
	}
	archiveAt := UploadHeaderBytes + len(c) + len(m)
	maximum[archiveAt] = 'x'
	if parts.Archive[0] != 'x' {
		t.Fatal("parser copied ZIP")
	}
	if _, err := UploadHash(parts.ConfirmationBytes, parts.Manifest, parts.Archive); err == nil {
		t.Fatal("modified borrowed contents inherited earlier validation")
	}
	clear(maximum)
	if parts.ConfirmationBytes[0] != 0 || parts.Manifest[0] != 0 || parts.Archive[0] != 0 {
		t.Fatal("caller could not clear borrowed body")
	}
	original, err := ParseUpload(body)
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []struct{ c, m, z []byte }{
		{bytes.Repeat([]byte{' '}, MaxDocumentBytes+1), original.Manifest, original.Archive},
		{original.ConfirmationBytes, append(m, 'm'), original.Archive},
		{original.ConfirmationBytes, original.Manifest, append(z, 'z')},
		{original.ConfirmationBytes, nil, original.Archive},
		{original.ConfirmationBytes, original.Manifest, original.Archive[:21]},
	} {
		var out bytes.Buffer
		if WriteUpload(&out, input.c, input.m, input.z) == nil || out.Len() != 0 {
			t.Fatal("unbounded segment accepted")
		}
	}
	if _, err := ParseUpload(make([]byte, MaxUploadBytes+1)); err == nil {
		t.Fatal("oversized body accepted")
	}
	marshaled, err := json.Marshal(original)
	if err != nil || string(marshaled) != "{}" || strings.Contains(fmt.Sprintf("%v %#v", original, original), v.UploadHash) {
		t.Fatal("borrowed payload exposed by ordinary log projection")
	}
}

func TestArchiveUploadReceiptClosedCanonicalCorrelation(t *testing.T) {
	v, body := wireVector(t)
	schemaRaw, err := os.ReadFile("../../contracts/v1/support-archive-upload-receipt.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if json.Unmarshal(schemaRaw, &doc) != nil {
		t.Fatal("schema JSON")
	}
	compiler := jsonschema.NewCompiler()
	id := doc["$id"].(string)
	if err = compiler.AddResource(id, doc); err != nil {
		t.Fatal(err)
	}
	schema, err := compiler.Compile(id)
	if err != nil {
		t.Fatal(err)
	}
	var positive any
	if json.Unmarshal([]byte(v.ReceiptUtf8), &positive) != nil || schema.Validate(positive) != nil {
		t.Fatal("receipt normative schema disagreement")
	}
	decoded, err := DecodeUploadReceipt([]byte(v.ReceiptUtf8))
	if err != nil || decoded != v.Receipt {
		t.Fatal("closed receipt decoder disagreement")
	}
	for _, field := range []string{"commandId", "requestHash", "state", "uploadHash", "acceptedAtMs", "action", "extra"} {
		t.Run(field, func(t *testing.T) {
			var fields map[string]any
			_ = json.Unmarshal([]byte(v.ReceiptUtf8), &fields)
			if field == "acceptedAtMs" {
				fields[field] = float64(0)
			} else {
				fields[field] = "other"
			}
			raw, _ := json.Marshal(fields)
			if schema.Validate(fields) == nil || func() bool { _, e := DecodeUploadReceipt(raw); return e == nil }() {
				t.Fatal("open/invalid receipt accepted")
			}
		})
	}
	for _, raw := range [][]byte{append([]byte(" "), []byte(v.ReceiptUtf8)...), append([]byte(v.ReceiptUtf8), '\n'),
		append([]byte(`{"schemaVersion":1,`), []byte(v.ReceiptUtf8)[1:]...)} {
		if _, err := DecodeUploadReceipt(raw); err == nil {
			t.Fatal("noncanonical receipt accepted")
		}
	}
	for _, change := range []func(*UploadReceipt){
		func(r *UploadReceipt) { r.CommandID = identity.Hash([]byte("other command")) },
		func(r *UploadReceipt) { r.RequestHash = identity.Hash([]byte("other request")) },
		func(r *UploadReceipt) { r.UploadHash = identity.Hash([]byte("other exact body")) },
		func(r *UploadReceipt) { r.AcceptedAtMs = v.IssuedAtMs - 1 },
		func(r *UploadReceipt) { r.AcceptedAtMs = v.ExpiresAtMs },
		func(r *UploadReceipt) { r.AcceptedAtMs = v.NowMs + 1 },
	} {
		r := v.Receipt
		change(&r)
		if ValidateUploadReceipt(r, body, v.IssuedAtMs, v.ExpiresAtMs, v.NowMs) == nil {
			t.Fatal("receipt substitution accepted")
		}
	}
}

func TestArchiveUploadWirePreservesFirstReceiptOnExactRetry(t *testing.T) {
	v, body := wireVector(t)
	first, err := EncodeUploadReceipt(v.Receipt)
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range []int64{v.NowMs, v.NowMs + 1000, v.ExpiresAtMs - 1} {
		if ValidateUploadReceipt(v.Receipt, body, v.IssuedAtMs, v.ExpiresAtMs, at) != nil {
			t.Fatal("exact live receipt correlation failed")
		}
		again, err := EncodeUploadReceipt(v.Receipt)
		if err != nil || !bytes.Equal(first, again) {
			t.Fatal("first receipt changed on retry")
		}
	}
	for _, at := range []int64{0, v.IssuedAtMs - 1, v.ExpiresAtMs, v.ExpiresAtMs + 1} {
		if ValidateUploadReceipt(v.Receipt, body, v.IssuedAtMs, v.ExpiresAtMs, at) == nil {
			t.Fatal("out-of-window retry accepted")
		}
	}
	parts, err := ParseUpload(body)
	if err != nil {
		t.Fatal(err)
	}
	changed := parts.Confirmation
	changed.PermitHash = identity.Hash([]byte("new compact permit"))
	c := confirmationFor(t, changed, parts.Manifest, parts.Archive)
	other := assembleWire(t, c, parts.Manifest, parts.Archive)
	if ValidateUploadReceipt(v.Receipt, other, v.IssuedAtMs, v.ExpiresAtMs, v.NowMs) == nil {
		t.Fatal("new permit inherited first receipt")
	}
}

type uploadFailWriter struct {
	short bool
	err   error
	calls int
}

func (w *uploadFailWriter) Write(p []byte) (int, error) {
	w.calls++
	if w.short {
		return len(p) - 1, nil
	}
	return 0, w.err
}
func TestArchiveUploadWriterRejectsPartialAndUnvalidatedInput(t *testing.T) {
	_, body := wireVector(t)
	parts, err := ParseUpload(body)
	if err != nil {
		t.Fatal(err)
	}
	short := &uploadFailWriter{short: true}
	if !errors.Is(WriteUpload(short, parts.ConfirmationBytes, parts.Manifest, parts.Archive), io.ErrShortWrite) || short.calls != 1 {
		t.Fatal("short write not terminal")
	}
	failure := errors.New("synthetic output failure")
	broken := &uploadFailWriter{err: failure}
	if !errors.Is(WriteUpload(broken, parts.ConfirmationBytes, parts.Manifest, parts.Archive), failure) || broken.calls != 1 {
		t.Fatal("writer failure not terminal")
	}
	if WriteUpload(nil, parts.ConfirmationBytes, parts.Manifest, parts.Archive) == nil {
		t.Fatal("nil writer accepted")
	}
	if err := WriteUpload(broken, nil, parts.Manifest, parts.Archive); !errors.Is(err, ErrInvalid) || broken.calls != 1 {
		t.Fatal("invalid input reached writer")
	}
}
