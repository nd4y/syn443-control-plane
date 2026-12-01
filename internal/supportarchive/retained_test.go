package supportarchive

import (
	"bytes"
	"crypto/cipher"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

type retainedFixture struct {
	codec                                     *CiphertextCodec
	raw, manifest, sealed, confirmation, wire []byte
	binding                                   CiphertextBinding
	now                                       time.Time
}

func retainedArchiveFixture(t *testing.T) retainedFixture {
	t.Helper()
	codec, _, raw, manifest, binding, now := ciphertextFixture(t)
	sealed, err := codec.Seal(raw, manifest, binding, now)
	if err != nil {
		t.Fatal("retained fixture seal failed")
	}
	confirmed := confirmationFor(t, DeviceConfirmation{SchemaVersion: 1, Action: UploadAction,
		CommandID: binding.CommandID, RequestHash: strings.Repeat("R", 42) + "A",
		PermitHash: strings.Repeat("P", 42) + "A", Decision: "approved"}, manifest, raw)
	confirmation, err := DecodeDeviceConfirmation(confirmed)
	if err != nil {
		t.Fatal("retained fixture confirmation failed")
	}
	uploadHash, err := UploadHash(confirmed, manifest, raw)
	if err != nil {
		t.Fatal("retained fixture frame failed")
	}
	wire, err := EncodeUploadReceipt(UploadReceipt{SchemaVersion: 1, Action: UploadAction,
		CommandID: binding.CommandID, RequestHash: confirmation.RequestHash, State: UploadStored,
		UploadHash: uploadHash, AcceptedAtMs: now.UnixMilli()})
	if err != nil {
		t.Fatal("retained fixture receipt failed")
	}
	return retainedFixture{codec, raw, manifest, sealed, confirmed, wire, binding, now}
}

type retainedOpenSpy struct {
	cipher.AEAD
	opened []byte
}

func (s *retainedOpenSpy) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	var err error
	s.opened, err = s.AEAD.Open(dst, nonce, ciphertext, additionalData)
	return s.opened, err
}

func TestRetainedArchivePreservesExactConfirmedZIPAndOriginalUploadFrame(t *testing.T) {
	f := retainedArchiveFixture(t)
	spy := &retainedOpenSpy{AEAD: f.codec.box}
	f.codec.box = spy
	sealed, confirmation, receipt := bytes.Clone(f.sealed), bytes.Clone(f.confirmation), bytes.Clone(f.wire)
	opened, err := f.codec.OpenConfirmedStored(f.sealed, f.confirmation, f.wire, f.binding, hash(f.manifest), f.now.Add(time.Second))
	if err != nil || !bytes.Equal(opened, f.raw) || &opened[0] != &spy.opened[0] {
		t.Fatal("retained exact archive was rejected or copied")
	}
	defer clear(opened)
	if !bytes.Equal(sealed, f.sealed) || !bytes.Equal(confirmation, f.confirmation) || !bytes.Equal(receipt, f.wire) {
		t.Fatal("retained inputs were mutated")
	}
	// The independently materialized test frame must have the receipt's digest;
	// production uses only the streaming writer over the retained segments.
	wire, err := DecodeUploadReceipt(f.wire)
	if err != nil || wire.UploadHash != identity.Hash(assembleWire(t, f.confirmation, f.manifest, opened)) {
		t.Fatal("retained upload frame changed")
	}
}

func TestRetainedArchiveRejectsCanonicalAndReceiptSubstitutions(t *testing.T) {
	f := retainedArchiveFixture(t)
	for _, change := range []func(*DeviceConfirmation, *UploadReceipt){
		func(c *DeviceConfirmation, _ *UploadReceipt) { c.CommandID = strings.Repeat("D", 42) + "A" },
		func(c *DeviceConfirmation, _ *UploadReceipt) { c.RequestHash = strings.Repeat("S", 42) + "A" },
		func(c *DeviceConfirmation, _ *UploadReceipt) { c.PermitHash = strings.Repeat("T", 42) + "A" },
		func(c *DeviceConfirmation, _ *UploadReceipt) { c.ZIPSHA256 = hash([]byte("synthetic different ZIP")) },
		func(c *DeviceConfirmation, _ *UploadReceipt) {
			c.ManifestSHA256 = hash([]byte("synthetic different manifest"))
		},
		func(c *DeviceConfirmation, _ *UploadReceipt) { c.ArchiveBytes++ },
		func(_ *DeviceConfirmation, r *UploadReceipt) { r.CommandID = strings.Repeat("D", 42) + "A" },
		func(_ *DeviceConfirmation, r *UploadReceipt) { r.RequestHash = strings.Repeat("S", 42) + "A" },
		func(_ *DeviceConfirmation, r *UploadReceipt) { r.UploadHash = strings.Repeat("U", 42) + "A" },
		func(_ *DeviceConfirmation, r *UploadReceipt) { r.AcceptedAtMs++ },
	} {
		c, _ := DecodeDeviceConfirmation(f.confirmation)
		r, _ := DecodeUploadReceipt(f.wire)
		change(&c, &r)
		confirmation, err := uploadCanonical(c)
		if err != nil {
			t.Fatal("changed confirmation encoding failed")
		}
		wire, err := EncodeUploadReceipt(r)
		if err != nil {
			t.Fatal("changed receipt encoding failed")
		}
		if raw, err := f.codec.OpenConfirmedStored(f.sealed, confirmation, wire, f.binding, hash(f.manifest), f.now); raw != nil || err != ErrInvalid {
			t.Fatal("substituted retained confirmation or receipt was accepted")
		}
	}
	for _, pair := range [][2][]byte{
		{nil, f.wire}, {f.confirmation, nil},
		{append([]byte(" "), f.confirmation...), f.wire},
		{f.confirmation, append(bytes.Clone(f.wire), '\n')},
	} {
		if raw, err := f.codec.OpenConfirmedStored(f.sealed, pair[0], pair[1], f.binding, hash(f.manifest), f.now); raw != nil || err != ErrInvalid {
			t.Fatal("noncanonical retained evidence was accepted")
		}
	}
}

func TestRetainedArchiveRechecksAEADBindingAndExclusiveRetention(t *testing.T) {
	f := retainedArchiveFixture(t)
	for _, change := range []func(*CiphertextBinding){
		func(b *CiphertextBinding) { b.TargetDevice = "device-b" },
		func(b *CiphertextBinding) { b.KeyThumbprint = strings.Repeat("T", 42) + "A" },
		func(b *CiphertextBinding) { b.ExpiresAtMs++ },
	} {
		binding := f.binding
		change(&binding)
		if raw, err := f.codec.OpenConfirmedStored(f.sealed, f.confirmation, f.wire, binding, hash(f.manifest), f.now); raw != nil || err != ErrInvalid {
			t.Fatal("retained AEAD binding was substituted")
		}
	}
	for _, now := range []time.Time{time.UnixMilli(f.binding.ExpiresAtMs), f.now.Add(-time.Millisecond)} {
		if raw, err := f.codec.OpenConfirmedStored(f.sealed, f.confirmation, f.wire, f.binding, hash(f.manifest), now); raw != nil || err != ErrInvalid {
			t.Fatal("retained deadline or acceptance time was bypassed")
		}
	}
	sealed := bytes.Clone(f.sealed)
	sealed[len(sealed)-1] ^= 1
	if raw, err := f.codec.OpenConfirmedStored(sealed, f.confirmation, f.wire, f.binding, hash(f.manifest), f.now); raw != nil || err != ErrInvalid {
		t.Fatal("tampered retained ciphertext was accepted")
	}
}

func TestRetainedArchiveClearsDecryptedZIPAfterPostOpenMismatch(t *testing.T) {
	f := retainedArchiveFixture(t)
	spy := &retainedOpenSpy{AEAD: f.codec.box}
	f.codec.box = spy
	c, _ := DecodeDeviceConfirmation(f.confirmation)
	c.PermitHash = strings.Repeat("T", 42) + "A"
	changed, err := uploadCanonical(c)
	if err != nil {
		t.Fatal("changed frame encoding failed")
	}
	if raw, err := f.codec.OpenConfirmedStored(f.sealed, changed, f.wire, f.binding, hash(f.manifest), f.now); raw != nil || err != ErrInvalid {
		t.Fatal("different original upload frame was accepted")
	}
	if len(spy.opened) != len(f.raw) || !bytes.Equal(spy.opened, make([]byte, len(f.raw))) {
		t.Fatal("failed retained verification left decrypted archive bytes")
	}
}
