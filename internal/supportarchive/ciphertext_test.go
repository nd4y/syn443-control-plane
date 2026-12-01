package supportarchive

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
	"time"
)

func ciphertextFixture(t *testing.T) (*CiphertextCodec, []byte, []byte, []byte, CiphertextBinding, time.Time) {
	t.Helper()
	key := bytes.Repeat([]byte{17}, 32)
	codec, err := NewCiphertextCodec("fixture-a", key)
	if err != nil {
		t.Fatal(err)
	}
	content := map[string][]byte{"health.json": []byte(`{"schemaVersion":1,"phase":"Off","reason":"user_stop"}`)}
	manifest := remoteManifestFixture(t, content)
	raw := remoteArchiveFixture(t, content, manifest)
	now := time.UnixMilli(1_800_000_000_000)
	binding := CiphertextBinding{
		CommandID: strings.Repeat("C", 42) + "A", TargetDevice: "device-a",
		KeyThumbprint: strings.Repeat("K", 42) + "A", ApprovedSHA256: hash(raw), ExpiresAtMs: now.Add(time.Minute).UnixMilli(),
	}
	return codec, key, raw, manifest, binding, now
}

func TestArchiveCiphertextRoundTripKeepsExactApprovedFrame(t *testing.T) {
	codec, _, raw, manifest, binding, now := ciphertextFixture(t)
	first, err := codec.Seal(raw, manifest, binding, now)
	if err != nil {
		t.Fatal(err)
	}
	second, err := codec.Seal(raw, manifest, binding, now)
	if err != nil || bytes.Equal(first, second) || bytes.Contains(first, raw) ||
		bytes.Contains(first, []byte(binding.TargetDevice)) || bytes.Contains(first, []byte(binding.ApprovedSHA256)) {
		t.Fatal("archive envelope disclosed data or reused its nonce", err)
	}
	if fmt.Sprint(codec) != "SupportArchiveCiphertextCodec([redacted])" ||
		fmt.Sprint(binding) != "SupportArchiveCiphertextBinding([redacted])" || fmt.Sprintf("%#v", binding) != binding.String() {
		t.Fatal("archive codec or metadata has an open log representation")
	}
	for _, sealed := range [][]byte{first, second} {
		opened, err := codec.Open(sealed, manifest, binding, now.Add(time.Second))
		if err != nil || !bytes.Equal(opened, raw) {
			t.Fatal("opened archive lost its exact approved bytes", err)
		}
	}
}

func TestArchiveCiphertextRejectsWrongBindingKeyAndDeadline(t *testing.T) {
	codec, key, raw, manifest, binding, now := ciphertextFixture(t)
	sealed, err := codec.Seal(raw, manifest, binding, now)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*CiphertextBinding){
		"command":    func(b *CiphertextBinding) { b.CommandID = strings.Repeat("B", 42) + "A" },
		"device":     func(b *CiphertextBinding) { b.TargetDevice = "device-b" },
		"thumbprint": func(b *CiphertextBinding) { b.KeyThumbprint = strings.Repeat("P", 42) + "A" },
		"digest":     func(b *CiphertextBinding) { b.ApprovedSHA256 = hash([]byte("synthetic wrong ZIP")) },
		"expiry":     func(b *CiphertextBinding) { b.ExpiresAtMs++ },
		"open id":    func(b *CiphertextBinding) { b.CommandID += "\x00synthetic" },
		"long lease": func(b *CiphertextBinding) { b.ExpiresAtMs = maxWireInt + 1 },
	} {
		t.Run(name, func(t *testing.T) {
			changed := binding
			change(&changed)
			if opened, err := codec.Open(sealed, manifest, changed, now); opened != nil || err != ErrInvalid {
				t.Fatal("archive opened outside its exact immutable scope")
			}
		})
	}
	for _, keys := range []struct {
		id  string
		raw []byte
	}{
		{"fixture-b", key},
		{"fixture-a", bytes.Repeat([]byte{18}, 32)},
	} {
		other, err := NewCiphertextCodec(keys.id, keys.raw)
		if err != nil {
			t.Fatal(err)
		}
		if opened, err := other.Open(sealed, manifest, binding, now); opened != nil || err != ErrInvalid {
			t.Fatal("wrong key or key ID opened the archive")
		}
	}
	expired := time.UnixMilli(binding.ExpiresAtMs)
	if opened, err := codec.Open(sealed, manifest, binding, expired); opened != nil || err != ErrInvalid {
		t.Fatal("expired ciphertext could be opened")
	}
	if created, err := codec.Seal(raw, manifest, binding, expired); created != nil || err != ErrInvalid {
		t.Fatal("expired scope could seal a fresh archive")
	}
}

func TestArchiveCiphertextHeaderAndPurposeAreClosed(t *testing.T) {
	codec, key, raw, manifest, binding, now := ciphertextFixture(t)
	sealed, err := codec.Seal(raw, manifest, binding, now)
	if err != nil {
		t.Fatal(err)
	}
	expectedAAD := strings.Join([]string{
		"syn443/support-archive/ciphertext/v1", "SYN443AR\x01\x09fixture-a", binding.CommandID, binding.TargetDevice,
		binding.KeyThumbprint, binding.ApprovedSHA256, "1800000060000",
	}, "\x00")
	if data := binding.associatedData(codec.header); string(data) != expectedAAD {
		t.Fatal("canonical archive AAD changed")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	unscopedBox, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonceAt := len(codec.header)
	dataAt := nonceAt + codec.box.NonceSize()
	if plain, err := unscopedBox.Open(nil, sealed[nonceAt:dataAt], sealed[dataAt:], []byte(expectedAAD)); err == nil || plain != nil {
		t.Fatal("archive reused the unscoped root AES key")
	}
	derived, err := hkdf.Key(sha256.New, key, nil, "syn443/support-archive/ciphertext/v1\x00fixture-a", 32)
	if err != nil {
		t.Fatal(err)
	}
	scopedBlock, err := aes.NewCipher(derived)
	if err != nil {
		t.Fatal(err)
	}
	scopedBox, err := cipher.NewGCM(scopedBlock)
	if err != nil {
		t.Fatal(err)
	}
	if decoded, err := scopedBox.Open(nil, sealed[nonceAt:dataAt], sealed[dataAt:], []byte(expectedAAD)); err != nil || !bytes.Equal(decoded, raw) {
		t.Fatal("archive key-purpose contract changed", err)
	}
	for name, offset := range map[string]int{
		"magic": 0, "version": len(ciphertextMagic), "key length": len(ciphertextMagic) + 1,
		"key id": len(ciphertextMagic) + 2, "nonce": nonceAt, "tag": len(sealed) - 1,
	} {
		t.Run(name, func(t *testing.T) {
			changed := bytes.Clone(sealed)
			changed[offset] ^= 0x01
			if got, err := codec.Open(changed, manifest, binding, now); got != nil || err != ErrInvalid {
				t.Fatal("tampered envelope reached a plaintext result")
			}
		})
	}
	for _, bad := range [][]byte{nil, sealed[:len(codec.header)], sealed[:len(sealed)-1], make([]byte, MaxArchiveBytes+128)} {
		if got, err := codec.Open(bad, manifest, binding, now); got != nil || err != ErrInvalid {
			t.Fatal("truncated or oversized envelope was readable")
		}
	}
	for _, id := range []string{"", "../fixture", "two words", strings.Repeat("A", 65)} {
		if got, err := NewCiphertextCodec(id, key); got != nil || err != ErrInvalid {
			t.Fatal("open configuration key ID was allowed")
		}
	}
	if got, err := NewCiphertextCodec("fixture-a", key[:31]); got != nil || err != ErrInvalid {
		t.Fatal("different master key size was accepted")
	}
}

func TestArchiveCiphertextRequiresRemoteValidationBeforeSealAndAfterOpen(t *testing.T) {
	codec, _, raw, manifest, binding, now := ciphertextFixture(t)
	sealed, err := codec.Seal(raw, manifest, binding, now)
	if err != nil {
		t.Fatal(err)
	}
	empty := remoteManifestFixture(t, nil)
	if created, err := codec.Seal(raw, empty, binding, now); created != nil || err != ErrInvalid {
		t.Fatal("nonmatching approved preview reached encryption")
	}
	if opened, err := codec.Open(sealed, empty, binding, now); opened != nil || err != ErrInvalid {
		t.Fatal("authenticated ciphertext bypassed its approved preview")
	}
	content := map[string][]byte{"events.jsonl": []byte("{}")}
	badManifest := remoteManifestFixture(t, content)
	badRaw := remoteArchiveFixture(t, content, badManifest)
	badBinding := binding
	badBinding.ApprovedSHA256 = hash(badRaw)
	if _, err := VerifyFrame(badRaw, badBinding.ApprovedSHA256, badManifest); err != nil {
		t.Fatal("fixture lost its structural-verification witness")
	}
	if created, err := codec.Seal(badRaw, badManifest, badBinding, now); created != nil || err != ErrInvalid {
		t.Fatal("withheld member bytes reached encryption")
	}
	// Emulate an older writer with the configured key but without the
	// projection gate. Authentication alone must not release its bytes.
	nonce := make([]byte, codec.box.NonceSize())
	nonce[0] = 9
	authenticated := codec.box.Seal(append(bytes.Clone(codec.header), nonce...), nonce, badRaw, badBinding.associatedData(codec.header))
	if opened, err := codec.Open(authenticated, badManifest, badBinding, now); opened != nil || err != ErrInvalid {
		t.Fatal("AEAD-valid but inadmissible archive escaped verified open")
	}
}

func TestRemoteArchiveRequiresExactPreviewManifestBytes(t *testing.T) {
	codec, _, raw, manifest, binding, now := ciphertextFixture(t)
	changed := append(bytes.Clone(manifest), '\n')
	if _, err := VerifyFrame(raw, binding.ApprovedSHA256, changed); err != nil {
		t.Fatal("fixture no longer has the same typed manifest", err)
	}
	if _, err := VerifyRemoteFrame(raw, binding.ApprovedSHA256, changed); err != ErrInvalid {
		t.Fatal("remote frame accepted differently encoded manifest bytes", err)
	}
	if sealed, err := codec.Seal(raw, changed, binding, now); sealed != nil || err != ErrInvalid {
		t.Fatal("changed preview reached encryption", err)
	}
	sealed, err := codec.Seal(raw, manifest, binding, now)
	if err != nil {
		t.Fatal(err)
	}
	if opened, err := codec.Open(sealed, changed, binding, now); opened != nil || err != ErrInvalid {
		t.Fatal("changed preview reached decryption readback", err)
	}
}

func TestArchiveCiphertextStoredOpenBindsTheReceiptManifestDigest(t *testing.T) {
	codec, _, raw, manifest, binding, now := ciphertextFixture(t)
	sealed, err := codec.Seal(raw, manifest, binding, now)
	if err != nil {
		t.Fatal(err)
	}
	manifestDigest := hash(manifest)
	opened, err := codec.OpenStored(sealed, manifestDigest, binding, now.Add(time.Second))
	if err != nil || !bytes.Equal(opened, raw) {
		t.Fatal("stored archive did not recover its exact original bytes", err)
	}
	clear(opened)
	for _, other := range []string{"", strings.ToUpper(manifestDigest), hash(append(bytes.Clone(manifest), '\n'))} {
		if opened, err := codec.OpenStored(sealed, other, binding, now); opened != nil || err != ErrInvalid {
			t.Fatal("a missing or substituted receipt digest exposed plaintext", err)
		}
	}
	if opened, err := codec.OpenStored(sealed, manifestDigest, binding, time.UnixMilli(binding.ExpiresAtMs)); opened != nil || err != ErrInvalid {
		t.Fatal("a retained archive opened at its deadline", err)
	}
	changed := bytes.Clone(sealed)
	changed[len(changed)-1] ^= 1
	if opened, err := codec.OpenStored(changed, manifestDigest, binding, now); opened != nil || err != ErrInvalid {
		t.Fatal("altered ciphertext reached manifest readback", err)
	}
}

func TestArchiveCiphertextStoredOpenRechecksAllAuthenticatedMembers(t *testing.T) {
	codec, _, _, _, binding, now := ciphertextFixture(t)
	content := map[string][]byte{"events.jsonl": []byte("{}")}
	manifest := remoteManifestFixture(t, content)
	raw := remoteArchiveFixture(t, content, manifest)
	binding.ApprovedSHA256 = hash(raw)
	if _, err := VerifyFrame(raw, binding.ApprovedSHA256, manifest); err != nil {
		t.Fatal("fixture is structurally invalid", err)
	}
	// Simulate bytes authenticated by an earlier writer without a remote
	// projection gate. Both receipt digests match this archived plaintext.
	nonce := make([]byte, codec.box.NonceSize())
	nonce[0] = 11
	sealed := codec.box.Seal(append(bytes.Clone(codec.header), nonce...), nonce, raw, binding.associatedData(codec.header))
	if opened, err := codec.OpenStored(sealed, hash(manifest), binding, now); opened != nil || err != ErrInvalid {
		t.Fatal("matching stored digests bypassed the complete remote frame gate", err)
	}
}
