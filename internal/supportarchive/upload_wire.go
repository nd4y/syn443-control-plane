package supportarchive

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

const (
	UploadHeaderBytes     = 24
	MaxUploadBytes        = UploadHeaderBytes + MaxDocumentBytes + MaxManifestBytes + MaxArchiveBytes
	MaxUploadReceiptBytes = MaxDocumentBytes
	UploadStored          = "stored"
	uploadMagic           = "SYN443UP"
)

// UploadParts borrows the caller's body. Its segments have no spare capacity;
// they are not copies or immutable/authorized objects. The caller owns and
// clears that body and must prevent mutation throughout proof/verification/use.
// No permit, UI consent, ZIP content or transport authority is established here.
type UploadParts struct {
	Confirmation      DeviceConfirmation `json:"-"`
	ConfirmationBytes []byte             `json:"-"`
	Manifest          []byte             `json:"-"`
	Archive           []byte             `json:"-"`
}

func (UploadParts) String() string   { return "SupportArchiveUpload([unverified,redacted])" }
func (UploadParts) GoString() string { return "SupportArchiveUpload([unverified,redacted])" }

// Sorted-key encoding is limited to the two validated closed ASCII/integer
// models below. It is not a replacement for arbitrary JSON canonicalization.
func uploadCanonical(value any) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, ErrInvalid
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return nil, ErrInvalid
	}
	raw, err = json.Marshal(fields)
	if err != nil {
		return nil, ErrInvalid
	}
	return raw, nil
}

func uploadConfirmation(raw, manifest, archive []byte) (DeviceConfirmation, error) {
	var zero DeviceConfirmation
	if len(raw) < 1 || len(raw) > MaxDocumentBytes || len(manifest) < 1 || len(manifest) > MaxManifestBytes ||
		len(archive) < 22 || len(archive) > MaxArchiveBytes {
		return zero, ErrInvalid
	}
	confirmation, err := DecodeDeviceConfirmation(raw)
	if err != nil {
		return zero, ErrInvalid
	}
	canonical, err := uploadCanonical(confirmation)
	if err != nil || !bytes.Equal(raw, canonical) || confirmation.ArchiveBytes != len(archive) ||
		confirmation.ZIPSHA256 != hash(archive) || confirmation.ManifestSHA256 != hash(manifest) {
		return zero, ErrInvalid
	}
	return confirmation, nil
}

// ParseUpload validates fixed framing and exact declared hashes only. Full
// VerifyRemoteFrame and the original trusted CONFIG/POLICY/current authority
// checks remain separate mandatory server barriers. No ZIP decompression occurs.
func ParseUpload(raw []byte) (UploadParts, error) {
	var zero UploadParts
	if len(raw) < UploadHeaderBytes || len(raw) > MaxUploadBytes || string(raw[:8]) != uploadMagic ||
		binary.BigEndian.Uint16(raw[8:10]) != 1 || binary.BigEndian.Uint16(raw[10:12]) != 0 {
		return zero, ErrInvalid
	}
	c := uint64(binary.BigEndian.Uint32(raw[12:16]))
	m := uint64(binary.BigEndian.Uint32(raw[16:20]))
	z := uint64(binary.BigEndian.Uint32(raw[20:24]))
	// Sum in uint64 before any int conversion; lengths never select allocations.
	if c < 1 || c > MaxDocumentBytes || m < 1 || m > MaxManifestBytes || z < 22 || z > MaxArchiveBytes ||
		UploadHeaderBytes+c+m+z != uint64(len(raw)) {
		return zero, ErrInvalid
	}
	ce := UploadHeaderBytes + int(c)
	me := ce + int(m)
	ze := me + int(z)
	confirmationBytes := raw[UploadHeaderBytes:ce:ce]
	manifest, archive := raw[ce:me:me], raw[me:ze:ze]
	confirmation, err := uploadConfirmation(confirmationBytes, manifest, archive)
	if err != nil {
		return zero, err
	}
	return UploadParts{confirmation, confirmationBytes, manifest, archive}, nil
}

// WriteUpload validates before the first write, then emits exactly four
// bounded segments. It never concatenates or encodes ZIP bytes as a String.
// A partial write is an error, never a second framing interpretation.
func WriteUpload(w io.Writer, confirmation, manifest, archive []byte) error {
	if w == nil {
		return ErrInvalid
	}
	if _, err := uploadConfirmation(confirmation, manifest, archive); err != nil {
		return err
	}
	var header [UploadHeaderBytes]byte
	copy(header[:8], uploadMagic)
	binary.BigEndian.PutUint16(header[8:10], 1)
	binary.BigEndian.PutUint32(header[12:16], uint32(len(confirmation)))
	binary.BigEndian.PutUint32(header[16:20], uint32(len(manifest)))
	binary.BigEndian.PutUint32(header[20:24], uint32(len(archive)))
	for _, part := range [][]byte{header[:], confirmation, manifest, archive} {
		n, err := w.Write(part)
		if err != nil {
			return err
		}
		if n != len(part) {
			return io.ErrShortWrite
		}
	}
	return nil
}

// UploadHash is the existing DPoP req_hash: SHA-256/base64url of the entire
// exact frame, including header and all three segments. Hashing uses the same
// writer as encoding without building a second ZIP-sized buffer. Fresh DPoP
// nonce/JTI/signature bytes are outside this immutable upload body.
func UploadHash(confirmation, manifest, archive []byte) (string, error) {
	digest := sha256.New()
	if err := WriteUpload(digest, confirmation, manifest, archive); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(digest.Sum(nil)), nil
}

// UploadReceipt is a wire assertion of durable acceptance, not a signed
// assertion or storage mutation. It deliberately has no archive locator,
// target/key/operator identity, ciphertext key ID or retention deadline.
type UploadReceipt struct {
	SchemaVersion int    `json:"schemaVersion"`
	Action        string `json:"action"`
	CommandID     string `json:"commandId"`
	RequestHash   string `json:"requestHash"`
	State         string `json:"state"`
	UploadHash    string `json:"uploadHash"`
	AcceptedAtMs  int64  `json:"acceptedAtMs"`
}

func (UploadReceipt) String() string   { return "SupportArchiveUploadReceipt([unverified,redacted])" }
func (UploadReceipt) GoString() string { return "SupportArchiveUploadReceipt([unverified,redacted])" }
func (r UploadReceipt) Validate() error {
	if r.SchemaVersion != 1 || r.Action != UploadAction || r.State != UploadStored ||
		!ciphertextDigestID.MatchString(r.CommandID) || !ciphertextDigestID.MatchString(r.RequestHash) ||
		!ciphertextDigestID.MatchString(r.UploadHash) || !authorizationTime(r.AcceptedAtMs) {
		return ErrInvalid
	}
	return nil
}
func EncodeUploadReceipt(r UploadReceipt) ([]byte, error) {
	if r.Validate() != nil {
		return nil, ErrInvalid
	}
	raw, err := uploadCanonical(r)
	if err != nil || len(raw) > MaxUploadReceiptBytes {
		return nil, ErrInvalid
	}
	return raw, nil
}
func DecodeUploadReceipt(raw []byte) (UploadReceipt, error) {
	var r UploadReceipt
	if len(raw) < 1 || len(raw) > MaxUploadReceiptBytes || identity.Decode(raw, &r, true) != nil || r.Validate() != nil {
		return UploadReceipt{}, ErrInvalid
	}
	exact, err := EncodeUploadReceipt(r)
	if err != nil || !bytes.Equal(exact, raw) {
		return UploadReceipt{}, ErrInvalid
	}
	return r, nil
}

// ValidateUploadReceipt correlates the exact submitted body and trusted
// original permit/time window. Callers supply an independently verified
// issued/expiry window and freshly sampled trusted now, never receipt time.
// It does not authenticate the server, current session or original authority.
// Even exact retries fail at expiry; successful retry returns the stored first
// receipt/acceptedAt, not a receipt generated from the retry clock.
func ValidateUploadReceipt(r UploadReceipt, body []byte, issuedAtMs, expiresAtMs, nowMs int64) error {
	parts, err := ParseUpload(body)
	if err != nil || r.Validate() != nil || !authorizationTime(issuedAtMs) || !authorizationTime(expiresAtMs) ||
		!authorizationTime(nowMs) || issuedAtMs >= expiresAtMs || nowMs < issuedAtMs || nowMs >= expiresAtMs ||
		r.CommandID != parts.Confirmation.CommandID || r.RequestHash != parts.Confirmation.RequestHash ||
		r.UploadHash != identity.Hash(body) || r.AcceptedAtMs < issuedAtMs || r.AcceptedAtMs >= expiresAtMs || r.AcceptedAtMs > nowMs {
		return ErrInvalid
	}
	return nil
}
