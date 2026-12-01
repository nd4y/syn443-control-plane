package supportarchive

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"regexp"
	"strconv"
	"time"
)

const (
	ciphertextMagic   = "SYN443AR"
	ciphertextVersion = byte(1)
	ciphertextPurpose = "syn443/support-archive/ciphertext/v1"
)

var (
	ciphertextKeyID    = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	ciphertextDeviceID = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)
	ciphertextDigestID = regexp.MustCompile(`^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$`)
)

// CiphertextBinding is trusted immutable archive metadata. ExpiresAtMs is
// the envelope deadline; the upload deadline is independently authorized.
type CiphertextBinding struct {
	CommandID      string
	TargetDevice   string
	KeyThumbprint  string
	ApprovedSHA256 string
	ExpiresAtMs    int64
}

func (CiphertextBinding) String() string   { return "SupportArchiveCiphertextBinding([redacted])" }
func (CiphertextBinding) GoString() string { return "SupportArchiveCiphertextBinding([redacted])" }

func (b CiphertextBinding) valid(now time.Time) bool {
	return !now.Before(time.UnixMilli(1)) && !now.After(time.UnixMilli(maxWireInt)) &&
		ciphertextDigestID.MatchString(b.CommandID) && ciphertextDeviceID.MatchString(b.TargetDevice) &&
		ciphertextDigestID.MatchString(b.KeyThumbprint) && digest.MatchString(b.ApprovedSHA256) &&
		b.ExpiresAtMs > now.UnixMilli() && b.ExpiresAtMs <= maxWireInt
}

func (b CiphertextBinding) associatedData(header []byte) []byte {
	// The versioned header and all four string values have alphabets that
	// exclude the field delimiter. Expiry has one decimal representation.
	return []byte(ciphertextPurpose + "\x00" + string(header) + "\x00" + b.CommandID + "\x00" + b.TargetDevice +
		"\x00" + b.KeyThumbprint + "\x00" + b.ApprovedSHA256 + "\x00" + strconv.FormatInt(b.ExpiresAtMs, 10))
}

// CiphertextCodec owns exactly one configured key ID. A future key ring can
// supply another codec when opening an older stored envelope.
type CiphertextCodec struct {
	box    cipher.AEAD
	header []byte
}

func (*CiphertextCodec) String() string   { return "SupportArchiveCiphertextCodec([redacted])" }
func (*CiphertextCodec) GoString() string { return "SupportArchiveCiphertextCodec([redacted])" }

// Clone pins an initialized immutable codec without retaining a caller-owned
// struct or header slice. No key material or key selector is returned.
func (c *CiphertextCodec) Clone() (*CiphertextCodec, error) {
	if c == nil || c.box == nil || len(c.header) < 11 || len(c.header) > 74 {
		return nil, ErrInvalid
	}
	return &CiphertextCodec{box: c.box, header: bytes.Clone(c.header)}, nil
}

func NewCiphertextCodec(keyID string, rootKey []byte) (*CiphertextCodec, error) {
	if !ciphertextKeyID.MatchString(keyID) || len(rootKey) != 32 {
		return nil, ErrInvalid
	}
	key, err := hkdf.Key(sha256.New, rootKey, nil, ciphertextPurpose+"\x00"+keyID, 32)
	if err != nil {
		return nil, ErrInvalid
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrInvalid
	}
	box, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrInvalid
	}
	header := append([]byte(ciphertextMagic), ciphertextVersion, byte(len(keyID)))
	header = append(header, keyID...)
	return &CiphertextCodec{box: box, header: header}, nil
}

// Seal authenticates the exact approved preview and validates its remote
// projection before producing any ciphertext.
func (c *CiphertextCodec) Seal(raw, approvedManifest []byte, binding CiphertextBinding, now time.Time) ([]byte, error) {
	if c == nil || c.box == nil || !binding.valid(now) {
		return nil, ErrInvalid
	}
	if _, err := VerifyRemoteFrame(raw, binding.ApprovedSHA256, approvedManifest); err != nil {
		return nil, ErrInvalid
	}
	nonce := make([]byte, c.box.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, ErrInvalid
	}
	sealed := make([]byte, 0, len(c.header)+len(nonce)+len(raw)+c.box.Overhead())
	sealed = append(sealed, c.header...)
	sealed = append(sealed, nonce...)
	return c.box.Seal(sealed, nonce, raw, binding.associatedData(c.header)), nil
}

// Open authenticates the envelope and re-verifies its exact approved remote
// archive before returning plaintext in memory.
func (c *CiphertextCodec) Open(sealed, approvedManifest []byte, binding CiphertextBinding, now time.Time) ([]byte, error) {
	return c.open(sealed, approvedManifest, "", binding, now)
}

// OpenStored re-verifies a retained archive against the exact ZIP and manifest
// digests from its immutable server receipt. The manifest comes from the
// authenticated plaintext as part of the same validation. Callers must first
// establish current read authority, load the original receipt and clear the
// returned buffer when done.
func (c *CiphertextCodec) OpenStored(sealed []byte, approvedManifestSHA256 string, binding CiphertextBinding, now time.Time) ([]byte, error) {
	if !digest.MatchString(approvedManifestSHA256) {
		return nil, ErrInvalid
	}
	return c.open(sealed, nil, approvedManifestSHA256, binding, now)
}

func (c *CiphertextCodec) open(sealed, approvedManifest []byte, manifestSHA256 string, binding CiphertextBinding, now time.Time) ([]byte, error) {
	if c == nil || c.box == nil || !binding.valid(now) {
		return nil, ErrInvalid
	}
	nonceAt := len(c.header)
	dataAt := nonceAt + c.box.NonceSize()
	overhead := dataAt + c.box.Overhead()
	if len(sealed) < overhead+22 || len(sealed) > overhead+MaxArchiveBytes ||
		!bytes.Equal(sealed[:nonceAt], c.header) {
		return nil, ErrInvalid
	}
	raw, err := c.box.Open(nil, sealed[nonceAt:dataAt], sealed[dataAt:], binding.associatedData(c.header))
	if err != nil {
		return nil, ErrInvalid
	}
	if _, err := verifyFrame(raw, binding.ApprovedSHA256, approvedManifest, manifestSHA256, true); err != nil {
		clear(raw)
		return nil, ErrInvalid
	}
	return raw, nil
}
