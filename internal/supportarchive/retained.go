package supportarchive

import (
	"archive/zip"
	"bytes"
	"time"
)

// OpenConfirmedStored binds an authenticated retained ZIP to its exact first
// confirmation and upload receipt. Inputs must remain unchanged during this call.
// The caller must independently authenticate the original rows, signatures and
// acceptance window, establish current read authority, and audit before release.
// This does not grant read access or renew the original upload permission.
// On success the caller owns and must clear the single decrypted ZIP buffer.
func (c *CiphertextCodec) OpenConfirmedStored(sealed, confirmationBytes, wireReceiptBytes []byte,
	binding CiphertextBinding, manifestSHA256 string, now time.Time) ([]byte, error) {
	confirmation, err := DecodeDeviceConfirmation(confirmationBytes)
	if err != nil {
		return nil, ErrInvalid
	}
	canonical, err := uploadCanonical(confirmation)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, confirmationBytes) || confirmation.CommandID != binding.CommandID ||
		confirmation.ZIPSHA256 != binding.ApprovedSHA256 || confirmation.ManifestSHA256 != manifestSHA256 {
		return nil, ErrInvalid
	}
	receipt, err := DecodeUploadReceipt(wireReceiptBytes)
	if err != nil || receipt.CommandID != confirmation.CommandID || receipt.RequestHash != confirmation.RequestHash ||
		receipt.AcceptedAtMs > now.UnixMilli() || receipt.AcceptedAtMs >= binding.ExpiresAtMs {
		return nil, ErrInvalid
	}
	raw, err := c.OpenStored(sealed, manifestSHA256, binding, now)
	if err != nil {
		return nil, ErrInvalid
	}
	keep := false
	defer func() {
		if !keep {
			clear(raw)
		}
	}()
	if len(raw) != confirmation.ArchiveBytes {
		return nil, ErrInvalid
	}
	// OpenStored already authenticated and fully validated this bounded archive.
	// Recover only its original manifest slice, without copying any ZIP member.
	directoryAt, count, err := directory(raw)
	if err != nil {
		return nil, ErrInvalid
	}
	reader, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil || len(reader.File) != count || reader.Comment != "" {
		return nil, ErrInvalid
	}
	manifest, err := matchedManifest(raw, directoryAt, reader.File[count-1], manifestSHA256)
	if err != nil {
		return nil, ErrInvalid
	}
	// UploadHash streams the exact original four segments through WriteUpload;
	// no concatenated frame or second ZIP-sized plaintext buffer is created.
	uploadHash, err := UploadHash(confirmationBytes, manifest, raw)
	if err != nil || uploadHash != receipt.UploadHash {
		return nil, ErrInvalid
	}
	keep = true
	return raw, nil
}
