// Package supportarchive verifies the framing and confirmed preview of the
// diagnostic ZIP emitted by Android. Remote verification also validates a
// closed set of Android content projections.
package supportarchive

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash/crc32"
	"regexp"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

const (
	MaxArchiveBytes   = 524288
	MaxManifestBytes  = 16384
	maxComponentBytes = 65536
	maxContentBytes   = 262144
	manifestName      = "manifest.json"
)

var (
	ErrInvalid = errors.New("invalid_support_archive")
	digest     = regexp.MustCompile("^[0-9a-f]{64}$")
	names      = [...]string{
		"versions.json", "capabilities.json", "effective-config.json", "health.json",
		"events.jsonl", "checks.json", "overlay.json", "crashes.json", "native-stacks.json",
	}
)

type component struct {
	Name, State, Reason, SHA256 string
	Bytes                       int
}

type manifest struct {
	Complete   bool
	Components [len(names)]component
}

type manifestWire struct {
	Version    int    `json:"schemaVersion"`
	Product    string `json:"product"`
	Complete   *bool  `json:"complete"`
	Components []struct {
		Name   string          `json:"name"`
		State  string          `json:"state"`
		Reason string          `json:"reason"`
		Bytes  *int            `json:"bytes"`
		SHA256 json.RawMessage `json:"sha256"`
	} `json:"components"`
}

type Frame struct {
	Bytes             int
	PresentComponents int
	Complete          bool
}

func (Frame) String() string   { return "SupportArchiveFrame([redacted])" }
func (Frame) GoString() string { return "SupportArchiveFrame([redacted])" }

func hash(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func componentIndex(name string) int {
	for i, allowed := range names {
		if allowed == name {
			return i
		}
	}
	return -1
}

func validReason(reason string) bool {
	switch reason {
	case "none", "unavailable", "unsupported", "over_limit", "invalid_source", "io_error", "projection_only":
		return true
	}
	return false
}

func decodeManifest(raw []byte, remote bool) (manifest, error) {
	var doc manifestWire
	if len(raw) == 0 || len(raw) > MaxManifestBytes || identity.Decode(raw, &doc, true) != nil ||
		doc.Version != 1 || doc.Product != "SYN443" || doc.Complete == nil || len(doc.Components) != len(names) {
		return manifest{}, ErrInvalid
	}
	out := manifest{Complete: *doc.Complete}
	total := 0
	complete := true
	for position, row := range doc.Components {
		i := componentIndex(row.Name)
		if i < 0 || out.Components[i].Name != "" || !validReason(row.Reason) ||
			row.Bytes == nil || *row.Bytes < 0 || *row.Bytes > maxComponentBytes {
			return manifest{}, ErrInvalid
		}
		part := component{Name: row.Name, State: row.State, Reason: row.Reason, Bytes: *row.Bytes}
		switch row.State {
		case "available", "truncated":
			if len(row.SHA256) == 0 || json.Unmarshal(row.SHA256, &part.SHA256) != nil || !digest.MatchString(part.SHA256) {
				return manifest{}, ErrInvalid
			}
		case "missing", "error":
			if part.Bytes != 0 || !bytes.Equal(row.SHA256, []byte("null")) {
				return manifest{}, ErrInvalid
			}
		default:
			return manifest{}, ErrInvalid
		}
		if remote && (i != position || !validRemoteManifestComponent(part)) {
			return manifest{}, ErrInvalid
		}
		complete = complete && part.State == "available" && part.Reason == "none"
		total += part.Bytes
		out.Components[i] = part
	}
	if total > maxContentBytes || complete != out.Complete {
		return manifest{}, ErrInvalid
	}
	return out, nil
}

func get16(raw []byte, at int) uint16 { return binary.LittleEndian.Uint16(raw[at : at+2]) }
func get32(raw []byte, at int) uint32 { return binary.LittleEndian.Uint32(raw[at : at+4]) }

func directory(raw []byte) (int, int, error) {
	const endSize = 22
	end := len(raw) - endSize
	r := raw[end:]
	offset := uint64(get32(r, 16))
	size := uint64(get32(r, 12))
	count := int(get16(r, 10))
	if get32(r, 0) != 0x06054b50 || get16(r, 4) != 0 || get16(r, 6) != 0 || int(get16(r, 8)) != count ||
		count <= 1 || count > len(names)+1 || get16(r, 20) != 0 || offset+size != uint64(end) {
		return 0, 0, ErrInvalid
	}
	if size < uint64(count*(46+1)) || size > uint64(count*(46+len("effective-config.json"))) {
		return 0, 0, ErrInvalid
	}
	return int(offset), count, nil
}

func storedBody(raw []byte, cursor, directoryAt, limit int, file *zip.File) ([]byte, int, error) {
	if cursor+30 > directoryAt || file.Method != zip.Store || file.Flags&^0x800 != 0 || file.ReaderVersion >= 45 ||
		file.Comment != "" || len(file.Extra) != 0 || !file.Mode().IsRegular() ||
		file.CompressedSize64 != file.UncompressedSize64 || file.UncompressedSize64 > uint64(limit) {
		return nil, 0, ErrInvalid
	}
	head := raw[cursor : cursor+30]
	size := int(file.UncompressedSize64)
	start := cursor + 30 + len(file.Name)
	end := start + size
	if end > directoryAt || get32(head, 0) != 0x04034b50 || get16(head, 4) >= 45 || get16(head, 6) != file.Flags ||
		get16(head, 8) != zip.Store || get32(head, 14) != file.CRC32 || get32(head, 18) != uint32(size) ||
		get32(head, 22) != uint32(size) || int(get16(head, 26)) != len(file.Name) || get16(head, 28) != 0 ||
		!bytes.Equal(raw[cursor+30:start], []byte(file.Name)) {
		return nil, 0, ErrInvalid
	}
	offset, err := file.DataOffset()
	if err != nil || offset != int64(start) {
		return nil, 0, ErrInvalid
	}
	contents := raw[start:end]
	if crc32.ChecksumIEEE(contents) != file.CRC32 {
		return nil, 0, ErrInvalid
	}
	return contents, end, nil
}

// VerifyFrame validates stored entries and requires the exact approved archive
// digest and the same typed manifest the user previewed. It keeps no member
// data and cannot attest that a member is a safe diagnostic projection.
func VerifyFrame(raw []byte, previewHash string, previewManifest []byte) (Frame, error) {
	return verifyFrame(raw, previewHash, previewManifest, "", false)
}

// VerifyRemoteFrame additionally restricts each present member to a validated
// Android diagnostic projection and matches the original manifest bytes.
// It returns framing metadata only.
func VerifyRemoteFrame(raw []byte, previewHash string, previewManifest []byte) (Frame, error) {
	return verifyFrame(raw, previewHash, previewManifest, "", true)
}

// matchedManifest retrieves the bounded final entry after the archive hash and
// central directory were checked. The full frame scan still checks its actual
// position and every member. This returns only an in-memory slice of raw.
func matchedManifest(raw []byte, directoryAt int, file *zip.File, manifestSHA256 string) ([]byte, error) {
	if file.Name != manifestName || !digest.MatchString(manifestSHA256) {
		return nil, ErrInvalid
	}
	const localHeaderBytes = 30 + len(manifestName)
	offset, err := file.DataOffset()
	if err != nil || offset < int64(localHeaderBytes) || offset > int64(directoryAt) {
		return nil, ErrInvalid
	}
	body, end, err := storedBody(raw, int(offset)-localHeaderBytes, directoryAt, MaxManifestBytes, file)
	if err != nil || end != directoryAt || hash(body) != manifestSHA256 {
		return nil, ErrInvalid
	}
	return body, nil
}

func verifyFrame(raw []byte, previewHash string, previewManifest []byte, manifestSHA256 string, remote bool) (Frame, error) {
	if len(raw) < 22 || len(raw) > MaxArchiveBytes || !digest.MatchString(previewHash) || hash(raw) != previewHash {
		return Frame{}, ErrInvalid
	}
	directoryAt, count, err := directory(raw)
	if err != nil {
		return Frame{}, ErrInvalid
	}
	z, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil || len(z.File) != count || z.Comment != "" {
		return Frame{}, ErrInvalid
	}
	if manifestSHA256 != "" {
		previewManifest, err = matchedManifest(raw, directoryAt, z.File[count-1], manifestSHA256)
		if err != nil {
			return Frame{}, ErrInvalid
		}
	}
	expected, err := decodeManifest(previewManifest, remote)
	if err != nil {
		return Frame{}, ErrInvalid
	}
	present := 0
	cursor := 0
	centralSize := 0
	lastIndex := -1
	seen := [len(names)]bool{}
	for i, file := range z.File {
		centralSize += 46 + len(file.Name)
		if i == count-1 {
			if file.Name != manifestName {
				return Frame{}, ErrInvalid
			}
			body, end, err := storedBody(raw, cursor, directoryAt, MaxManifestBytes, file)
			actual, decodeErr := decodeManifest(body, remote)
			if err != nil || decodeErr != nil || end != directoryAt || actual != expected ||
				remote && !bytes.Equal(body, previewManifest) {
				return Frame{}, ErrInvalid
			}
			break
		}
		index := componentIndex(file.Name)
		if index < 0 || seen[index] || expected.Components[index].SHA256 == "" || remote && index <= lastIndex {
			return Frame{}, ErrInvalid
		}
		part := expected.Components[index]
		body, end, err := storedBody(raw, cursor, directoryAt, maxComponentBytes, file)
		if err != nil || len(body) != part.Bytes || hash(body) != part.SHA256 {
			return Frame{}, ErrInvalid
		}
		if remote {
			validate := remoteMemberValidators[file.Name]
			if validate == nil || !validate(body) {
				return Frame{}, ErrInvalid
			}
		}
		cursor = end
		lastIndex = index
		seen[index] = true
		present++
	}
	if directoryAt+centralSize+22 != len(raw) {
		return Frame{}, ErrInvalid
	}
	for i, part := range expected.Components {
		if seen[i] != (part.SHA256 != "") {
			return Frame{}, ErrInvalid
		}
	}
	return Frame{Bytes: len(raw), PresentComponents: present, Complete: expected.Complete}, nil
}
