package supportarchive

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"regexp"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

const (
	DownloadAction      = "support.archive.download"
	DownloadPath        = "/v1/admin/support-archive/download"
	DownloadMediaType   = "application/zip"
	DownloadDisposition = `attachment; filename="syn443-support.zip"`
)

var downloadID = regexp.MustCompile(`^[A-Za-z0-9_-]{24,128}$`)

type DownloadRequest struct {
	Version   int    `json:"version"`
	Action    string `json:"action"`
	RequestID string `json:"requestId"`
	Payload   struct {
		TargetDevice string `json:"targetDevice"`
		CommandID    string `json:"commandId"`
	} `json:"payload"`
}

func (DownloadRequest) String() string   { return "ArchiveDownloadRequest([redacted])" }
func (DownloadRequest) GoString() string { return "ArchiveDownloadRequest([redacted])" }

func DecodeDownloadRequest(raw []byte) (DownloadRequest, error) {
	var r DownloadRequest
	if len(raw) < 2 || len(raw) > MaxDocumentBytes || identity.Decode(raw, &r, true) != nil ||
		r.Version != 1 || r.Action != DownloadAction || !downloadID.MatchString(r.RequestID) ||
		!downloadID.MatchString(r.Payload.TargetDevice) || len(r.Payload.CommandID) != 43 {
		return DownloadRequest{}, ErrInvalid
	}
	digest, err := base64.RawURLEncoding.Strict().DecodeString(r.Payload.CommandID)
	if err != nil || len(digest) != 32 || base64.RawURLEncoding.EncodeToString(digest) != r.Payload.CommandID {
		return DownloadRequest{}, ErrInvalid
	}
	canonical, err := json.Marshal(map[string]any{
		"action":    r.Action,
		"payload":   map[string]string{"commandId": r.Payload.CommandID, "targetDevice": r.Payload.TargetDevice},
		"requestId": r.RequestID,
		"version":   r.Version,
	})
	if err != nil || !bytes.Equal(canonical, raw) {
		return DownloadRequest{}, ErrInvalid
	}
	return r, nil
}
