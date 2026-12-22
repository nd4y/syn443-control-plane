package supportarchive

import (
	"bytes"
	"encoding/json"
)

const GetGrant = "support.archive.get"

// GetRequest identifies a single command on a device. Decoding does not grant
// permission to read its state, request a new archive or download its contents.
type GetRequest struct {
	CommandID    string `json:"commandId"`
	TargetDevice string `json:"targetDevice"`
}

func (GetRequest) String() string   { return "ArchiveGetRequest([redacted])" }
func (GetRequest) GoString() string { return "ArchiveGetRequest([redacted])" }

func (r GetRequest) Validate() error {
	if !ciphertextDigestID.MatchString(r.CommandID) || !ciphertextDeviceID.MatchString(r.TargetDevice) {
		return ErrInvalid
	}
	return nil
}

func DecodeGet(raw []byte) (GetRequest, error) {
	var value GetRequest
	if decodeAuthorization(raw, &value) != nil {
		return GetRequest{}, ErrInvalid
	}
	// The two validated fields are ASCII and declared in canonical key order.
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(raw, canonical) {
		return GetRequest{}, ErrInvalid
	}
	return value, nil
}
