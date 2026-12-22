package main

import (
	"encoding/json"
	"io"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportchat"
)

type chatLimitsChange struct {
	ExpectedRevision int64                    `json:"expectedRevision"`
	Limits           supportchat.UploadLimits `json:"limits"`
}

func readChatLimitsChange(path string) (chatLimitsChange, error) {
	raw, err := enrollment.PrivateFile(path, 1024)
	if err != nil {
		return chatLimitsChange{}, err
	}
	var change chatLimitsChange
	if identity.DecodeOperatorDocument(raw, &change) != nil || change.ExpectedRevision < 1 || change.Limits.Validate() != nil {
		return chatLimitsChange{}, identity.ErrInvalid
	}
	return change, nil
}

func writeChatLimits(w io.Writer, revision int64, limits supportchat.UploadLimits) error {
	if revision < 1 || limits.Validate() != nil {
		return identity.ErrInvalid
	}
	return json.NewEncoder(w).Encode(struct {
		Revision int64                    `json:"revision"`
		Limits   supportchat.UploadLimits `json:"limits"`
	}{revision, limits})
}
