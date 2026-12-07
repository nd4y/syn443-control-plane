package deviceprovisioning

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

const maxPublicationCommentBytes = 256

func validPublicationComment(comment string) bool {
	if len(comment) == 0 || len(comment) > maxPublicationCommentBytes || !utf8.ValidString(comment) || strings.TrimSpace(comment) != comment {
		return false
	}
	return strings.IndexFunc(comment, func(r rune) bool {
		return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) || r == utf8.RuneError
	}) < 0
}

func decodeConfigurationPublish(raw json.RawMessage) (configurationPublishInput, string, error) {
	var input struct {
		PreviewID string          `json:"previewId"`
		Ticket    string          `json:"ticket"`
		Comment   json.RawMessage `json:"comment,omitempty"`
	}
	if identity.DecodeConfiguration(raw, &input) != nil || !configurationRequestID.MatchString(input.PreviewID) || len(input.Ticket) > 90000 {
		return configurationPublishInput{}, "", enrollment.ErrDenied
	}
	var comment string
	if input.Comment != nil && (input.Ticket == "" || json.Unmarshal(input.Comment, &comment) != nil || !validPublicationComment(comment)) {
		return configurationPublishInput{}, "", enrollment.ErrDenied
	}
	return configurationPublishInput{PreviewID: input.PreviewID, Ticket: input.Ticket}, comment, nil
}

func publicationCommentAAD(device string, revision int64, hash string) string {
	return fmt.Sprintf("configuration-publication-comment/v1/%s/%d/%s", device, revision, hash)
}
