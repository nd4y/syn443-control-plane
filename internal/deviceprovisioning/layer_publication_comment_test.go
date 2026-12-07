package deviceprovisioning

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
)

func TestPublicationCommentClosedOptionalWire(t *testing.T) {
	const previous = `{"previewId":"abcdefghijklmnopqrstuvwxyz","ticket":"example"}`
	input, comment, err := decodeConfigurationPublish(json.RawMessage(previous))
	encoded, marshalErr := json.Marshal(input)
	if err != nil || marshalErr != nil || comment != "" || string(encoded) != previous {
		t.Fatal("omitting the comment changed the existing action", err, marshalErr)
	}

	aliased := strings.Replace(previous, "previewId", "PreviewID", 1)
	aliased = strings.TrimSuffix(aliased, "}") + `,"comment":"Synthetic note"}`
	if _, _, err := decodeConfigurationPublish(json.RawMessage(aliased)); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("new commented request admitted an alias of a required field")
	}

	prefix := strings.TrimSuffix(previous, "}")
	for _, test := range []struct {
		field string
		valid bool
	}{
		{`,"comment":"Synthetic note <b>literal</b>"`, true},
		{`,"comment":"` + strings.Repeat("é", 128) + `"`, true},
		{`,"comment":"` + strings.Repeat("é", 129) + `"`, false},
		{`,"comment":null`, false},
		{`,"comment":17`, false},
		{`,"comment":""`, false},
		{`,"comment":" leading"`, false},
		{`,"comment":"trailing\u00a0"`, false},
		{`,"comment":"newline\ninside"`, false},
		{`,"comment":"format\u202einside"`, false},
		{`,"comment":"separator\u2028inside"`, false},
		{`,"comment":"surrogate\ud800inside"`, false},
		{`,"Comment":"alternate casing"`, false},
		{`,"comment":"first","comment":"second"`, false},
		{`,"comment":"first","Comment":"second"`, false},
		{`,"originDevice":"untrusted"`, false},
	} {
		_, value, err := decodeConfigurationPublish(json.RawMessage(prefix + test.field + "}"))
		if (test.valid && (err != nil || value == "")) ||
			(!test.valid && (!errors.Is(err, enrollment.ErrDenied) || value != "")) {
			t.Errorf("incorrect comment admission for %q", test.field)
		}
	}
}
