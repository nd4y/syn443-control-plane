package enrollment

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

const acceptMeasurementScope = "X-SYN443-Accept-Measurement-Scope"
const measurementScopeHeader = "X-SYN443-Measurement-Scope"

// A recipient cannot guess approval groups or compare scope values with a
// second device. Rotation of the server key starts fresh measurement history.
func (s *Store) measurementScope(device, thumbprint, grant, lineage string) string {
	raw, err := hex.DecodeString(lineage)
	if err != nil || len(raw) != sha256.Size || hex.EncodeToString(raw) != lineage ||
		len(s.measurementKey) != sha256.Size || device == "" || thumbprint == "" || grant == "" {
		return ""
	}
	mac := hmac.New(sha256.New, s.measurementKey)
	mac.Write([]byte(strings.Join([]string{device, thumbprint, grant, lineage}, "\x00")))
	return hex.EncodeToString(mac.Sum(nil))
}

func measurementAAD(device string, revision int64, bundle string) string {
	return "publication-measurement/v1/" + device + "/" + formatInt(revision) + "/" + identity.Hash([]byte(bundle))
}
