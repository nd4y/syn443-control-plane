package binding

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var identifier = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

func ValidID(value string) bool { return identifier.MatchString(value) }

// Validate the exact metadata accepted by OutboundsV1 at the signing boundary.
// Unlike an owner template, the issued node must address a real credential.
func MaterializedV1(node map[string]json.RawMessage) bool {
	var origin string
	if json.Unmarshal(node["management_url"], &origin) != nil {
		return false
	}
	if _, err := ManagementOrigin(origin); err != nil {
		return false
	}
	var ref struct {
		OverlayID      string `json:"overlayId"`
		ResourceID     string `json:"resourceId"`
		NetworkID      string `json:"networkId"`
		IdentityEpoch  int64  `json:"identityEpoch"`
		SetupReference string `json:"setupReference"`
		SetupVersion   int64  `json:"setupVersion"`
	}
	if json.Unmarshal(node["managed"], &ref) != nil || !ValidID(ref.OverlayID) || !ValidID(ref.ResourceID) || !ValidID(ref.NetworkID) ||
		ref.IdentityEpoch < 1 || ref.IdentityEpoch > 9007199254740991 || ref.SetupVersion < 1 || ref.SetupVersion > 9007199254740991 || len(ref.SetupReference) != 43 {
		return false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(ref.SetupReference)
	return err == nil && len(decoded) == 32 && base64.RawURLEncoding.EncodeToString(decoded) == ref.SetupReference
}

func ManagementOrigin(raw string) (string, error) {
	if len(raw) < 1 || len(raw) > 2048 {
		return "", ErrUnsupported
	}
	for _, r := range raw {
		if r < 33 || r > 126 {
			return "", ErrUnsupported
		}
	}
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(raw, "#") || u.RawPath != "" || u.Path != "" && u.Path != "/" || strings.HasSuffix(u.Host, ":") {
		return "", ErrUnsupported
	}
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, "%") {
		return "", ErrUnsupported
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	port := u.Port()
	if port != "" {
		n, e := strconv.Atoi(port)
		if e != nil || n < 1 || n > 65535 {
			return "", ErrUnsupported
		}
		if n == 443 {
			port = ""
		} else {
			port = strconv.Itoa(n)
		}
	}
	if port != "" {
		host += ":" + port
	}
	return "https://" + host, nil
}
