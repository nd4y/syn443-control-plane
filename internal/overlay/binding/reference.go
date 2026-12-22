package binding

import (
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/nd4y/syn443-control-plane/internal/egress"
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

// net/url accepts some authorities for which Android URI.host is null.
// Match the Android label rules without changing the signed spelling of
// addresses (including a final DNS dot and expanded IPv6 literals).
var hostLabel = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)

func validManagementHost(host string, bracketed bool) bool {
	if bracketed {
		ip, err := netip.ParseAddr(host)
		return err == nil && ip.Is6() && ip.Zone() == ""
	}
	labels := strings.Split(strings.TrimSuffix(host, "."), ".")
	for _, label := range labels {
		if !hostLabel.MatchString(label) || strings.HasSuffix(label, "-") {
			return false
		}
	}
	if len(labels) == 1 || labels[len(labels)-1][0] >= 'a' {
		return true
	}
	// A numeric final label is valid only in a four-octet IPv4 address.
	if len(labels) != 4 || strings.HasSuffix(host, ".") {
		return false
	}
	for _, label := range labels {
		if _, err := strconv.ParseUint(label, 10, 8); err != nil {
			return false
		}
	}
	return true
}

func ManagementOrigin(raw string) (string, error) {
	// url.Parse folds the scheme to lowercase. Android checks the original.
	if len(raw) > 2048 || !strings.HasPrefix(raw, "https://") || strings.Contains(raw, "%") {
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
	if !validManagementHost(host, strings.HasPrefix(u.Host, "[")) {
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

// ValidNetBirdReturnTarget permits a numeric dial target only for the same
// signed HTTPS origin. Keep the DNS name for TLS, without resolving it here.
func ValidNetBirdReturnTarget(origin, address string) bool {
	if canonical, err := ManagementOrigin(origin); err != nil || canonical != origin {
		return false
	}
	// ManagementOrigin also supports legacy IP literals, ports and hostnames
	// with underscores or a final dot. None are valid for a direct probe.
	host := strings.TrimPrefix(origin, "https://")
	if len(host) > 253 || strings.ContainsAny(host, ":_") || strings.HasSuffix(host, ".localhost") {
		return false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
	}
	if len(labels) < 2 || labels[len(labels)-1][0] < 'a' {
		return false
	}
	ip, err := netip.ParseAddr(address)
	return err == nil && ip.Is4() && egress.PublicIP(ip)
}
