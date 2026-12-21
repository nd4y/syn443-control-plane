package policy

import (
	"encoding/base64"
	"net/netip"
	"strings"

	"github.com/nd4y/syn443-control-plane/internal/egress"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

const CellularDetectionCapability = "network.cellular-detection.v1"

// CellularDetectionGrant bounds the authorized physical HTTPS 204 checks to
// one control and two distinct comparison targets.
type CellularDetectionGrant struct {
	Control     CellularProbeEndpoint   `json:"control"`
	Comparisons []CellularProbeEndpoint `json:"comparisons"`
}

type CellularProbeEndpoint struct {
	Address    string `json:"address"`
	Hostname   string `json:"hostname"`
	Port       int    `json:"port"`
	Path       string `json:"path"`
	SPKISHA256 string `json:"spkiSha256,omitempty"`
}

func (CellularDetectionGrant) String() string   { return "CellularDetectionGrant([redacted])" }
func (CellularDetectionGrant) GoString() string { return "CellularDetectionGrant([redacted])" }
func (CellularProbeEndpoint) String() string    { return "CellularProbeEndpoint([redacted])" }
func (CellularProbeEndpoint) GoString() string  { return "CellularProbeEndpoint([redacted])" }

func (g *CellularDetectionGrant) UnmarshalJSON(raw []byte) error {
	type wire CellularDetectionGrant
	var value wire
	var fields map[string]any
	if len(raw) > 4096 || identity.DecodeConfiguration(raw, &fields) != nil || len(fields) != 2 ||
		fields["control"] == nil || fields["comparisons"] == nil || identity.DecodeConfiguration(raw, &value) != nil ||
		!CellularDetectionGrant(value).Valid() {
		return identity.ErrInvalid
	}
	*g = CellularDetectionGrant(value)
	return nil
}

func (g CellularDetectionGrant) Valid() bool {
	if len(g.Comparisons) != 2 {
		return false
	}
	addresses := make(map[netip.Addr]bool, 3)
	names := make(map[string]bool, 3)
	for _, endpoint := range [...]CellularProbeEndpoint{g.Control, g.Comparisons[0], g.Comparisons[1]} {
		address, ok := endpoint.address()
		if !ok || addresses[address] || names[endpoint.Hostname] {
			return false
		}
		addresses[address] = true
		names[endpoint.Hostname] = true
	}
	return true
}

func (p CellularProbeEndpoint) address() (netip.Addr, bool) {
	addr, err := netip.ParseAddr(p.Address)
	if err != nil || addr.Zone() != "" || addr.Is4In6() || !egress.PublicIP(addr) ||
		p.Port < 1 || p.Port > 65535 || len(p.Hostname) > 253 || strings.HasSuffix(p.Hostname, ".localhost") ||
		!validCellularProbePath(p.Path) {
		return netip.Addr{}, false
	}
	labels := strings.Split(p.Hostname, ".")
	if len(labels) < 2 || strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		return netip.Addr{}, false
	}
	for _, label := range labels {
		if !homeDNSLabel.MatchString(label) {
			return netip.Addr{}, false
		}
	}
	if p.SPKISHA256 != "" {
		pin, err := base64.RawURLEncoding.Strict().DecodeString(p.SPKISHA256)
		if err != nil || len(pin) != 32 || base64.RawURLEncoding.EncodeToString(pin) != p.SPKISHA256 {
			return netip.Addr{}, false
		}
	}
	return addr, true
}

func validCellularProbePath(path string) bool {
	if len(path) == 0 || len(path) > 128 || path[0] != '/' || strings.Contains(path, "//") {
		return false
	}
	for _, segment := range strings.Split(path, "/") {
		if segment == "." || segment == ".." {
			return false
		}
		for _, c := range segment {
			if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && !strings.ContainsRune("-._~", c) {
				return false
			}
		}
	}
	return true
}

func (p *CellularProbeEndpoint) UnmarshalJSON(raw []byte) error {
	type wire CellularProbeEndpoint
	var value wire
	var fields map[string]any
	if identity.DecodeConfiguration(raw, &fields) != nil || fields["address"] == nil || fields["hostname"] == nil ||
		fields["port"] == nil || fields["path"] == nil || identity.DecodeConfiguration(raw, &value) != nil {
		return identity.ErrInvalid
	}
	if pin, present := fields["spkiSha256"]; present && (pin == nil || value.SPKISHA256 == "") {
		return identity.ErrInvalid
	}
	*p = CellularProbeEndpoint(value)
	return nil
}

func ValidCellularDetectionJSON(raw []byte) bool {
	var grant CellularDetectionGrant
	return len(raw) <= 4096 && identity.DecodeConfiguration(raw, &grant) == nil && grant.Valid()
}
