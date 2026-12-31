package configuration

import (
	"encoding/json"
	"strings"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/overlay"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

// NetBirdNode names an administratively assigned resource, never credentials or
// SDK state. The independent broker still validates the live account/resource
// grants and replaces its own addressed reference before signing a policy.
// Direct describes the underlay; peer P2P/relay choice remains SDK fallback.
type NetBirdNode struct {
	Tag                     string `json:"tag"`
	OverlayID               string `json:"overlayId"`
	ResourceID              string `json:"resourceId"`
	NetworkID               string `json:"networkId"`
	IdentityEpoch           int64  `json:"identityEpoch"`
	ManagementURL           string `json:"managementUrl"`
	Hostname                string `json:"hostname,omitempty"`
	DirectICETimeoutSeconds int    `json:"directIceTimeoutSeconds,omitempty"`
	Mode                    string `json:"mode"`
	Detour                  string `json:"detour,omitempty"`
	RestrictedDetour        string `json:"restrictedDetour,omitempty"`
	DirectReturnIPv4        string `json:"directReturnIPv4,omitempty"`
}

func (NetBirdNode) String() string   { return "ConfigurationNetBird([redacted])" }
func (NetBirdNode) GoString() string { return "ConfigurationNetBird([redacted])" }

// An explicitly empty or null option must fail before a draft or graph is
// re-encoded with omitempty. A restricted underlay never replaces a detour.
func (n *NetBirdNode) UnmarshalJSON(raw []byte) error {
	type wire NetBirdNode
	var decoded wire
	if identity.DecodeConfiguration(raw, &decoded) != nil {
		return ErrInvalid
	}
	var members map[string]json.RawMessage
	if json.Unmarshal(raw, &members) != nil {
		return ErrInvalid
	}
	next := NetBirdNode(decoded)
	if _, present := members["detour"]; present && next.Mode == "direct" {
		return ErrInvalid
	}
	if _, present := members["directIceTimeoutSeconds"]; present && !next.validDirectICETimeout() {
		return ErrInvalid
	}
	if _, present := members["restrictedDetour"]; present {
		if _, fixed := members["detour"]; fixed || !next.validRestrictedDetour() {
			return ErrInvalid
		}
	}
	// Presence authorizes a probe of this peer's management origin only.
	// Reject null and empty values before omitempty can erase the distinction.
	if _, present := members["directReturnIPv4"]; present && (next.DirectReturnIPv4 == "" || next.validate() != nil) {
		return ErrInvalid
	}
	*n = next
	return nil
}

func (n NetBirdNode) validDirectICETimeout() bool {
	return n.Mode == "direct" && n.DirectICETimeoutSeconds >= 2 && n.DirectICETimeoutSeconds <= 30
}

func (n NetBirdNode) validRestrictedDetour() bool {
	return n.Mode == "direct" && n.Detour == "" && graphTag(n.RestrictedDetour) && n.RestrictedDetour != n.Tag
}

// A direct peer with a restricted alternative must fit the bounds of the
// longer path even when its current physical underlay is direct.
func (n NetBirdNode) underlayDetour() string {
	if n.Mode == "vless" {
		return n.Detour
	}
	return n.RestrictedDetour
}

func (n NetBirdNode) validate() error {
	origin, e := overlay.ManagementOrigin(n.ManagementURL)
	if e != nil || origin != n.ManagementURL || !graphTag(n.Tag) || !id.MatchString(n.OverlayID) || !id.MatchString(n.ResourceID) || !id.MatchString(n.NetworkID) || n.IdentityEpoch < 1 || n.IdentityEpoch > 9007199254740991 {
		return ErrInvalid
	}
	if n.Hostname != "" && (len(n.Hostname) > 63 || strings.Contains(n.Hostname, ".") || !networkHost(n.Hostname, false)) {
		return ErrInvalid
	}
	if n.DirectICETimeoutSeconds != 0 && !n.validDirectICETimeout() {
		return ErrInvalid
	}
	if n.RestrictedDetour != "" && !n.validRestrictedDetour() {
		return ErrInvalid
	}
	if n.DirectReturnIPv4 != "" && (n.RestrictedDetour == "" || !policy.ValidNetBirdReturnTarget(n.ManagementURL, n.DirectReturnIPv4)) {
		return ErrInvalid
	}
	if n.Mode != "direct" && n.Mode != "vless" || n.Mode == "direct" && n.Detour != "" || n.Mode == "vless" && (!graphTag(n.Detour) || n.Detour == n.Tag) {
		return ErrInvalid
	}
	return nil
}

func (n NetBirdNode) outbound() map[string]any {
	result := map[string]any{"type": "netbird", "tag": n.Tag, "connection_mode": n.Mode, "management_url": n.ManagementURL,
		"managed": map[string]any{"overlayId": n.OverlayID, "resourceId": n.ResourceID, "networkId": n.NetworkID, "identityEpoch": n.IdentityEpoch, "setupReference": "", "setupVersion": 0}}
	if n.Hostname != "" {
		result["hostname"] = n.Hostname
	}
	if n.DirectICETimeoutSeconds != 0 {
		result["direct_ice_timeout_seconds"] = n.DirectICETimeoutSeconds
	}
	if n.Mode == "vless" {
		result["detour"] = n.Detour
	}
	if n.RestrictedDetour != "" {
		result["restricted_detour"] = n.RestrictedDetour
	}
	if n.DirectReturnIPv4 != "" {
		result["direct_return_ipv4"] = n.DirectReturnIPv4
	}
	return result
}

// Match the native adapter: every selectable branch of an emergency underlay
// must end at VLESS. A direct/HTTP/SSH branch or a cycle must never create an
// implicit physical escape. Inspect emitted nodes, including expanded chains.
func netbirdVLESSDetour(outbounds []json.RawMessage, tag string) error {
	nodes := map[string]map[string]json.RawMessage{}
	for _, raw := range outbounds {
		var node map[string]json.RawMessage
		var name string
		if json.Unmarshal(raw, &node) != nil || json.Unmarshal(node["tag"], &name) != nil {
			return ErrInvalid
		}
		nodes[name] = node
	}
	visiting, checked := map[string]bool{}, map[string]bool{}
	var visit func(string, int) error
	visit = func(name string, depth int) error {
		node, ok := nodes[name]
		var kind string
		if !ok || depth > 16 || visiting[name] || json.Unmarshal(node["type"], &kind) != nil {
			return ErrInvalid
		}
		if kind == "vless" || checked[name] {
			return nil
		}
		if kind != "selector" && kind != "urltest" {
			return ErrUnsupportedChain
		}
		var members []string
		if json.Unmarshal(node["outbounds"], &members) != nil || len(members) < 1 || len(members) > 16 {
			return ErrInvalid
		}
		visiting[name] = true
		for _, member := range members {
			if e := visit(member, depth+1); e != nil {
				return e
			}
		}
		delete(visiting, name)
		checked[name] = true
		return nil
	}
	return visit(tag, 0)
}
