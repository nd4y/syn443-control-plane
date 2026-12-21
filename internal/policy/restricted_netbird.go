package policy

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/nd4y/syn443-control-plane/internal/overlay/binding"
)

// NetBirdRestricted binds an explicit fallback to one managed direct peer.
// Supporting direct and VLESS separately never authorizes an automatic switch.
const NetBirdRestricted = "netbird.restricted.v1"

var restrictedHost = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

func restrictedTag(tag string) bool {
	return binding.ValidID(tag) && tag != "direct" && !strings.HasPrefix(tag, "syn443_")
}

func validRestrictedPlan(root map[string]json.RawMessage, nodes []map[string]json.RawMessage, caps map[string]bool) bool {
	// OutboundsV1 has already checked aliases, local fields and the single
	// managed identity. The broker may still need to fill the setup reference.
	for key := range root {
		if binding.IsRestrictedDetour(key) {
			return false
		}
	}
	marked := false
	for _, node := range nodes {
		raw, present := node["restricted_detour"]
		if !present {
			continue
		}
		if marked || !caps[CellularDetectionCapability] || !caps[binding.CredentialCapability] ||
			!caps["netbird.direct"] || !caps["netbird.vless"] {
			return false
		}
		for k := range node {
			switch k {
			case "type", "tag", "managed", "management_url", "connection_mode", "restricted_detour":
			case "hostname":
				var h string
				if json.Unmarshal(node[k], &h) != nil || !restrictedHost.MatchString(h) {
					return false
				}
			case "direct_ice_timeout_seconds":
				var n int
				if json.Unmarshal(node[k], &n) != nil || n < 2 || n > 30 {
					return false
				}
			default:
				return false
			}
		}
		var kind, tag, mode, detour, origin string
		if json.Unmarshal(node["type"], &kind) != nil || kind != binding.NetBirdWire || node["managed"] == nil ||
			json.Unmarshal(node["management_url"], &origin) != nil ||
			json.Unmarshal(node["tag"], &tag) != nil || !restrictedTag(tag) ||
			json.Unmarshal(node["connection_mode"], &mode) != nil || mode != "direct" ||
			json.Unmarshal(raw, &detour) != nil || !restrictedTag(detour) || detour == tag {
			return false
		}
		if canonical, err := binding.ManagementOrigin(origin); err != nil || canonical != origin {
			return false
		}
		if !restrictedTCPExit(nodes, detour) {
			return false
		}
		marked = true
	}
	return marked == caps[NetBirdRestricted]
}

// Recheck selection at the signing boundary, even for a supplied template.
// The compiler checks all carrier dependencies, the private hop budget and
// XHTTP download legs. Here every selectable final exit must speak VLESS TCP.
func restrictedTCPExit(nodes []map[string]json.RawMessage, start string) bool {
	byTag := make(map[string]map[string]json.RawMessage, len(nodes))
	for _, node := range nodes {
		var tag string
		if json.Unmarshal(node["tag"], &tag) != nil || tag == "" || byTag[tag] != nil {
			return false
		}
		byTag[tag] = node
	}
	// Cache the longest suffix, including shared subgraphs. Zero denotes a
	// current ancestor until its full set of descendants has been checked.
	levels := map[string]int{}
	var visit func(string) int
	visit = func(tag string) int {
		if height, ok := levels[tag]; ok {
			return height
		}
		node := byTag[tag]
		var kind string
		if json.Unmarshal(node["type"], &kind) != nil {
			return 0
		}
		if kind == "vless" {
			var network string
			if raw, ok := node["network"]; ok && (json.Unmarshal(raw, &network) != nil || network != "tcp") {
				return 0
			}
			return 1
		}
		if kind != "selector" && kind != "urltest" {
			return 0
		}
		var children []string
		if json.Unmarshal(node["outbounds"], &children) != nil || len(children) == 0 || len(children) > 16 {
			return 0
		}
		levels[tag] = 0
		longest := 0
		for _, child := range children {
			depth := visit(child)
			if depth == 0 || depth >= 16 {
				return 0
			}
			longest = max(longest, depth)
		}
		levels[tag] = longest + 1
		return levels[tag]
	}
	return visit(start) > 0
}
