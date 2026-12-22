package policy

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/nd4y/syn443-control-plane/internal/overlay/binding"
	"github.com/nd4y/syn443-control-plane/internal/subscriptions"
)

// NetBirdRestricted binds an explicit fallback to one managed direct peer.
// Supporting direct and VLESS separately never authorizes an automatic switch.
const NetBirdRestricted = "netbird.restricted.v1"

// ValidNetBirdReturnTarget shares the wire validator with the configuration compiler.
func ValidNetBirdReturnTarget(origin, address string) bool {
	return binding.ValidNetBirdReturnTarget(origin, address)
}

var restrictedHost = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

func restrictedTag(tag string) bool {
	return binding.ValidID(tag) && tag != "direct" && !strings.HasPrefix(tag, "syn443_")
}

func validRestrictedPlan(root map[string]json.RawMessage, nodes []map[string]json.RawMessage, caps map[string]bool) bool {
	// OutboundsV1 has already checked aliases, local fields and the single
	// managed identity. The broker may still need to fill the setup reference.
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
			case "type", "tag", "managed", "management_url", "connection_mode", "restricted_detour", "direct_return_ipv4":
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
		if !restrictedTCPExit(root["outbounds"], detour) {
			return false
		}
		marked = true
	}
	return marked == caps[NetBirdRestricted]
}

// Depth counts dependency edges from the peer. Physical hops include the
// peer itself, so only three more proxies fit in its underlay.
type restrictedPath struct {
	height, hops              int
	tcp, udp, ipv4Only, vless bool
}

var restrictedDependencyTag = regexp.MustCompile(`^[A-Za-z0-9_-]{1,256}$`)

// Recheck the whole reachable underlay for offline signing, even when the
// configuration compiler was not involved. A selector may appear both as a
// prefix and as an exit. Cache its capabilities, not a role-specific verdict.
func restrictedTCPExit(raw json.RawMessage, start string) bool {
	value, err := subscriptions.DecodeJSON(raw)
	nodes, ok := value.([]any)
	if err != nil || !ok || len(nodes) == 0 || len(nodes) > 64 {
		return false
	}
	byTag := make(map[string]map[string]any, len(nodes))
	for _, entry := range nodes {
		node, _ := entry.(map[string]any)
		tag, _ := node["tag"].(string)
		if !restrictedDependencyTag.MatchString(tag) || byTag[tag] != nil {
			return false
		}
		byTag[tag] = node
	}
	cache := map[string]restrictedPath{}
	var visit func(string, int) restrictedPath
	visit = func(tag string, depth int) restrictedPath {
		if depth > 16 || byTag[tag] == nil {
			return restrictedPath{}
		}
		if path, seen := cache[tag]; seen {
			return path
		}
		cache[tag] = restrictedPath{} // A back edge cannot prove a path.
		node := byTag[tag]
		kind, _ := node["type"].(string)
		path := restrictedPath{height: 1, tcp: true, udp: true}
		switch kind {
		case "direct":
			if tag != "direct" || len(node) != 2 {
				return restrictedPath{}
			}
		case "selector":
			members := restrictedMembers(node)
			if len(members) == 0 {
				return restrictedPath{}
			}
			path.vless = true
			for _, member := range members {
				child := visit(member, depth+1)
				if child.height == 0 {
					return restrictedPath{}
				}
				path.height = max(path.height, child.height+1)
				path.hops = max(path.hops, child.hops)
				path.tcp = path.tcp && child.tcp
				path.udp = path.udp && child.udp
				path.ipv4Only = path.ipv4Only || child.ipv4Only
				path.vless = path.vless && child.vless
			}
		case "vless", "http", "socks", "ssh":
			// This decoded copy is private. Validate the profile without
			// its graph edge, exactly as for an issued adaptive outbound.
			detour, present := node["detour"]
			delete(node, "detour")
			if subscriptions.ValidateOutbound(node) != nil {
				return restrictedPath{}
			}
			path.hops = 1
			path.vless = kind == "vless"
			path.tcp = node["network"] != "udp"
			path.ipv4Only = kind == "socks" && (node["version"] == "4" || node["version"] == "4a")
			path.udp = path.vless && node["network"] != "tcp" || kind == "socks" && !path.ipv4Only
			if present {
				name, _ := detour.(string)
				prefix := visit(name, depth+1)
				if prefix.height == 0 || !prefix.carries(node) {
					return restrictedPath{}
				}
				path.height += prefix.height
				path.hops += prefix.hops
				path.udp = path.udp && (path.vless || prefix.udp)
			}
		default:
			// No other SDK, adaptive owner or URL-test group can carry
			// traffic for the managed adaptive NetBird underlay.
			return restrictedPath{}
		}
		if path.height > 16 || path.hops > 3 {
			return restrictedPath{}
		}
		cache[tag] = path
		return path
	}
	path := visit(start, 1)
	return path.vless && path.tcp
}

func restrictedMembers(node map[string]any) []string {
	for key := range node {
		switch key {
		case "tag", "type", "outbounds", "default":
		case "interrupt_exist_connections":
			if _, ok := node[key].(bool); !ok {
				return nil
			}
		default:
			return nil
		}
	}
	raw, _ := node["outbounds"].([]any)
	if len(raw) == 0 || len(raw) > 16 {
		return nil
	}
	seen := map[string]bool{}
	members := make([]string, len(raw))
	for i, entry := range raw {
		name, _ := entry.(string)
		if name == "" || seen[name] {
			return nil
		}
		seen[name] = true
		members[i] = name
	}
	if def, present := node["default"]; present {
		name, _ := def.(string)
		if !seen[name] {
			return nil
		}
	}
	return members
}

// Match the compiler's carrier check. XHTTP with first ALPN h3 uses UDP
// unless REALITY selects HTTP/2. A separate download leg is unsupported
// in the adaptive profile schema and is rejected by ValidateOutbound.
func (p restrictedPath) carries(node map[string]any) bool {
	server, _ := node["server"].(string)
	if p.ipv4Only && strings.Contains(server, ":") {
		return false
	}
	transport, _ := node["transport"].(map[string]any)
	tls, _ := node["tls"].(map[string]any)
	reality, _ := tls["reality"].(map[string]any)
	if transport["type"] == "xhttp" && tls["enabled"] == true && reality["enabled"] != true {
		first, _ := tls["alpn"].(string)
		if protocols, ok := tls["alpn"].([]any); ok && len(protocols) > 0 {
			first, _ = protocols[0].(string)
		}
		if first == "h3" {
			return p.udp
		}
	}
	return p.tcp
}
