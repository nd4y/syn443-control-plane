package configuration

import (
	"encoding/json"
	"strings"
	"unicode"
)

// ValidateStaticMeshDNS rechecks the actual static engine bytes at issuance,
// independently of the producer of the prepared configuration. The caller has
// already checked the binding, outbound kinds, unique tags and path depth.
func ValidateStaticMeshDNS(root map[string]json.RawMessage) error {
	graph, err := staticMeshDNSGraph(root["outbounds"])
	if err != nil {
		return ErrInvalid
	}
	route, ok := adaptiveIssuedObject(root["route"])
	if !ok {
		return ErrInvalid
	}
	// Older broker documents can omit rules and the default route action,
	// or encode a single condition as a scalar. Normalize a validation copy
	// only. Unknown fields must still fail the issued-rule round trip.
	if _, exists := route["rules"]; !exists {
		route["rules"] = []any{}
	}
	rules, ok := route["rules"].([]any)
	if !ok || len(rules) > 129 {
		return ErrInvalid
	}
	for _, value := range rules {
		node, ok := value.(map[string]any)
		if !ok {
			return ErrInvalid
		}
		if _, exists := node["action"]; !exists {
			node["action"] = "route"
		}
		for _, key := range []string{"domain", "domain_suffix", "domain_keyword", "domain_regex", "ip_cidr", "package_name", "network", "port_range"} {
			if s, ok := node[key].(string); ok {
				node[key] = []string{s}
			}
		}
		if port, ok := node["port"].(json.Number); ok {
			node["port"] = []json.Number{port}
		}
	}
	normalized, err := json.Marshal(route)
	settings := NetworkSettings{DNSServers: make(map[string]DNSServer)}
	if err != nil || adaptiveIssuedRoute(normalized, graph, &settings) != nil {
		return ErrInvalid
	}
	if dns, exists := root["dns"]; exists && adaptiveIssuedDNS(dns, graph, &settings) != nil {
		return ErrInvalid
	}
	// Without DNS there is no proof for any declared mesh name. A bare
	// overlay final or a route to an IP prefix still needs no private DNS.
	return validateMeshDNS(graph, settings)
}

// A blank tag anywhere prevents the native bridge from identifying the owner
// of every numeric mesh resolver, even on an unrelated branch. Match both
// Go's TrimSpace and the JVM's additional whitespace control characters.
func validStaticMeshTag(tag string) bool {
	return len(tag) <= 256 && strings.TrimFunc(tag, func(r rune) bool {
		return unicode.IsSpace(r) || r >= 0x1c && r <= 0x1f
	}) != ""
}

// Static engines can include URL tests and broker-only NetBird nodes. Derive
// the transport capabilities needed by the shared issued route and DNS readers
// without requiring an adaptive catalogue or trusting producer metadata.
func staticMeshDNSGraph(raw []byte) (CompiledGraph, error) {
	graph := CompiledGraph{Capabilities: make(map[string]GraphCapability)}
	if json.Unmarshal(raw, &graph.Outbounds) != nil || len(graph.Outbounds) < 1 || len(graph.Outbounds) > 64 {
		return CompiledGraph{}, ErrInvalid
	}
	nodes := make(map[string]map[string]any, len(graph.Outbounds))
	for _, raw := range graph.Outbounds {
		node, ok := adaptiveIssuedObject(raw)
		tag, valid := adaptiveIssuedString(node, "tag", true)
		if !ok || !valid || !validStaticMeshTag(tag) || nodes[tag] != nil {
			return CompiledGraph{}, ErrInvalid
		}
		// validateMeshDNS and emitDNSServer read typed structs. Reject
		// alternate spellings that encoding/json could fold onto those
		// fields after the exact tag or membership was already checked.
		for key := range node {
			for _, field := range []string{"type", "tag", "outbounds", "default", "detour"} {
				if key != field && strings.EqualFold(key, field) {
					return CompiledGraph{}, ErrInvalid
				}
			}
		}
		nodes[tag] = node
	}
	var visit func(string, int) (GraphCapability, error)
	visit = func(tag string, depth int) (GraphCapability, error) {
		node := nodes[tag]
		if node == nil || depth > 16 {
			return GraphCapability{}, ErrInvalid
		}
		if cached, ok := graph.Capabilities[tag]; ok {
			return cached, nil
		}
		result := GraphCapability{TCP: true, UDP: true}
		detour, valid := adaptiveIssuedString(node, "detour", false)
		if !valid {
			return GraphCapability{}, ErrInvalid
		}
		switch node["type"] {
		case "direct":
			// A legacy direct wrapper does not add a proxy hop or restore
			// transports that are missing from its underlying path.
			if detour != "" {
				child, err := visit(detour, depth+1)
				if err != nil {
					return GraphCapability{}, ErrInvalid
				}
				result = child
			}
		case "netbird":
			result.IPv4Only = true
		case "selector", "urltest":
			members, ok := adaptiveIssuedStrings(node["outbounds"], 1, len(nodes))
			selected, valid := adaptiveIssuedString(node, "default", false)
			_, hasDefault := node["default"]
			if !ok || detour != "" || !valid || node["type"] == "urltest" && hasDefault {
				return GraphCapability{}, ErrInvalid
			}
			seen := make(map[string]bool, len(members))
			for _, member := range members {
				if seen[member] {
					return GraphCapability{}, ErrInvalid
				}
				seen[member] = true
				child, err := visit(member, depth+1)
				if err != nil {
					return GraphCapability{}, ErrInvalid
				}
				result.TCP = result.TCP && child.TCP
				result.UDP = result.UDP && child.UDP
				result.IPv4Only = result.IPv4Only || child.IPv4Only
			}
			if selected != "" && !seen[selected] {
				return GraphCapability{}, ErrInvalid
			}
		case "http", "socks", "ssh", "vless":
			result = graphProfile(node, map[string]bool{})
			if detour != "" {
				prefix, err := visit(detour, depth+1)
				if err != nil {
					return GraphCapability{}, ErrInvalid
				}
				var supported bool
				result, supported = extendProfile(prefix, result, node)
				if !supported {
					return GraphCapability{}, ErrInvalid
				}
			}
		default:
			return GraphCapability{}, ErrInvalid
		}
		graph.Capabilities[tag] = result
		return result, nil
	}
	for tag := range nodes {
		if _, err := visit(tag, 0); err != nil {
			return CompiledGraph{}, ErrInvalid
		}
	}
	return graph, nil
}
