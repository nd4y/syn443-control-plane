package configuration

import (
	"encoding/json"
	"net"
	"net/netip"
	"net/url"
	"slices"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/routecheck"
	"github.com/nd4y/syn443-control-plane/internal/routegraph"
)

// Only the dial target dictates the required address family. A domain can
// resolve to IPv4 even when a path, query or expected egress IP contains IPv6.
func checkNeedsIPv6(c OutboundCheck) bool {
	var host string
	switch c.Method {
	case "tcp", "ssh_banner":
		host, _, _ = net.SplitHostPort(c.Target)
	default:
		if u, err := url.Parse(c.Target); err == nil {
			host = u.Hostname()
		}
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Is6()
}

// Restrict only probes. An IPv4-only hop may still carry a later proxy
// to an IPv4 server, and disconnected catalogue entries are not exits.
func validateAdaptiveCheckPaths(outbounds []json.RawMessage, plans []OutboundCheckPlan, graph *routegraph.Graph, groups map[string]string, ipv4Only map[string]bool) error {
	managedIPv6 := make(map[string]bool, len(groups))
	for group, tag := range groups {
		managedIPv6[tag] = !graph.HasReachableExit(group, ipv4Only)
	}
	return validateConcreteCheckPaths(outbounds, plans, managedIPv6)
}

// validateConcreteCheckPaths derives path stability from actual engine nodes,
// not a profile flag. Membership in managedIPv6 identifies a managed root,
// while its value limits the family of targets that root may check.
func validateConcreteCheckPaths(outbounds []json.RawMessage, plans []OutboundCheckPlan, managedIPv6 map[string]bool) error {
	type node struct {
		Type      string          `json:"type"`
		Tag       string          `json:"tag"`
		Detour    string          `json:"detour"`
		Network   string          `json:"network"`
		URL       string          `json:"url"`
		UDPURL    json.RawMessage `json:"udp_url"`
		Transport json.RawMessage `json:"transport"`
		Version   string          `json:"version"`
		Members   []string        `json:"outbounds"`
	}
	nodes := map[string]node{}
	checkCarriers := false
	for _, raw := range outbounds {
		var n node
		if json.Unmarshal(raw, &n) != nil || n.Tag == "" {
			return ErrInvalid
		}
		if _, ok := nodes[n.Tag]; ok {
			return ErrInvalid
		}
		nodes[n.Tag] = n
		checkCarriers = checkCarriers || n.Type == "urltest" || n.UDPURL != nil || n.Transport != nil
	}
	if checkCarriers {
		rawNodes := make([]map[string]json.RawMessage, len(outbounds))
		for i, raw := range outbounds {
			if json.Unmarshal(raw, &rawNodes[i]) != nil {
				return ErrInvalid
			}
		}
		if !routecheck.ValidOutboundCarriers(rawNodes, len(plans) != 0) {
			return ErrInvalid
		}
	}
	// Recompute the exit family for both compiled and independently issued
	// engines. All alternatives must work. A proxy prefix dials the next hop
	// and does not constrain the address family of the last hop's destination.
	type probe struct {
		tag  string
		ipv6 bool
	}
	memo := map[probe]bool{}
	var supports func(string, bool) bool
	supports = func(tag string, ipv6 bool) bool {
		key := probe{tag, ipv6}
		if supported, done := memo[key]; done {
			return supported
		}
		memo[key] = false // A cycle cannot prove support.
		n := nodes[tag]
		switch n.Type {
		case "selector", "urltest":
			// The carrier walk above bounds every URLTest, even when
			// route_checks is absent and the static group can be wider.
			if len(n.Members) == 0 || n.Type == "selector" && len(n.Members) > 16 {
				return false
			}
			for _, member := range n.Members {
				if !supports(member, ipv6) {
					return false
				}
			}
		case "socks", "vless":
			if n.Network != "" && n.Network != "tcp" {
				return false
			}
			if n.Type == "socks" && ipv6 && !socksV5(n.Version) {
				return false
			}
		case "direct":
			if n.Detour != "" && !supports(n.Detour, ipv6) {
				return false
			}
		case "syn443-adaptive":
			if dual, ok := managedIPv6[tag]; !ok || ipv6 && !dual {
				return false
			}
		case "netbird":
			if ipv6 {
				return false
			}
		case "http", "ssh":
		default:
			return false
		}
		memo[key] = true
		return true
	}
	// URL tests run independently of route_checks, including in cloned groups.
	for _, n := range nodes {
		if n.Type != "urltest" {
			continue
		}
		if n.URL != "" && !validGroupProbeURL(n.URL) || !supports(n.Tag, checkNeedsIPv6(OutboundCheck{Target: n.URL})) {
			return ErrInvalid
		}
	}
	for _, p := range plans {
		// Optional and quorum branches still name checks the client may run.
		for _, check := range p.AllChecks() {
			if !supports(p.Outbound, checkNeedsIPv6(check)) {
				return ErrInvalid
			}
		}
		if p.Profile == nil {
			continue
		}
		if _, managed := managedIPv6[p.Outbound]; managed && nodes[p.Outbound].Type == "syn443-adaptive" {
			continue
		}
		seen := map[string]bool{}
		hops := 0
		for tag := p.Outbound; tag != ""; {
			n, ok := nodes[tag]
			if !ok || seen[tag] {
				return ErrInvalid
			}
			seen[tag] = true
			if len(seen) > 4 {
				return ErrInvalid
			}
			switch n.Type {
			case "direct":
				if n.Detour != "" {
					return ErrInvalid
				}
			case "http", "socks", "ssh":
				hops++
			case "vless":
				if n.Network == "udp" {
					return ErrInvalid
				}
				hops++
			default:
				return ErrInvalid
			}
			if hops > 4 {
				return ErrInvalid
			}
			tag = n.Detour
		}
	}
	return nil
}

// ValidateIssuedCheckPlans independently checks the raw issued-engine boundary
// even for a forged PreparedConfiguration that never called the compiler.
// Adaptive graph/intent checks remain in ValidateAdaptiveIssuedEngine.
func ValidateIssuedCheckPlans(raw []byte) error {
	var root map[string]json.RawMessage
	if len(raw) < 1 || len(raw) > 262144 || identity.DecodeConfiguration(raw, &root) != nil || root == nil {
		return ErrInvalid
	}
	checks, present := root["route_checks"]
	if _, ok := root["outbounds"]; !present && !ok {
		return nil
	}
	var outbounds []json.RawMessage
	if json.Unmarshal(root["outbounds"], &outbounds) != nil || len(outbounds) > 64 {
		return ErrInvalid
	}
	if !present {
		return validateConcreteCheckPaths(outbounds, nil, nil)
	}
	plans, e := routecheck.DecodePlans(checks)
	if e != nil || len(outbounds) < 1 {
		return ErrInvalid
	}
	seen, tags := map[string]bool{}, map[string]bool{}
	for _, raw := range outbounds {
		var node struct {
			Tag string `json:"tag"`
		}
		if json.Unmarshal(raw, &node) != nil || node.Tag == "" || tags[node.Tag] {
			return ErrInvalid
		}
		tags[node.Tag] = true
	}
	managed := map[string]bool{}
	if _, adaptive := root["adaptive_routes"]; adaptive {
		if ValidateAdaptiveIssuedEngine(raw) != nil {
			return ErrInvalid
		}
		for _, raw := range outbounds {
			var node struct {
				Type string `json:"type"`
				Tag  string `json:"tag"`
			}
			if json.Unmarshal(raw, &node) != nil {
				return ErrInvalid
			}
			if node.Type == "syn443-adaptive" {
				managed[node.Tag] = true
			}
		}
	}
	var selection map[string]bool
	if failover, ok := root["route_failover"]; ok {
		var group struct {
			Selector string   `json:"selector"`
			Members  []string `json:"members"`
		}
		if json.Unmarshal(failover, &group) != nil || group.Selector == "" || len(group.Members) < 2 || len(group.Members) > 8 {
			return ErrInvalid
		}
		// Confirm membership using the issued selector, not just the advisory list.
		matched := false
		for _, raw := range outbounds {
			var selector routeSelectorNode
			if json.Unmarshal(raw, &selector) != nil {
				return ErrInvalid
			}
			if selector.Tag == group.Selector {
				matched = selector.Kind == "selector" && slices.Equal(selector.Members, group.Members)
			}
		}
		if !matched {
			return ErrInvalid
		}
		selection = map[string]bool{group.Selector: true}
		for _, member := range group.Members {
			if member == "" || selection[member] {
				return ErrInvalid
			}
			selection[member] = true
		}
	}
	for _, p := range plans {
		if selection != nil && (p.Profile != nil || selection[p.Outbound] && p.ValidateIntent("INTERNAL") != nil) {
			return ErrInvalid
		}
		if !tags[p.Outbound] || seen[p.Outbound] {
			return ErrInvalid
		}
		seen[p.Outbound] = true
	}
	for tag := range selection {
		if !seen[tag] {
			return ErrInvalid
		}
	}
	return validateConcreteCheckPaths(outbounds, plans, managed)
}
