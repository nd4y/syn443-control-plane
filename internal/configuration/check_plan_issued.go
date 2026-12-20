package configuration

import (
	"encoding/json"
	"net"
	"net/netip"
	"net/url"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/routecheck"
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

// validateConcreteCheckPaths derives path stability from actual engine nodes,
// not a profile flag. Managed roots are admitted only at the adaptive boundary;
// a static prefix cannot hide a variable managed detour.
func validateConcreteCheckPaths(outbounds []json.RawMessage, plans []OutboundCheckPlan, managed map[string]bool) error {
	type node struct {
		Type    string   `json:"type"`
		Tag     string   `json:"tag"`
		Detour  string   `json:"detour"`
		Network string   `json:"network"`
		Version string   `json:"version"`
		Members []string `json:"outbounds"`
	}
	nodes := map[string]node{}
	for _, raw := range outbounds {
		var n node
		if json.Unmarshal(raw, &n) != nil || n.Tag == "" {
			return ErrInvalid
		}
		if _, ok := nodes[n.Tag]; ok {
			return ErrInvalid
		}
		nodes[n.Tag] = n
	}
	// Recompute the exit family for both compiled and independently issued
	// engines. All alternatives must work. A proxy prefix dials the next hop
	// and does not constrain the address family of the last hop's destination.
	ipv6 := map[string]bool{}
	var supportsIPv6 func(string) bool
	supportsIPv6 = func(tag string) bool {
		if supported, done := ipv6[tag]; done {
			return supported
		}
		ipv6[tag] = false // A cycle cannot prove support.
		n := nodes[tag]
		switch n.Type {
		case "selector", "urltest":
			if len(n.Members) == 0 || len(n.Members) > 16 {
				return false
			}
			for _, member := range n.Members {
				if !supportsIPv6(member) {
					return false
				}
			}
		case "socks":
			if !socksV5(n.Version) {
				return false
			}
		case "direct":
			if n.Detour != "" && !supportsIPv6(n.Detour) {
				return false
			}
		case "http", "ssh", "vless", "syn443-adaptive":
		default:
			return false
		}
		ipv6[tag] = true
		return true
	}
	for _, p := range plans {
		// Optional and quorum branches still name checks the client may run.
		for _, check := range p.AllChecks() {
			if checkNeedsIPv6(check) && !supportsIPv6(p.Outbound) {
				return ErrInvalid
			}
		}
		if p.Profile == nil {
			continue
		}
		if n, ok := nodes[p.Outbound]; ok && n.Type == "syn443-adaptive" && managed[p.Outbound] {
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
	if !present {
		return nil
	}
	plans, e := routecheck.DecodePlans(checks)
	if e != nil {
		return ErrInvalid
	}
	var outbounds []json.RawMessage
	if json.Unmarshal(root["outbounds"], &outbounds) != nil || len(outbounds) < 1 || len(outbounds) > 64 {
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
	for _, p := range plans {
		if _, failover := root["route_failover"]; failover && p.Profile != nil {
			return ErrInvalid
		}
	}
	for _, p := range plans {
		if !tags[p.Outbound] || seen[p.Outbound] {
			return ErrInvalid
		}
		seen[p.Outbound] = true
	}
	return validateConcreteCheckPaths(outbounds, plans, managed)
}
