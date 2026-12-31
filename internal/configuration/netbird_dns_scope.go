package configuration

import (
	"encoding/json"
	"net"
	"strings"
)

// A DNS lookup runs before ports, applications or route checks can constrain
// the flow. Protect explicit names even on a route limited to one TCP port.
// An IP prefix or an overlay final alone does not declare a DNS namespace.
type meshName struct {
	kind, value string
}

func (n meshName) contains(other meshName) bool {
	if n == other {
		return true
	}
	if n.kind != "suffix" || other.kind != "suffix" && other.kind != "host" {
		return false
	}
	host := strings.TrimPrefix(other.value, ".")
	base := strings.TrimPrefix(n.value, ".")
	return (host == base && n.value == base) || strings.HasSuffix(host, "."+base)
}

func (n meshName) overlaps(other meshName) bool {
	// Never assume that different arbitrary expressions have disjoint languages.
	// A preceding unrestricted mesh rule can still protect the same expression.
	if n.kind == "regex" || other.kind == "regex" {
		return true
	}
	if n.kind == "keyword" || other.kind == "keyword" {
		if n.kind == "host" {
			return strings.Contains(n.value, other.value)
		}
		if other.kind == "host" {
			return strings.Contains(other.value, n.value)
		}
		return true
	}
	return n.contains(other) || other.contains(n)
}

func meshNames(m HostMatch) []meshName {
	var names []meshName
	for _, v := range m.Domains {
		names = append(names, meshName{"host", v})
	}
	for _, v := range m.DomainSuffixes {
		names = append(names, meshName{"suffix", v})
	}
	for _, v := range m.DomainKeywords {
		names = append(names, meshName{"keyword", v})
	}
	for _, v := range m.DomainRegex {
		names = append(names, meshName{"regex", v})
	}
	return names
}

type meshDNSRule struct {
	names             []meshName
	private, allTypes bool
}

// DNS dispatch is first-match. A positive proof needs coverage for every
// query type. Even a single public type or a subdomain exception before
// that point may disclose a name. Do not reorder the operator's rules.
func meshDNSCovered(target meshName, rules []meshDNSRule, privateDefault bool) bool {
	for _, rule := range rules {
		if !rule.private && len(rule.names) == 0 {
			return false
		}
		for _, name := range rule.names {
			if !rule.private && name.overlaps(target) {
				return false
			}
			if rule.private && rule.allTypes && name.contains(target) {
				return true
			}
		}
	}
	return privateDefault
}

func validateMeshDNS(graph CompiledGraph, settings NetworkSettings) error {
	tag := ""
	parents := map[string][]string{}
	unproven := map[string]int{}
	for _, raw := range graph.Outbounds {
		var node struct {
			Type    string   `json:"type"`
			Tag     string   `json:"tag"`
			Members []string `json:"outbounds"`
			Detour  string   `json:"detour"`
		}
		if json.Unmarshal(raw, &node) != nil {
			return ErrInvalid
		}
		if node.Type == "selector" || node.Type == "urltest" {
			unproven[node.Tag] = len(node.Members)
			for _, member := range node.Members {
				parents[member] = append(parents[member], node.Tag)
			}
		}
		if node.Type == "direct" && node.Detour != "" {
			// A transparent legacy wrapper can reach a peer. Unlike a
			// selector it cannot own resolver assignments in the bridge.
			parents[node.Detour] = append(parents[node.Detour], node.Tag)
		}
		if node.Type == "netbird" {
			if tag != "" || node.Tag == "" {
				return ErrInvalid
			}
			tag = node.Tag
		}
	}
	if tag == "" {
		return nil
	}
	// A selector may change members after compilation, including a generated
	// single-member alias. Follow transparent wrappers but never the
	// upstream detour of a proxy that supplies its own exit.
	exits := map[string]bool{tag: true}
	pending := []string{tag}
	for i := 0; i < len(pending); i++ {
		for _, parent := range parents[pending[i]] {
			if !exits[parent] {
				exits[parent] = true
				pending = append(pending, parent)
			}
		}
	}
	// Reaching the overlay on one branch makes an explicit name private.
	// To prove coverage every possible choice must end on that overlay.
	// Promote each selector once, after proving all of its children. The
	// work is bounded by the number of edges even for shared subgraphs.
	only := map[string]bool{tag: true}
	pending = []string{tag}
	for i := 0; i < len(pending); i++ {
		for _, parent := range parents[pending[i]] {
			if unproven[parent] == 0 { // Not a group with outstanding alternatives.
				continue
			}
			unproven[parent]--
			if unproven[parent] == 0 {
				only[parent] = true
				pending = append(pending, parent)
			}
		}
	}
	private := func(id string) bool {
		server, ok := settings.DNSServers[id]
		if !ok {
			return false
		}
		if server.Transport == "netbird" {
			// SDK DNS refers directly to an outbound, never a selector.
			return server.Outbound == tag
		}
		// A resolver specified by name needs a separate system bootstrap.
		return only[server.Outbound] && net.ParseIP(server.Address) != nil
	}
	protected := map[meshName]bool{}
	for _, r := range settings.Rules {
		if r.Action == "route" && exits[r.Outbound] {
			for _, n := range meshNames(r.HostMatch) {
				protected[n] = true
			}
		}
	}
	rules := make([]meshDNSRule, 0, len(settings.DNSRules))
	for _, r := range settings.DNSRules {
		names := meshNames(r.HostMatch)
		if server, ok := settings.DNSServers[r.Server]; ok && exits[server.Outbound] {
			for _, n := range names {
				protected[n] = true
			}
		}
		rules = append(rules, meshDNSRule{names, private(r.Server), len(r.QueryTypes) == 0})
	}
	privateDefault := private(settings.DNSFinal)
	for n := range protected {
		if !meshDNSCovered(n, rules, privateDefault) {
			return ErrInvalid
		}
		// Hostname-based DNS endpoints bootstrap through the system resolver.
		for _, server := range settings.DNSServers {
			if server.Address != "" && net.ParseIP(server.Address) == nil && n.overlaps(meshName{"host", server.Address}) {
				return ErrInvalid
			}
		}
	}
	return nil
}
