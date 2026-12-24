package routecheck

import (
	"encoding/json"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var udpQuestionLabel = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,63}$`)

// The native UDP probe sends a DNS question to a literal address. The
// question name never determines the address family or triggers discovery.
func udpProbeTarget(target string) (ipv6, valid bool) {
	u, err := url.Parse(target)
	if err != nil || !strings.HasPrefix(target, "udp://") || u.User != nil || strings.Contains(target, "#") ||
		strings.Contains(u.Host, "%") || strings.HasSuffix(u.Host, ":") ||
		u.EscapedPath() != "" && u.EscapedPath() != "/" || u.ForceQuery {
		return false, false
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil || ip.Is6() != strings.HasPrefix(u.Host, "[") || ip.Unmap().IsUnspecified() || ip.Unmap().IsMulticast() {
		return false, false
	}
	if u.Port() != "" {
		if port, err := strconv.ParseUint(u.Port(), 10, 16); err != nil || port == 0 {
			return false, false
		}
	}
	if u.RawQuery != "" {
		raw, ok := strings.CutPrefix(u.RawQuery, "name=")
		name, err := url.QueryUnescape(raw)
		if !ok || err != nil || len(name) > 253 {
			return false, false
		}
		for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
			if !udpQuestionLabel.MatchString(label) {
				return false, false
			}
		}
	}
	return ip.Is6(), true
}

// A skipped member is harmless but cannot be the group's only UDP path.
// A member advertising UDP must be able to carry it through its prefix.
type udpProbe struct {
	guaranteed, supported, ipv6 bool
}

type udpPath struct {
	tcp, udp, ipv6  bool
	hops, levels    int
	network, member udpProbe
}

// Count each referenced edge once. Selectable members and the two XHTTP
// directions are alternatives, so only the longest branch contributes.
func (p *udpPath) include(child udpPath) {
	p.hops = max(p.hops, child.hops)
	p.levels = max(p.levels, child.levels+1)
}

type udpNode map[string]json.RawMessage

// Android ignoreCase also folds dotted and dotless I to ASCII i.
var udpFoldI = strings.NewReplacer("İ", "i", "ı", "i")

func (n udpNode) canonical(fields ...string) bool {
	for key := range n {
		folded := udpFoldI.Replace(key)
		for _, field := range fields {
			if key != field && strings.EqualFold(folded, field) {
				return false
			}
		}
	}
	return true
}

func (n udpNode) text(key string, dst *string) bool {
	raw, ok := n[key]
	return !ok || len(raw) > 0 && raw[0] == '"' && json.Unmarshal(raw, dst) == nil
}

func (n udpNode) xhttpMode() (string, bool) {
	var mode string
	if !n.canonical("mode") || !n.text("mode", &mode) {
		return "", false
	}
	mode = strings.TrimSpace(mode)
	switch mode {
	case "", "auto", "packet-up", "stream-up", "stream-one":
		return mode, true
	}
	return "", false
}

// XHTTP uses the first ALPN token for each direction. VLESS payload UDP
// does not require a UDP prefix unless the outer transport itself uses h3.
func (n udpNode) carrier(prefix udpPath) bool {
	var server string
	if !n.canonical("server", "tls") || !n.text("server", &server) || strings.Contains(server, ":") && !prefix.ipv6 {
		return false
	}
	var tls, reality udpNode
	if raw, ok := n["tls"]; ok && (json.Unmarshal(raw, &tls) != nil || !tls.canonical("enabled", "alpn", "reality")) {
		return false
	}
	if raw, ok := tls["reality"]; ok && (json.Unmarshal(raw, &reality) != nil || !reality.canonical("enabled")) {
		return false
	}
	if string(tls["enabled"]) == "true" && string(reality["enabled"]) != "true" {
		var first string
		if !tls.text("alpn", &first) {
			// Decoding straight into []string silently accepts null as
			// an empty slice or element. Android checks the entire list.
			var list []any
			if json.Unmarshal(tls["alpn"], &list) != nil || list == nil {
				return false
			}
			for i, value := range list {
				token, ok := value.(string)
				if !ok {
					return false
				}
				if i == 0 {
					first = token
				}
			}
		}
		if first == "h3" {
			return prefix.udp
		}
	}
	return prefix.tcp
}

type udpLookup func(string) (udpPath, bool)

func (n udpNode) group(kind string, visit udpLookup, maxMembers int) (udpPath, bool) {
	path := udpPath{tcp: true, udp: true, ipv6: true}
	var members []string
	var fallback, target string
	if json.Unmarshal(n["outbounds"], &members) != nil || len(members) == 0 || len(members) > maxMembers ||
		!n.text("default", &fallback) || !n.text("udp_url", &target) {
		return udpPath{}, false
	}
	ipv6, valid := udpProbeTarget(target)
	if target != "" && !valid {
		return udpPath{}, false
	}
	choices := udpProbe{true, true, true}
	guaranteed := false
	seen := map[string]bool{}
	for _, member := range members {
		child, ok := visit(member)
		if !ok || seen[member] || target != "" && (!child.member.supported || ipv6 && !child.member.ipv6) {
			return udpPath{}, false
		}
		seen[member] = true
		path.include(child)
		path.tcp = path.tcp && child.tcp
		path.udp = path.udp && child.udp
		path.ipv6 = path.ipv6 && child.ipv6
		choices.guaranteed = choices.guaranteed && child.network.guaranteed
		choices.supported = choices.supported && child.network.supported
		choices.ipv6 = choices.ipv6 && child.network.ipv6
		guaranteed = guaranteed || child.member.guaranteed
	}
	if fallback != "" && !seen[fallback] || kind == "urltest" && !path.tcp || target != "" && !guaranteed {
		return udpPath{}, false
	}
	// RealTag unwraps one group. A selector delegates Network() to its
	// choice, but a nested URLTest itself advertises both networks.
	path.network, path.member = choices, choices
	if kind == "urltest" {
		path.network = udpProbe{true, path.udp, path.ipv6}
	}
	return path, true
}

func (n udpNode) xhttpTransport() (udpNode, bool) {
	var transport udpNode
	var protocol string
	if raw, ok := n["transport"]; ok && (json.Unmarshal(raw, &transport) != nil ||
		!transport.canonical("type", "download") || !transport.text("type", &protocol)) {
		return nil, false
	}
	if protocol != "xhttp" {
		return nil, true
	}
	return transport, true
}

func (n udpNode) vlessCarrier(prefix udpPath, visit udpLookup, path *udpPath) bool {
	transport, ok := n.xhttpTransport()
	if !ok {
		return false
	}
	if transport == nil {
		return prefix.tcp
	}
	mode, ok := transport.xhttpMode()
	if !ok || !n.carrier(prefix) {
		return false
	}
	raw := transport["download"]
	if raw == nil || string(raw) == "null" {
		return true
	}
	var download udpNode
	var alternate, server string
	var port int
	if mode == "stream-one" || json.Unmarshal(raw, &download) != nil ||
		!download.canonical("detour", "server_port") || !download.text("detour", &alternate) ||
		!download.text("server", &server) || strings.TrimSpace(server) == "" ||
		json.Unmarshal(download["server_port"], &port) != nil || port < 1 || port > 65535 {
		return false
	}
	if _, valid := download.xhttpMode(); !valid {
		return false
	}
	if alternate != "" {
		if prefix, ok = visit(alternate); !ok {
			return false
		}
		path.include(prefix)
	}
	return download.carrier(prefix)
}

func (n udpNode) path(visit udpLookup, maxURLMembers int) (udpPath, bool) {
	var kind, detour, network, version, server string
	if !n.text("type", &kind) || !n.text("detour", &detour) || !n.text("network", &network) ||
		!n.text("version", &version) || !n.text("server", &server) {
		return udpPath{}, false
	}
	if _, restricted := n["restricted_detour"]; restricted {
		if _, fixed := n["detour"]; fixed || kind != "netbird" || !n.text("restricted_detour", &detour) || detour == "" {
			return udpPath{}, false
		}
	}
	if kind == "selector" || kind == "urltest" {
		if detour != "" {
			return udpPath{}, false
		}
		if kind == "selector" {
			return n.group(kind, visit, 16)
		}
		return n.group(kind, visit, maxURLMembers)
	}
	path := udpPath{tcp: true, udp: true, ipv6: true}
	prefix := path
	if detour != "" {
		var ok bool
		if prefix, ok = visit(detour); !ok {
			return udpPath{}, false
		}
		path.include(prefix)
	}
	if strings.Contains(server, ":") && !prefix.ipv6 {
		return udpPath{}, false
	}
	skip := false
	switch kind {
	case "direct":
		path.tcp, path.udp, path.ipv6 = prefix.tcp, prefix.udp, prefix.ipv6
	case "netbird":
		path.ipv6 = false
	case "http", "ssh", "syn443-adaptive":
		path.tcp, path.udp, skip = prefix.tcp, false, true
	case "socks", "vless":
		if _, present := n["network"]; present && network != "tcp" && network != "udp" {
			return udpPath{}, false
		}
		path.tcp, path.udp, skip = network != "udp", network != "tcp", network == "tcp"
		if kind == "socks" {
			if !prefix.tcp {
				return udpPath{}, false
			}
			path.ipv6 = version == "" || version == "5"
			path.udp = path.udp && prefix.udp && path.ipv6
		} else if !n.vlessCarrier(prefix, visit, &path) {
			return udpPath{}, false
		}
	default:
		return udpPath{}, false
	}
	if kind != "direct" && kind != "syn443-adaptive" {
		path.hops++
	}
	path.network = udpProbe{!skip, skip || path.udp, skip || path.ipv6}
	path.member = path.network
	return path, true
}

// ValidOutboundCarriers checks the issued engine independently of compilation.
func ValidOutboundCarriers(outbounds []map[string]json.RawMessage, plans []Plan) bool {
	return validOutboundCarriers(outbounds, plans, false)
}

// ValidSignedCarriers preserves legacy envelopes that cannot be used for
// diagnostics. A signature alone does not establish a concrete route.
func ValidSignedCarriers(outbounds []map[string]json.RawMessage, plans []Plan) bool {
	return validOutboundCarriers(outbounds, plans, true)
}

// With no URLTest or XHTTP every ordinary proxy link in a check uses TCP.
// Reject an incompatible declaration even if another link is unresolved.
// Preparation and diagnostic authorization separately require a complete,
// unambiguous graph. Inspect every matching node so a duplicate cannot hide
// an incompatible path. Each node is processed at most once.
func compatibleSignedTCP(outbounds []map[string]json.RawMessage, plans []Plan) bool {
	nodes := map[string][]udpNode{}
	for _, raw := range outbounds {
		n := udpNode(raw)
		var tag string
		if !n.canonical("type", "tag", "network", "outbounds", "detour") || !n.text("tag", &tag) {
			return false
		}
		nodes[tag] = append(nodes[tag], n)
	}
	var pending []string
	for _, p := range plans {
		pending = append(pending, p.Outbound)
	}
	for len(pending) > 0 {
		tag := pending[0]
		pending = pending[1:]
		for _, n := range nodes[tag] {
			var kind, detour string
			if !n.text("type", &kind) || !n.text("detour", &detour) {
				return false
			}
			switch kind {
			case "socks", "vless":
				var network string
				if _, present := n["network"]; present && (!n.text("network", &network) || network != "tcp") {
					return false
				}
			case "selector":
				var members []string
				if json.Unmarshal(n["outbounds"], &members) != nil || len(members) > 16 {
					return false
				}
				pending = append(pending, members...)
			}
			if detour != "" {
				pending = append(pending, detour)
			}
		}
		delete(nodes, tag)
	}
	return true
}

// An empty or absent udp_url disables only the DNS probe. URLTest still
// checks every member over TCP. Callers have already rejected duplicate keys.
func validOutboundCarriers(outbounds []map[string]json.RawMessage, plans []Plan, signed bool) bool {
	activeUDP := false
	var roots []string
	for _, raw := range outbounds {
		node := udpNode(raw)
		var kind string
		if !node.canonical("udp_url", "transport") || !node.text("type", &kind) {
			return false
		}
		if _, present := node["udp_url"]; present {
			var target string
			if !node.text("udp_url", &target) || kind != "urltest" {
				return false
			}
			activeUDP = activeUDP || target != ""
		}
		transport, ok := node.xhttpTransport()
		if !ok || transport != nil && kind != "vless" {
			return false
		}
		if kind == "urltest" || transport != nil {
			var tag string
			if !node.text("tag", &tag) || tag == "" {
				return false
			}
			roots = append(roots, tag)
		}
	}
	if len(roots) == 0 && len(plans) == 0 {
		return true
	}
	if len(outbounds) > 64 {
		return false
	}
	if signed && len(roots) == 0 {
		return compatibleSignedTCP(outbounds, plans)
	}
	// Legacy static URLTests without extra probes may select any other
	// outbound. The device caps the entire graph at 64 distinct tags.
	maxURLMembers := 16
	if !activeUDP && len(plans) == 0 {
		maxURLMembers = len(outbounds) - 1
	}
	nodes := map[string]udpNode{}
	for _, raw := range outbounds {
		node := udpNode(raw)
		var tag string
		if !node.canonical("type", "tag", "network", "version", "outbounds", "default", "detour", "url", "server", "transport", "tls",
			"restricted_detour", "connection_mode", "direct_ice_timeout_seconds", "private_key_path") ||
			!node.text("tag", &tag) || tag == "" || nodes[tag] != nil {
			return false
		}
		nodes[tag] = node
	}
	paths := map[string]udpPath{}
	var visit udpLookup
	visit = func(tag string) (udpPath, bool) {
		if path, ok := paths[tag]; ok {
			return path, true
		}
		n := nodes[tag]
		if n == nil {
			return udpPath{}, false
		}
		// A second visit before memoization is a cycle.
		delete(nodes, tag)
		path, ok := n.path(visit, maxURLMembers)
		if !ok || path.hops > 4 || path.levels > 16 {
			return udpPath{}, false
		}
		paths[tag] = path
		return path, true
	}
	// All supported route checks use TCP, including optional checks and
	// profile leaves. A plan is an independent root even without URLTest.
	for _, plan := range plans {
		if path, ok := visit(plan.Outbound); !ok || !path.tcp {
			return false
		}
	}
	// Without a DNS probe only URLTest groups and XHTTP transports require
	// additional walks. Unrelated legacy paths keep their existing rules.
	if !activeUDP {
		for _, tag := range roots {
			if _, ok := visit(tag); !ok {
				return false
			}
		}
		return true
	}
	for tag := range nodes {
		if _, ok := visit(tag); !ok {
			return false
		}
	}
	return true
}
