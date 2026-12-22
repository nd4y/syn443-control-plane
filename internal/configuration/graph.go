package configuration

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/subscriptions"
)

type ProfileReference struct {
	SourceID  string `json:"sourceId"`
	ProfileID string `json:"profileId"`
}
type Chain struct {
	DialOrder []string `json:"dialOrder"`
}
type Balancer struct {
	Type              string   `json:"type"`
	Members           []string `json:"members"`
	Default           string   `json:"default,omitempty"`
	URL               string   `json:"url,omitempty"`
	IntervalSeconds   int      `json:"intervalSeconds,omitempty"`
	ToleranceMs       int      `json:"toleranceMs,omitempty"`
	InterruptExisting bool     `json:"interruptExisting"`
}

// A URL test dials through the actual member. A direct member cloned after a
// prefix inherits the prefix's transport and address family.
func supportsURLTest(capability GraphCapability, target string) bool {
	return capability.TCP && (!capability.IPv4Only || !checkNeedsIPv6(OutboundCheck{Target: target}))
}

func validGroupProbeURL(target string) bool {
	if len(target) > 2048 || strings.Contains(target, "#") {
		return false
	}
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if u.Port() != "" {
		port, err := strconv.ParseUint(u.Port(), 10, 16)
		return err == nil && port > 0
	}
	return true
}

// Graph is portable control data. Profile credentials come only from an
// independently authorized immutable source selection, not arbitrary JSON.
type Graph struct {
	Profiles  map[string]ProfileReference `json:"profiles"`
	Chains    map[string]Chain            `json:"chains"`
	Balancers map[string]Balancer         `json:"balancers"`
	NetBird   *NetBirdNode                `json:"netbird,omitempty"`
	Final     string                      `json:"final"`
}
type GraphCapability struct {
	IPv4Only bool `json:"ipv4Only,omitempty"`
	TCP      bool `json:"tcp"`
	UDP      bool `json:"udp"`
	Hops     int  `json:"hops"`
}
type CompiledGraph struct {
	Outbounds              []json.RawMessage
	Final                  string
	Capabilities           map[string]GraphCapability
	RequiredEngineFeatures []string
}

func (Graph) String() string           { return "ConfigurationGraph([redacted])" }
func (Graph) GoString() string         { return "ConfigurationGraph([redacted])" }
func (CompiledGraph) String() string   { return "CompiledGraph([redacted])" }
func (CompiledGraph) GoString() string { return "CompiledGraph([redacted])" }
func DecodeGraph(raw []byte) (Graph, error) {
	var graph Graph
	if len(raw) > 262144 || identity.DecodeConfiguration(raw, &graph) != nil {
		return graph, ErrInvalid
	}
	value, e := subscriptions.DecodeJSON(raw)
	if e != nil || !boundedNumbers(value) {
		return Graph{}, ErrInvalid
	}
	return graph, nil
}

var graphProfileID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// ErrUnsupportedChain distinguishes incompatible transports from a malformed
// graph. Existing invalid-plan fences must still reject it without retrying.
var ErrUnsupportedChain = fmt.Errorf("%w: unsupported chain", ErrInvalid)

func graphTag(tag string) bool {
	return id.MatchString(tag) && tag != "direct" && !strings.HasPrefix(tag, "syn443_")
}

// Match the pinned XHTTP client's carrier selection. A VLESS UDP payload
// inside an HTTP/2 stream does not require UDP on the preceding CONNECT hop.
func supportsCarrier(prefix GraphCapability, node map[string]any) bool {
	server, _ := node["server"].(string)
	if prefix.IPv4Only && strings.Contains(server, ":") {
		return false
	}
	transport, _ := node["transport"].(map[string]any)
	tls, _ := node["tls"].(map[string]any)
	reality, _ := tls["reality"].(map[string]any)
	if node["type"] == "vless" && transport["type"] == "xhttp" && tls["enabled"] == true && reality["enabled"] != true {
		first, _ := tls["alpn"].(string)
		if protocols, ok := tls["alpn"].([]any); ok && len(protocols) > 0 {
			first, _ = protocols[0].(string)
		}
		if first == "h3" {
			return prefix.UDP
		}
	}
	return prefix.TCP
}

// A VLESS hop can carry user datagrams inside its own stream. A SOCKS5 hop
// still needs datagram support through the entire prefix for its UDP relay.
func extendProfile(prefix, child GraphCapability, node map[string]any) (GraphCapability, bool) {
	if !supportsCarrier(prefix, node) {
		return GraphCapability{}, false
	}
	child.Hops += prefix.Hops
	child.UDP = child.UDP && (node["type"] == "vless" || prefix.UDP)
	return child, true
}

// A missing SOCKS version selects the native SOCKS5 default.
func socksV5(version any) bool {
	return version == nil || version == "" || version == "5"
}

func graphProfile(m map[string]any, features map[string]bool) GraphCapability {
	kind, _ := m["type"].(string)
	features[kind] = true
	if tls, ok := m["tls"].(map[string]any); ok {
		features[kind+".tls"] = true
		if _, ok = tls["reality"]; ok {
			features[kind+".reality"] = true
		}
	}
	if transport, ok := m["transport"].(map[string]any); ok {
		if kind, ok := transport["type"].(string); ok {
			features["vless."+kind] = true
		}
	}
	result := GraphCapability{TCP: true, Hops: 1}
	switch kind {
	case "vless":
		result.UDP = m["network"] != "tcp"
		result.TCP = m["network"] != "udp"
	case "socks":
		result.UDP = socksV5(m["version"])
		result.IPv4Only = !result.UDP
	}
	return result
}

// CompileGraph has no signing, network or SQL authority. resolve must read from
// a signer-owned source selection whose final SQL fence will still be checked.
func CompileGraph(g Graph, resolve func(ProfileReference) (subscriptions.Profile, error)) (CompiledGraph, error) {
	return compileGraphWithAdaptive(g, resolve, nil)
}

// Declarations here are derived from the already decoded adaptive graph. They
// reserve actual managed tags before final/rule validation, not500 standalone
// profile outbounds. The ordinary public compiler never supplies declarations.
type adaptiveGroupDeclaration struct {
	Tag      string
	MaxHops  int
	IPv4Only bool
	Profiles graphProfileSet
}

type graphProfileSet map[[sha256.Size]byte]bool

// Match adaptive snapshot identity. The original tag and the compiler's
// detour are routing metadata. All credentials and transport settings count.
func graphProfileFingerprint(node map[string]any) ([sha256.Size]byte, error) {
	profile := maps.Clone(node)
	delete(profile, "tag")
	delete(profile, "detour")
	if transport, ok := node["transport"].(map[string]any); ok && node["type"] == "vless" && transport["type"] == "xhttp" {
		if download, ok := transport["download"].(map[string]any); ok {
			transport, download = maps.Clone(transport), maps.Clone(download)
			delete(download, "detour")
			transport["download"] = download
			profile["transport"] = transport
		}
	}
	canonical, err := json.Marshal(profile)
	if err != nil {
		return [sha256.Size]byte{}, ErrInvalid
	}
	return sha256.Sum256(canonical), nil
}

// Index only static profiles (32 at compilation, at most 64 wire nodes at
// issuance). A private catalogue of 500 hops never consumes these slots.
type graphProfileBits map[[sha256.Size]byte]uint64

func (bits graphProfileBits) register(node map[string]any) (uint64, error) {
	key, err := graphProfileFingerprint(node)
	if err != nil {
		return 0, err
	}
	if bits[key] == 0 {
		if len(bits) >= 64 {
			return 0, ErrInvalid
		}
		bits[key] = 1 << len(bits)
	}
	return bits[key], nil
}

func (bits graphProfileBits) overlap(profiles graphProfileSet) uint64 {
	var mask uint64
	for key, bit := range bits {
		if profiles[key] {
			mask |= bit
		}
	}
	return mask
}

func compileGraphWithAdaptive(g Graph, resolve func(ProfileReference) (subscriptions.Profile, error), adaptive map[string]adaptiveGroupDeclaration) (CompiledGraph, error) {
	result := CompiledGraph{Final: g.Final, Capabilities: map[string]GraphCapability{"direct": {TCP: true, UDP: true}}, Outbounds: []json.RawMessage{json.RawMessage(`{"type":"direct","tag":"direct"}`)}}
	if len(g.Profiles) > 32 || len(g.Chains) > 16 || len(g.Balancers) > 16 || len(adaptive) > 16 || !id.MatchString(g.Final) {
		return CompiledGraph{}, ErrInvalid
	}
	features := map[string]bool{}
	defined := map[string]bool{"direct": true}
	keys := []string{}
	add := func(tag string) bool {
		if !graphTag(tag) || defined[tag] {
			return false
		}
		defined[tag] = true
		keys = append(keys, tag)
		return true
	}
	for tag := range g.Profiles {
		if !add(tag) {
			return CompiledGraph{}, ErrInvalid
		}
	}
	for tag := range g.Chains {
		if !add(tag) {
			return CompiledGraph{}, ErrInvalid
		}
	}
	for tag := range g.Balancers {
		if !add(tag) {
			return CompiledGraph{}, ErrInvalid
		}
	}
	var underlay string
	if g.NetBird != nil {
		if g.NetBird.validate() != nil || !add(g.NetBird.Tag) {
			return CompiledGraph{}, ErrInvalid
		}
		underlay = g.NetBird.underlayDetour()
	}
	managed := make(map[string]string, len(adaptive))
	for group, declaration := range adaptive {
		if !adaptiveHopID.MatchString(group) || !adaptivePlanTag(declaration.Tag) || declaration.MaxHops < 1 || declaration.MaxHops > 4 || !add(declaration.Tag) {
			return CompiledGraph{}, ErrInvalid
		}
		managed[declaration.Tag] = group
		result.Capabilities[declaration.Tag] = GraphCapability{IPv4Only: declaration.IPv4Only, TCP: true, UDP: false, Hops: declaration.MaxHops}
	}
	if len(adaptive) > 0 {
		for _, group := range g.Balancers {
			if group.Type == "urltest" {
				return CompiledGraph{}, ErrInvalid
			}
		}
		features["adaptive-tcp"] = true
	}
	if !defined[g.Final] {
		return CompiledGraph{}, ErrInvalid
	}
	sort.Strings(keys)
	leaves := map[string]map[string]any{}
	cache := map[ProfileReference]subscriptions.Profile{}
	// Track possible proxy hops before generating detour tags. Alternatives
	// can share a hop, but successive chain members must have disjoint sets.
	profileBits := make(graphProfileBits, len(g.Profiles))
	reachable := make(map[string]uint64, len(keys))
	emit := func(node any) error {
		if len(result.Outbounds) >= 64 {
			return ErrInvalid
		}
		raw, e := json.Marshal(node)
		if e != nil || len(raw) > 262144 {
			return ErrInvalid
		}
		result.Outbounds = append(result.Outbounds, raw)
		return nil
	}
	for _, tag := range keys {
		if group, ok := managed[tag]; ok {
			if e := emit(map[string]any{"type": "syn443-adaptive", "tag": tag, "group": group}); e != nil {
				return CompiledGraph{}, e
			}
			continue
		}
		ref, ok := g.Profiles[tag]
		if !ok {
			continue
		}
		if len(ref.SourceID) < 1 || len(ref.SourceID) > 48 || !id.MatchString(ref.SourceID) || !graphProfileID.MatchString(ref.ProfileID) {
			return CompiledGraph{}, ErrInvalid
		}
		if resolve == nil {
			return CompiledGraph{}, ErrInvalid
		}
		profile, found := cache[ref]
		if !found {
			var e error
			profile, e = resolve(ref)
			if e != nil {
				return CompiledGraph{}, e
			}
			cache[ref] = profile
		}
		if len(profile.Outbound) < 1 || len(profile.Outbound) > 262144 {
			return CompiledGraph{}, ErrInvalid
		}
		value, e := subscriptions.DecodeJSON(profile.Outbound)
		node, ok := value.(map[string]any)
		if e != nil || !ok || profile.ID != ref.ProfileID || node["tag"] != profile.ID || node["type"] != profile.Kind || subscriptions.ValidateOutbound(node) != nil {
			return CompiledGraph{}, ErrInvalid
		}
		reachable[tag], e = profileBits.register(node)
		if e != nil {
			return CompiledGraph{}, ErrInvalid
		}
		node["tag"] = tag
		leaves[tag] = node
		result.Capabilities[tag] = graphProfile(node, features)
		if e = emit(node); e != nil {
			return CompiledGraph{}, e
		}
	}
	for tag, group := range managed {
		reachable[tag] = profileBits.overlap(adaptive[group].Profiles)
	}
	groups := map[string]map[string]any{}
	expanded := 0
	temporary := func() string { expanded++; return "syn443_expanded_" + strconv.Itoa(expanded) }
	// The issued inventory needs every detour and the original outbound indices.
	// Allocate short names only on overflow, independently of selector expansion.
	compactHops := 0
	// A later logical selector/chain must be expanded in the context of its
	// incoming route. Reusing its standalone node would silently lose detour.
	// Emission's64-node budget bounds even a branching/nested definition.
	var attach func(string, string, GraphCapability, string, int) (GraphCapability, error)
	attach = func(member, previous string, prefix GraphCapability, target string, depth int) (GraphCapability, error) {
		if depth > 16 {
			return GraphCapability{}, ErrInvalid
		}
		// A managed group owns its complete private prefix. Cloning it behind
		// an existing detour would discard that detour or borrow another scope.
		if _, ok := managed[member]; ok {
			return GraphCapability{}, ErrUnsupportedChain
		}
		// A NetBird endpoint has its own explicit underlay. Attaching it
		// here would silently replace that policy with the preceding hop.
		if g.NetBird != nil && member == g.NetBird.Tag {
			return GraphCapability{}, ErrUnsupportedChain
		}
		if member == "direct" {
			features["selector"] = true
			if e := emit(map[string]any{"type": "selector", "tag": target, "outbounds": []string{previous}, "default": previous}); e != nil {
				return GraphCapability{}, e
			}
			return prefix, nil
		}
		if leaf, ok := leaves[member]; ok {
			capability, supported := extendProfile(prefix, result.Capabilities[member], leaf)
			if !supported {
				return GraphCapability{}, ErrUnsupportedChain
			}
			if capability.Hops > 4 {
				return GraphCapability{}, ErrInvalid
			}
			clone := map[string]any{}
			for k, v := range leaf {
				clone[k] = v
			}
			clone["tag"] = target
			clone["detour"] = previous
			return capability, emit(clone)
		}
		if group, ok := g.Balancers[member]; ok {
			validated, ok := groups[member]
			if !ok {
				return GraphCapability{}, ErrInvalid
			}
			capability := GraphCapability{TCP: true, UDP: true}
			members := make([]string, 0, len(group.Members))
			mapping := map[string]string{}
			for _, branch := range group.Members {
				tag := temporary()
				child, e := attach(branch, previous, prefix, tag, depth+1)
				if e != nil {
					return GraphCapability{}, e
				}
				members = append(members, tag)
				mapping[branch] = tag
				capability.TCP = capability.TCP && child.TCP
				capability.UDP = capability.UDP && child.UDP
				capability.IPv4Only = capability.IPv4Only || child.IPv4Only
				capability.Hops = max(capability.Hops, child.Hops)
			}
			if group.Type == "urltest" && !supportsURLTest(capability, group.URL) {
				return GraphCapability{}, ErrUnsupportedChain
			}
			clone := map[string]any{}
			for k, v := range validated {
				clone[k] = v
			}
			clone["tag"] = target
			clone["outbounds"] = members
			if group.Default != "" {
				clone["default"] = mapping[group.Default]
			}
			return capability, emit(clone)
		}
		if chain, ok := g.Chains[member]; ok {
			capability := prefix
			for i, step := range chain.DialOrder {
				tag := target
				if i < len(chain.DialOrder)-1 {
					tag = temporary()
				}
				child, e := attach(step, previous, capability, tag, depth+1)
				if e != nil {
					return GraphCapability{}, e
				}
				previous = tag
				capability = child
			}
			return capability, nil
		}
		return GraphCapability{}, ErrInvalid
	}
	levels := map[string]int{}
	colors := map[string]int{}
	var visit func(string, int) (GraphCapability, error)
	visit = func(tag string, depth int) (GraphCapability, error) {
		if depth > 16 || !defined[tag] || colors[tag] == 1 {
			return GraphCapability{}, ErrInvalid
		}
		if c, ok := result.Capabilities[tag]; ok {
			if depth+levels[tag] > 16 {
				return GraphCapability{}, ErrInvalid
			}
			return c, nil
		}
		colors[tag] = 1
		var capability GraphCapability
		level := 0
		if g.NetBird != nil && tag == g.NetBird.Tag {
			capability = GraphCapability{IPv4Only: true, TCP: true, UDP: true, Hops: 1}
			if underlay != "" {
				child, e := visit(underlay, depth+1)
				if e != nil {
					return GraphCapability{}, e
				}
				if !child.TCP {
					return GraphCapability{}, ErrUnsupportedChain
				}
				if child.Hops >= 4 {
					return GraphCapability{}, ErrInvalid
				}
				capability.Hops += child.Hops
				reachable[tag] = reachable[underlay]
				level = levels[underlay] + 1
			}
			features["netbird."+g.NetBird.Mode] = true
			if g.NetBird.RestrictedDetour != "" {
				features["netbird.vless"] = true
				features["netbird.restricted.v1"] = true
			}
			if e := emit(g.NetBird.outbound()); e != nil {
				return GraphCapability{}, e
			}
		} else if chain, ok := g.Chains[tag]; ok {
			if len(chain.DialOrder) < 1 || len(chain.DialOrder) > 4 {
				return capability, ErrInvalid
			}
			seen := map[string]bool{}
			previous := ""
			for i, member := range chain.DialOrder {
				if seen[member] {
					return capability, ErrInvalid
				}
				seen[member] = true
				child, e := visit(member, depth+1)
				level = max(level, levels[member]+1)
				if e != nil {
					return capability, e
				}
				if reachable[tag]&reachable[member] != 0 {
					return capability, ErrInvalid
				}
				reachable[tag] |= reachable[member]
				if i == 0 {
					capability = child
					previous = member
					continue
				}
				next := "syn443_hop_" + tag + "_" + strconv.Itoa(i)
				if i == len(chain.DialOrder)-1 {
					next = tag
				} else if !id.MatchString(next) {
					compactHops++
					next = "syn443_mid_" + strconv.Itoa(compactHops)
				}
				capability, e = attach(member, previous, capability, next, depth+1)
				if e != nil {
					return capability, e
				}
				previous = next
			}
			if len(chain.DialOrder) == 1 {
				features["selector"] = true
				if e := emit(map[string]any{"type": "selector", "tag": tag, "outbounds": []string{previous}, "default": previous}); e != nil {
					return capability, e
				}
			}
		} else if balancer, ok := g.Balancers[tag]; ok {
			if len(balancer.Members) < 1 || len(balancer.Members) > 16 {
				return capability, ErrInvalid
			}
			if balancer.Type != "selector" && balancer.Type != "urltest" {
				return capability, ErrInvalid
			}
			capability = GraphCapability{TCP: true, UDP: true}
			seen := map[string]bool{}
			for _, member := range balancer.Members {
				if seen[member] {
					return capability, ErrInvalid
				}
				seen[member] = true
				child, e := visit(member, depth+1)
				level = max(level, levels[member]+1)
				if e != nil {
					return capability, e
				}
				reachable[tag] |= reachable[member]
				capability.TCP = capability.TCP && child.TCP
				capability.UDP = capability.UDP && child.UDP
				capability.IPv4Only = capability.IPv4Only || child.IPv4Only
				capability.Hops = max(capability.Hops, child.Hops)
			}
			node := map[string]any{"type": balancer.Type, "tag": tag, "outbounds": balancer.Members, "interrupt_exist_connections": balancer.InterruptExisting}
			if balancer.Type == "selector" {
				if balancer.URL != "" || balancer.IntervalSeconds != 0 || balancer.ToleranceMs != 0 || balancer.Default != "" && !seen[balancer.Default] {
					return capability, ErrInvalid
				}
				if balancer.Default != "" {
					node["default"] = balancer.Default
				}
			} else {
				if !validGroupProbeURL(balancer.URL) || balancer.IntervalSeconds < 30 || balancer.IntervalSeconds > 86400 || balancer.ToleranceMs < 0 || balancer.ToleranceMs > 10000 || balancer.Default != "" {
					return capability, ErrInvalid
				}
				if !supportsURLTest(capability, balancer.URL) {
					return capability, ErrUnsupportedChain
				}
				node["url"] = balancer.URL
				node["interval"] = strconv.Itoa(balancer.IntervalSeconds) + "s"
				node["tolerance"] = balancer.ToleranceMs
			}
			features[balancer.Type] = true
			groups[tag] = node
			if e := emit(node); e != nil {
				return capability, e
			}
		} else {
			return capability, ErrInvalid
		}
		levels[tag] = level
		if depth+level > 16 {
			return capability, ErrInvalid
		}
		colors[tag] = 2
		result.Capabilities[tag] = capability
		return capability, nil
	}
	for _, tag := range keys {
		if _, e := visit(tag, 0); e != nil {
			return CompiledGraph{}, e
		}
	}
	if underlay != "" {
		if e := netbirdVLESSDetour(result.Outbounds, underlay); e != nil {
			return CompiledGraph{}, e
		}
		// A terminal VLESS must not conceal a managed group in its detour.
		if len(adaptive) > 0 && adaptiveGraphDependency(result.Outbounds, underlay) {
			return CompiledGraph{}, ErrUnsupportedChain
		}
	}
	for feature := range features {
		result.RequiredEngineFeatures = append(result.RequiredEngineFeatures, feature)
	}
	sort.Strings(result.RequiredEngineFeatures)
	raw, e := json.Marshal(result.Outbounds)
	if e != nil || ValidateOutboundDepth(raw) != nil {
		return CompiledGraph{}, ErrInvalid
	}
	return result, nil
}

// A structural node alone is not evidence that two proxies are identical.
// Check the required fields against the profile schema. Optional wire settings
// (including separate XHTTP downloads) still participate in the fingerprint.
func concreteOutboundProfile(node map[string]any) bool {
	// DecodeConfiguration decodes numbers in interface values as float64.
	port, _ := node["server_port"].(float64)
	if port < 1 || port > 65535 || port != float64(int(port)) {
		return false
	}
	required := map[string]any{"type": node["type"], "server": node["server"], "server_port": json.Number(strconv.Itoa(int(port)))}
	switch node["type"] {
	case "http", "socks":
	case "vless":
		required["uuid"] = node["uuid"]
	case "ssh":
		required["user"], required["host_key"] = node["user"], node["host_key"]
		if key, ok := node["private_key"]; ok {
			required["private_key"] = key
		} else {
			required["password"] = node["password"]
		}
	default:
		return false
	}
	return subscriptions.ValidateOutbound(required) == nil
}

// ValidateOutboundDepth checks serialized paths independently of compilation.
// Android counts each selector or detour edge. Repeated concrete proxies must
// also be rejected when the issuer receives an already expanded graph.
func ValidateOutboundDepth(raw []byte) error {
	var nodes []map[string]any
	if len(raw) > 262144 || identity.DecodeConfiguration(raw, &nodes) != nil || len(nodes) < 1 || len(nodes) > 64 {
		return ErrInvalid
	}
	edges := make(map[string][]string, len(nodes))
	profileBits := make(graphProfileBits)
	reachable := make(map[string]uint64, len(nodes))
	for _, node := range nodes {
		tag, _ := node["tag"].(string)
		kind, _ := node["type"].(string)
		detour, valid := adaptiveIssuedString(node, "detour", false)
		if _, exists := edges[tag]; exists || tag == "" || kind == "" || !valid {
			return ErrInvalid
		}
		if concreteOutboundProfile(node) {
			bit, err := profileBits.register(node)
			if err != nil {
				return ErrInvalid
			}
			reachable[tag] = bit
		}
		if _, restricted := node["restricted_detour"]; restricted {
			_, fixed := node["detour"]
			detour, valid = adaptiveIssuedString(node, "restricted_detour", true)
			if kind != "netbird" || node["connection_mode"] != "direct" || fixed || !valid {
				return ErrInvalid
			}
		}
		var children []string
		if kind == "selector" || kind == "urltest" {
			members, ok := adaptiveIssuedStrings(node["outbounds"], 1, len(nodes))
			if !ok || detour != "" {
				return ErrInvalid
			}
			children = members
		} else {
			if detour != "" {
				children = append(children, detour)
			}
			// An explicit XHTTP download detour replaces the upload prefix.
			// The two branches contribute their maximum, never their sum.
			transport, _ := node["transport"].(map[string]any)
			if kind == "vless" && transport["type"] == "xhttp" && transport["download"] != nil {
				download, ok := transport["download"].(map[string]any)
				alternate, valid := adaptiveIssuedString(download, "detour", false)
				if !ok || !valid {
					return ErrInvalid
				}
				if alternate != "" {
					children = append(children, alternate)
				}
			}
		}
		edges[tag] = children
	}

	// Memoize the longest remaining path, not whether a node was visited.
	// A later parent still adds one edge to an already checked subtree.
	levels := make(map[string]int, len(nodes))
	var visit func(string) int
	visit = func(tag string) int {
		if depth, seen := levels[tag]; seen {
			return depth
		}
		children, exists := edges[tag]
		if !exists {
			return -1
		}
		levels[tag] = -1 // A back edge to this node is a cycle.
		depth := 0
		// Compare this hop with each prefix independently. Alternatives
		// and parallel XHTTP branches can legitimately share a proxy.
		own := reachable[tag]
		for _, child := range children {
			height := visit(child)
			if height < 0 || height >= 16 || own&reachable[child] != 0 {
				return -1
			}
			reachable[tag] |= reachable[child]
			depth = max(depth, height+1)
		}
		levels[tag] = depth
		return depth
	}
	for _, node := range nodes {
		if visit(node["tag"].(string)) < 0 {
			return ErrInvalid
		}
	}
	return nil
}
