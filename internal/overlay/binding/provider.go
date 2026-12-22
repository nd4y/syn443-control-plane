// Package binding defines the common v1 overlay boundary used before signing,
// before reserving a provider operation and when reading an issued policy.
// It has no provider clients, credentials or enrollment side effects.
package binding

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
)

type ProviderType string
type EngineRef string

const (
	NetBird   ProviderType = "overlay.netbird"
	Tailscale ProviderType = "overlay.tailscale"
	ZeroTier  ProviderType = "overlay.zerotier"

	NetBirdEngine        EngineRef = "engine-netbird"
	NetBirdWire                    = "netbird"
	CredentialCapability           = "overlay.credentials.v1"
)

var ErrNotImplemented = errors.New("not_implemented")
var ErrUnsupported = errors.New("unsupported")

// A known management type alone does not confer an embedded engine.
func (p ProviderType) CheckV1(engine EngineRef) error {
	switch p {
	case Tailscale, ZeroTier:
		return ErrNotImplemented
	case NetBird:
		if engine == NetBirdEngine {
			return nil
		}
	}
	return ErrUnsupported
}

// OutboundsV1 reads only from a preflighted engine (identity.DecodeConfiguration).
// The limit applies to the entire device, including two distinct, independently
// valid identities and mixed managed and legacy nodes. DNS references and
// repeated selector members are not additional SDK instances.
func OutboundsV1(root map[string]json.RawMessage) ([]map[string]json.RawMessage, error) {
	for key := range root {
		if key != "outbounds" && (strings.EqualFold(key, "outbounds") || reservedOverlayKey(key) || !noNestedOverlayFields(root[key])) {
			return nil, ErrUnsupported
		}
	}
	raw, present := root["outbounds"]
	if !present {
		return nil, nil
	}
	var nodes []map[string]json.RawMessage
	if json.Unmarshal(raw, &nodes) != nil || nodes == nil {
		return nil, ErrUnsupported
	}
	active := false
	for _, node := range nodes {
		isOverlay, err := classify(node)
		if err != nil || isOverlay && (active || len(nodes) > 64) {
			return nil, ErrUnsupported
		}
		active = active || isOverlay
	}
	return nodes, nil
}

// An adaptive catalogue may select transport hops, never its own SDK identity.
func ValidCatalogueHop(node map[string]json.RawMessage) bool {
	isOverlay, err := classify(node)
	return err == nil && !isOverlay
}

// JVM ignoreCase also treats dotted and dotless I as aliases of ASCII i.
// Keep exact wire checks on the original text. Never normalize signed data.
var foldI = strings.NewReplacer("\u0130", "i", "\u0131", "i")

// IsRestrictedDetour reserves the field across both signed wire decoders.
func IsRestrictedDetour(key string) bool {
	return strings.EqualFold(foldI.Replace(key), "restricted_detour")
}

const directReturnField = "direct_return_ipv4"

// IsDirectReturnIPv4 reserves all three spellings. Only the exact snake_case
// key may grant a return probe, and only on the marked managed peer.
func IsDirectReturnIPv4(field string) bool {
	field = foldI.Replace(field)
	return strings.EqualFold(field, directReturnField) || strings.EqualFold(field, "directReturnIPv4") ||
		strings.EqualFold(field, "direct-return-ipv4")
}

// IsLocalHoldField reserves the Android launch flag and registration evidence
// in every wire object, including transport headers. Values are opaque.
func IsLocalHoldField(key string) bool {
	key = foldI.Replace(key)
	return strings.EqualFold(key, "hold_for_path") || strings.EqualFold(key, "holdForPath") ||
		strings.EqualFold(key, "hold-for-path") || strings.EqualFold(key, "hold_identity_evidence") ||
		strings.EqualFold(key, "holdIdentityEvidence") || strings.EqualFold(key, "hold-identity-evidence")
}

// IsLocalNetBirdField is shared by the outbound, compiler and broker checks.
func IsLocalNetBirdField(key string) bool {
	folded := foldI.Replace(key)
	for _, local := range []string{"setup_key", "state_directory", "managed_namespace", "credential_pending", "recover_existing"} {
		if strings.EqualFold(folded, local) {
			return true
		}
	}
	return IsLocalHoldField(key)
}

func reservedOverlayKey(key string) bool {
	return IsRestrictedDetour(key) || IsDirectReturnIPv4(key) || IsLocalHoldField(key)
}

// Android checks every object key before parsing the plan. Walk preflighted
// containers once, preserving number syntax and string values.
func noNestedOverlayFields(raw json.RawMessage) bool {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '{' && raw[0] != '[' {
		return true
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var value any
	return d.Decode(&value) == nil && !containsKey(value, reservedOverlayKey)
}

// ContainsLocalHoldField checks a preflighted subscription object or array,
// including source fields that do not survive normalization.
func ContainsLocalHoldField(value any) bool {
	return containsKey(value, IsLocalHoldField)
}

func containsKey(value any, match func(string) bool) bool {
	switch v := value.(type) {
	case map[string]any:
		for key, child := range v {
			if match(key) || containsKey(child, match) {
				return true
			}
		}
	case []any:
		for _, child := range v {
			if containsKey(child, match) {
				return true
			}
		}
	}
	return false
}

func classify(node map[string]json.RawMessage) (bool, error) {
	var kind string
	if json.Unmarshal(node["type"], &kind) != nil || strings.TrimSpace(kind) == "" {
		return false, ErrUnsupported
	}
	managed, hasManaged := node["managed"]
	for field := range node {
		if IsLocalNetBirdField(field) || !noNestedOverlayFields(node[field]) ||
			IsRestrictedDetour(field) && (field != "restricted_detour" || kind != NetBirdWire || !hasManaged) ||
			IsDirectReturnIPv4(field) && (field != directReturnField || kind != NetBirdWire || !hasManaged) {
			return false, ErrUnsupported
		}
		folded := foldI.Replace(field)
		for _, canonical := range []string{"type", "managed", "management_url"} {
			if field != canonical && strings.EqualFold(folded, canonical) {
				return false, ErrUnsupported
			}
		}
		for _, forbidden := range []string{"providerType", "identityRef", "engineRef", "providerConfig"} {
			if strings.EqualFold(folded, forbidden) {
				return false, ErrUnsupported
			}
		}
	}
	if kind != NetBirdWire {
		alias := foldI.Replace(strings.TrimSpace(kind))
		// Panel names describe management APIs. Imported profiles keep their
		// own transport types regardless of the panel that issued them.
		lower := strings.ToLower(alias)
		if hasManaged || strings.EqualFold(alias, NetBirdWire) || strings.EqualFold(alias, "tailscale") ||
			strings.EqualFold(alias, "zerotier") || strings.HasPrefix(lower, "overlay.") ||
			strings.HasPrefix(lower, "panel.") || lower == "x-ui" || lower == "3x-ui" {
			return false, ErrUnsupported
		}
		return false, nil
	}
	var origin string
	if !hasManaged || json.Unmarshal(node["management_url"], &origin) != nil || origin == "" {
		return false, ErrUnsupported
	}
	if raw, present := node[directReturnField]; present {
		var mode, marker, address string
		if _, fixed := node["detour"]; fixed || json.Unmarshal(node["connection_mode"], &mode) != nil || mode != "direct" ||
			json.Unmarshal(node["restricted_detour"], &marker) != nil || !ValidID(marker) ||
			json.Unmarshal(raw, &address) != nil || !ValidNetBirdReturnTarget(origin, address) {
			return false, ErrUnsupported
		}
	}
	// An approved template can contain an empty reference and zero version.
	// Only the broker may replace these before the credential is requested.
	var ref map[string]json.RawMessage
	if json.Unmarshal(managed, &ref) != nil || len(ref) != 6 {
		return false, ErrUnsupported
	}
	for _, field := range []string{"overlayId", "resourceId", "networkId", "identityEpoch", "setupReference", "setupVersion"} {
		if _, ok := ref[field]; !ok {
			return false, ErrUnsupported
		}
	}
	return true, nil
}
