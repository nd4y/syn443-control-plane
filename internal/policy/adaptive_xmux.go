package policy

import (
	"bytes"
	"encoding/base64"
	"encoding/json"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/overlay/binding"
)

// AdaptiveUsesXMux examines the actual compiled outbound objects. Even an
// explicit empty XMux object requires the newer adaptive client decoder.
func AdaptiveUsesXMux(engine []byte) (bool, error) {
	var root map[string]json.RawMessage
	if err := identity.DecodeConfiguration(engine, &root); err != nil || root == nil {
		return false, identity.ErrInvalid
	}
	return adaptiveUsesXMux(root)
}

func adaptiveUsesXMux(root map[string]json.RawMessage) (bool, error) {
	adaptive, exists := root["adaptive_routes"]
	if !exists {
		return false, nil
	}
	var wire map[string]json.RawMessage
	var encoded string
	if identity.DecodeConfiguration(adaptive, &wire) != nil ||
		json.Unmarshal(wire["catalogueB64"], &encoded) != nil || encoded == "" {
		return false, identity.ErrInvalid
	}
	catalogueRaw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return false, identity.ErrInvalid
	}
	var profiles map[string]json.RawMessage
	var outbounds []json.RawMessage
	if len(catalogueRaw) > 262144 || json.Unmarshal(catalogueRaw, &profiles) != nil || len(profiles) < 1 || len(profiles) > 500 ||
		identity.DecodeConfiguration(root["outbounds"], &outbounds) != nil || outbounds == nil {
		return false, identity.ErrInvalid
	}
	// Preserve the adaptive catalogue's larger root-member limit and its
	// canonical format. Each individual outbound still uses the closed decoder.
	if canonical, err := json.Marshal(profiles); err != nil || !bytes.Equal(canonical, catalogueRaw) {
		return false, identity.ErrInvalid
	}
	outer := len(outbounds)
	for _, node := range profiles {
		outbounds = append(outbounds, node)
	}
	usesXMux := false
	for index, node := range outbounds {
		var outbound map[string]json.RawMessage
		if identity.DecodeConfiguration(node, &outbound) != nil || outbound == nil || index >= outer && !binding.ValidCatalogueHop(outbound) {
			return false, identity.ErrInvalid
		}
		if string(outbound["type"]) != `"vless"` || outbound["transport"] == nil {
			continue
		}
		var transport map[string]json.RawMessage
		if json.Unmarshal(outbound["transport"], &transport) != nil || transport == nil {
			return false, identity.ErrInvalid
		}
		if fields, exists := transport["xmux"]; string(transport["type"]) == `"xhttp"` && exists {
			var settings map[string]json.RawMessage
			if json.Unmarshal(fields, &settings) != nil || settings == nil {
				return false, identity.ErrInvalid
			}
			usesXMux = true
		}
	}
	return usesXMux, nil
}
