package deviceprovisioning

import (
	"context"
	"strings"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/configuration"
)

// Index only effective leaves. A layer may supply one half of a static pair,
// and several static aliases or an adaptive binding can select the same pair.
type profileOrigins map[catalog.ProfileReference]map[configuration.Origin]bool

type layerProfileReference struct {
	catalog.ProfileReference
	configuration.Origin
}

func (profileOrigins) String() string          { return "ProfileOrigins([redacted])" }
func (profileOrigins) GoString() string        { return "ProfileOrigins([redacted])" }
func (layerProfileReference) String() string   { return "LayerProfileReference([redacted])" }
func (layerProfileReference) GoString() string { return "LayerProfileReference([redacted])" }

func networkProfileOrigins(plan configuration.NetworkPlan, effective configuration.Effective) ([]catalog.ProfileReference, profileOrigins, error) {
	refs, paths, err := networkReferencePaths(plan)
	if err != nil {
		return nil, nil, err
	}
	origins := make(profileOrigins, len(refs))
	used := make(map[string]bool)
	for _, ref := range refs {
		if ref.SourceID == "" || ref.ProfileID == "" {
			return nil, nil, configuration.ErrInvalid
		}
		origins[ref] = make(map[configuration.Origin]bool)
		for _, path := range paths[ref] {
			origin, ok := effective.Fields[path]
			if !ok {
				return nil, nil, configuration.ErrInvalid
			}
			origins[ref][origin] = true
			used[path] = true
		}
	}
	for path := range effective.Fields {
		if (strings.HasPrefix(path, "/graph/profiles/") || path == "/adaptive/bindingsB64") && !used[path] {
			return nil, nil, configuration.ErrInvalid
		}
	}
	return refs, origins, nil
}

// Match the complete authorized selection, then emit rows in reference and
// bundle order. An empty selection still has a non-nil, verified origin set.
func (origins profileOrigins) rows(refs []catalog.ProfileReference, layers []configuration.Layer) ([]layerProfileReference, error) {
	if origins == nil || len(origins) != len(refs) || len(layers) == 0 {
		return nil, configuration.ErrInvalid
	}
	order := make([]configuration.Origin, len(layers))
	registered := make(map[[2]string]bool, len(layers))
	for i, layer := range layers {
		key := [2]string{layer.Kind, layer.ID}
		if registered[key] || layer.Kind == "" || layer.ID == "" || layer.Revision < 1 {
			return nil, configuration.ErrInvalid
		}
		registered[key] = true
		order[i] = configuration.Origin{Kind: layer.Kind, LayerID: layer.ID, Revision: layer.Revision}
	}
	seen := make(map[catalog.ProfileReference]bool, len(refs))
	rows := make([]layerProfileReference, 0, len(refs))
	for _, ref := range refs {
		set := origins[ref]
		if seen[ref] || len(set) == 0 {
			return nil, configuration.ErrInvalid
		}
		seen[ref] = true
		start := len(rows)
		for _, origin := range order {
			if set[origin] {
				rows = append(rows, layerProfileReference{ref, origin})
			}
		}
		if len(rows)-start != len(set) {
			return nil, configuration.ErrInvalid
		}
	}
	return rows, nil
}

// The signed bundle describes what was issued. Current assignments may have
// changed independently and are neither an input to recovery nor its output.
func storedProfileReferences(ctx context.Context, bundles []LayerBundle, recipients []configuration.PreviewRecipient, device string, revision int64) ([]catalog.ProfileReference, []layerProfileReference, error) {
	if len(bundles) != len(recipients) {
		return nil, nil, configuration.ErrInvalid
	}
	var layers []configuration.Layer
	for i, bundle := range bundles {
		recipient := recipients[i]
		if bundle.Device != recipient.Device || bundle.BaseRevision != recipient.BaseRevision || bundle.BaseHash != recipient.BaseHash {
			return nil, nil, configuration.ErrInvalid
		}
		if bundle.Device == device {
			if layers != nil || bundle.BaseRevision != revision-1 || len(bundle.Layers) == 0 {
				return nil, nil, configuration.ErrInvalid
			}
			layers = bundle.Layers
		}
	}
	effective, plan, err := configuration.MergeNetworkPlan(ctx, layers)
	if err != nil {
		return nil, nil, err
	}
	refs, origins, err := networkProfileOrigins(plan, effective)
	if err != nil {
		return nil, nil, err
	}
	rows, err := origins.rows(refs, layers)
	if err != nil {
		return nil, nil, err
	}
	return refs, rows, nil
}
