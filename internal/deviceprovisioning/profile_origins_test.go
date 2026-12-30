package deviceprovisioning

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/configuration"
)

func profileOriginBundle(t *testing.T) LayerBundle {
	t.Helper()
	_, view, _ := promotionPureFixture(t)
	base := view.layers[0]
	// Reuse the same ID and revision across two different kinds. The group
	// replaces only the source. Both aliases belong entirely to the device.
	group := configuration.Layer{Kind: "group", ID: base.ID, Revision: base.Revision, Changes: []configuration.Change{
		{Path: "/graph/profiles/proxy/sourceId", Operation: "set", Value: json.RawMessage(`"source-a"`)},
	}}
	device := configuration.Layer{Kind: "device", ID: "test-device", Revision: 9, Changes: []configuration.Change{
		{Path: "/graph/profiles/alias", Operation: "set", Value: json.RawMessage(`{"sourceId":"source-a","profileId":"synthetic-profile"}`)},
		{Path: "/graph/profiles/other", Operation: "set", Value: json.RawMessage(`{"sourceId":"source-b","profileId":"synthetic-profile"}`)},
	}}
	return LayerBundle{Device: device.ID, BaseRevision: 3, BaseHash: strings.Repeat("a", 64),
		Layers: []configuration.Layer{base, group, device}}
}

func TestProfileOriginsTrackSplitLeavesAndAliases(t *testing.T) {
	bundle := profileOriginBundle(t)
	effective, plan, err := configuration.MergeNetworkPlan(context.Background(), bundle.Layers)
	if err != nil {
		t.Fatal(err)
	}
	refs, origins, err := networkProfileOrigins(plan, effective)
	if err != nil || len(refs) != 2 || refs[0].SourceID != "source-a" || refs[1].SourceID != "source-b" {
		t.Fatal("overridden source survived or equal profile IDs were conflated", err)
	}
	rows, err := origins.rows(refs, bundle.Layers)
	if err != nil || len(rows) != 4 {
		t.Fatal("split and aliased references need four unique origins", err)
	}
	for i, layer := range bundle.Layers {
		if rows[i].ProfileReference != refs[0] || rows[i].Kind != layer.Kind || rows[i].LayerID != layer.ID || rows[i].Revision != layer.Revision {
			t.Fatal("origin missing from final pair")
		}
	}
	if rows[3].ProfileReference != refs[1] || rows[3].Origin != rows[2].Origin {
		t.Fatal("unrelated source inherited another layer")
	}
	raw, err := json.Marshal(rows[2])
	var wire map[string]any
	if err != nil || json.Unmarshal(raw, &wire) != nil || len(wire) != 5 || wire["sourceId"] != refs[0].SourceID ||
		wire["profileId"] != refs[0].ProfileID || wire["kind"] != "device" || wire["layerId"] != bundle.Device || wire["revision"] != float64(9) {
		t.Fatal("layer origin does not match the SQL record")
	}
	formatted := fmt.Sprintf("%v %#v %v %#v", origins, origins, rows[2], rows[2])
	if strings.Contains(formatted, bundle.Device) || strings.Contains(formatted, refs[0].SourceID) {
		t.Fatal("profile identity in diagnostics")
	}
}

func TestProfileOriginsRequireExactSelectionAndLayerVersions(t *testing.T) {
	layers := profileOriginBundle(t).Layers
	effective, plan, err := configuration.MergeNetworkPlan(context.Background(), layers)
	if err != nil {
		t.Fatal(err)
	}
	refs, origins, err := networkProfileOrigins(plan, effective)
	if err != nil || len(refs) != 2 {
		t.Fatal(err)
	}
	foreign := catalog.ProfileReference{SourceID: "different", ProfileID: refs[0].ProfileID}
	for _, selection := range [][]catalog.ProfileReference{nil, refs[:1], {refs[0], refs[0]}, {refs[0], foreign}, {refs[0], refs[1], foreign}} {
		if rows, err := origins.rows(selection, layers); err == nil || rows != nil {
			t.Fatal("accepted a partial, duplicate or unreviewed selection")
		}
	}
	stale := slices.Clone(layers)
	stale[1].Revision++
	for _, invalid := range [][]configuration.Layer{layers[1:], stale, append(slices.Clone(layers), layers[0])} {
		if rows, err := origins.rows(refs, invalid); err == nil || rows != nil {
			t.Fatal("missing, stale or duplicate layer accepted")
		}
	}
	for _, path := range []string{"/graph/profiles/proxy/sourceId", "/graph/profiles/proxy/profileId", "/graph/profiles/alias/profileId"} {
		before := effective.Fields[path]
		delete(effective.Fields, path)
		if got, index, err := networkProfileOrigins(plan, effective); err == nil || got != nil || index != nil {
			t.Fatal("incomplete alias was hidden by a complete alias")
		}
		effective.Fields[path] = before
	}
	effective.Fields["/graph/profiles/extra/profileId"] = effective.Fields["/graph/profiles/proxy/profileId"]
	if _, _, err := networkProfileOrigins(plan, effective); err == nil {
		t.Fatal("unselected profile origin accepted")
	}
	empty, index, err := networkProfileOrigins(configuration.NetworkPlan{}, configuration.Effective{})
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatal("a verified empty graph must clear both indices")
	}
	if rows, err := index.rows(nil, layers); err != nil || len(rows) != 0 {
		t.Fatal("empty selection retained stale origins")
	}
}

func TestStoredProfileOriginsBindSignedDeviceAndRevision(t *testing.T) {
	bundle := profileOriginBundle(t)
	other := bundle
	other.Device = "another-device"
	recipient := configuration.PreviewRecipient{Device: bundle.Device, BaseRevision: bundle.BaseRevision, BaseHash: bundle.BaseHash}
	second := recipient
	second.Device = other.Device
	bundles := []LayerBundle{other, bundle}
	recipients := []configuration.PreviewRecipient{second, recipient}
	recoverIndex := func(b []LayerBundle, r []configuration.PreviewRecipient, revision int64) ([]catalog.ProfileReference, []layerProfileReference, error) {
		return storedProfileReferences(context.Background(), b, r, bundle.Device, revision)
	}
	refs, rows, err := recoverIndex(bundles, recipients, 4)
	if err != nil || len(refs) != 2 || len(rows) != 4 || rows[2].Revision != 9 {
		t.Fatal("stored layer revisions were not recovered", err)
	}
	for _, bad := range []struct {
		b        []LayerBundle
		r        []configuration.PreviewRecipient
		revision int64
	}{
		{bundles, recipients, 5},
		{bundles[:1], recipients[:1], 4},
		{bundles, recipients[:1], 4},
		{bundles, []configuration.PreviewRecipient{recipient, second}, 4},
		{[]LayerBundle{bundle, bundle}, []configuration.PreviewRecipient{recipient, recipient}, 4},
	} {
		if pairs, rows, err := recoverIndex(bad.b, bad.r, bad.revision); err == nil || pairs != nil || rows != nil {
			t.Fatal("recovered a stale, missing, reordered or duplicate device")
		}
	}
}

func TestProfileOriginsCombineAdaptiveAndStaticBindings(t *testing.T) {
	shared := configuration.ProfileReference{SourceID: "source-a", ProfileID: "profile"}
	plan := adaptiveAuthorityPlan(t, []configuration.ProfileReference{shared, {SourceID: "source-b", ProfileID: "profile"}})
	plan.Graph.Profiles["proxy"] = shared
	base := configuration.Origin{Kind: "template", LayerID: "base", Revision: 1}
	group := configuration.Origin{Kind: "group", LayerID: "group", Revision: 2}
	effective := configuration.Effective{Fields: map[string]configuration.Origin{
		"/graph/profiles/proxy/sourceId": base, "/graph/profiles/proxy/profileId": base,
		"/adaptive/bindingsB64": group, "/adaptive/metadataB64": base,
	}}
	refs, origins, err := networkProfileOrigins(plan, effective)
	if err != nil || len(refs) != 2 || len(origins[refs[0]]) != 2 || !origins[refs[0]][base] || !origins[refs[0]][group] ||
		len(origins[refs[1]]) != 1 || !origins[refs[1]][group] {
		t.Fatal("adaptive bindings were omitted, duplicated or attributed to metadata", err)
	}
	delete(effective.Fields, "/adaptive/bindingsB64")
	if got, index, err := networkProfileOrigins(plan, effective); err == nil || got != nil || index != nil {
		t.Fatal("missing adaptive origin silently downgraded the graph")
	}
}
