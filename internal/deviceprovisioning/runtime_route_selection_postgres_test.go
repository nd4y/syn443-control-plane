//go:build postgres

package deviceprovisioning

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

func TestRuntimeRouteViewOptInAgesAndBindsExactPublication(t *testing.T) {
	n, c, _ := configurationControlFixture(t)
	device := n.target.Device
	start := n.f.now
	installSelectorFixture(t, &n)
	publicationRevision := func() int64 {
		t.Helper()
		var rev int64
		if err := fixtureOwner.QueryRow(`SELECT revision FROM identity_devices WHERE id=$1`, device).Scan(&rev); err != nil {
			t.Fatal(err)
		}
		return rev
	}
	publish := func(now time.Time) {
		t.Helper()
		prior := publicationRevision()
		n.target.CurrentRevision = prior
		if _, err := fixtureOwner.Exec(`UPDATE identity_devices SET refresh_after=0 WHERE id=$1`, device); err != nil {
			t.Fatal(err)
		}
		if err := n.publisher.RunOnce(t.Context(), now); err != nil {
			t.Fatal(err)
		}
		if publicationRevision() != prior+1 {
			t.Fatal("fixture publisher did not advance the target device revision")
		}
	}
	publish(start)
	admin := n.f.v.p
	n.f.v.p.ACR, n.f.v.p.Methods = "0", nil

	seed := func(seq int64, at time.Time) enrollment.RuntimeRouteSelection {
		t.Helper()
		var rev int64
		var hash string
		var issued json.RawMessage
		err := fixtureOwner.QueryRow(`SELECT revision,publication_view->>'envelopeHash',publication_view->'settings'
			FROM identity_devices WHERE id=$1 AND publication_view->>'envelopeHash'=encode(sha256(publication),'hex')`, device).
			Scan(&rev, &hash, &issued)
		if err != nil {
			t.Fatal(err)
		}
		var settings policy.IssuedSettings
		if json.Unmarshal(issued, &settings) != nil || settings.Revision != rev {
			t.Fatal("fixture lacks a fresh issued selector")
		}
		selected := enrollment.RuntimeRouteSelection{SelectorIndex: -1, MemberIndex: -1, ObservedAtMs: at.UnixMilli() - 2_000}
		for i, node := range settings.Outbounds {
			switch node.Tag {
			case "pick":
				selected.SelectorIndex = i
			case "proxy":
				selected.MemberIndex = i
			}
		}
		if selected.SelectorIndex < 0 || selected.MemberIndex < 0 {
			t.Fatal("fixture publication did not preserve selector order")
		}
		raw, err := json.Marshal(map[string]any{
			"selection": selected, "sequence": seq, "receivedAtMs": at.UnixMilli(), "publicationHash": hash,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = fixtureOwner.Exec(`INSERT INTO identity_runtime_observations(device,key_thumbprint,sequence,report_hash,build,phase,
			policy_revision,engine_known,engine_active,network,sampled_at_ms,received_at_ms,selected_route)
			VALUES($1,$2,$3,$4,74,'online',$5,true,true,'wifi',$6,$6,$7::jsonb)
			ON CONFLICT(device) DO UPDATE SET sequence=EXCLUDED.sequence,policy_revision=EXCLUDED.policy_revision,
			sampled_at_ms=EXCLUDED.sampled_at_ms,received_at_ms=EXCLUDED.received_at_ms,selected_route=EXCLUDED.selected_route`,
			device, n.target.Thumbprint, seq, identity.Hash([]byte("synthetic-report")), rev, at.UnixMilli(), raw)
		if err != nil {
			t.Fatal(err)
		}
		return selected
	}
	view := func(label string, now time.Time, until int64, include bool) ConfigurationRuntimeObservation {
		t.Helper()
		value, err := c.runtimeObservation(t.Context(), n.actor.ID, device, label, until, now, include)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	call := func(id string, extra map[string]any) (any, error) {
		t.Helper()
		extra["id"] = device
		raw, token, proof := configurationCall(t, n, c, "configuration.runtime.get", identity.Hash([]byte(id)), extra)
		return c.ControlAction(t.Context(), token, proof, raw, start)
	}

	expected := seed(1, start)
	legacy, err := call("runtime-selector-legacy", map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	requireLegacyRouteView(t, legacy.(ConfigurationRuntimeObservation), "recent")
	explicitFalse, err := call("runtime-selector-explicit-v1", map[string]any{"includeSelectedRoute": false})
	if err != nil {
		t.Fatal(err)
	}
	requireLegacyRouteView(t, explicitFalse.(ConfigurationRuntimeObservation), "recent")
	wire, err := call("runtime-selector-v2", map[string]any{"includeSelectedRoute": true})
	if err != nil {
		t.Fatal(err)
	}
	requireSelectedRouteView(t, wire.(ConfigurationRuntimeObservation), expected, expected.ObservedAtMs+60_000)
	short := start.Add(10 * time.Second).Unix()
	requireSelectedRouteView(t, view("runtime-selector-operator-limit", start, short, true), expected, short*1000)
	if _, err := call("runtime-selector-header-shape", map[string]any{"includeSelectedRoute": nil}); !errors.Is(err, catalog.ErrDenied) {
		t.Fatal("invalid opt-in altered the existing authorization boundary", err)
	}
	if _, err := call("runtime-selector-extra", map[string]any{"includeSelectedRoute": true, "selector": 0}); !errors.Is(err, catalog.ErrDenied) {
		t.Fatal("request supplied its own selection metadata", err)
	}

	thresh := time.UnixMilli(expected.ObservedAtMs + 60_000)
	requireLegacyRouteView(t, view("runtime-selector-aged-out", thresh, thresh.Add(time.Minute).Unix(), true), "recent")
	var originalGrant string
	if err := fixtureOwner.QueryRow(`SELECT grant_hash FROM identity_accounts WHERE owner=$1`, n.target.Owner).Scan(&originalGrant); err != nil {
		t.Fatal(err)
	}
	changeGrant := func(grant string) {
		t.Helper()
		if _, err := fixtureOwner.Exec(`UPDATE identity_accounts SET grant_hash=$1 WHERE owner=$2`, grant, n.target.Owner); err != nil {
			t.Fatal(err)
		}
	}
	changeGrant(identity.Hash([]byte("synthetic-next-grant")))
	requireLegacyRouteView(t, view("runtime-selector-old-grant", start, start.Add(time.Minute).Unix(), true), "recent")
	changeGrant(originalGrant)

	newPolicy := start.Add(31 * time.Second)
	n.f.v.p = admin
	publish(newPolicy)
	requireLegacyRouteView(t, view("runtime-selector-new-publication", newPolicy, newPolicy.Add(time.Minute).Unix(), true), "recent")
	fresh := seed(2, newPolicy)
	requireSelectedRouteView(t, view("runtime-selector-new-selection", newPolicy, newPolicy.Add(time.Minute).Unix(), true), fresh, fresh.ObservedAtMs+60_000)
	legacyAt := newPolicy.Add(31 * time.Second)
	// Emulate the previous identity API: it only replaces v1 fields. The
	// retained sidecar must not be attributed to the replacement observation.
	if _, err := fixtureDevice.Exec(`UPDATE identity_runtime_observations SET sequence=3,
		sampled_at_ms=$1,received_at_ms=$1,report_hash=$3 WHERE device=$2`, legacyAt.UnixMilli(), device, identity.Hash([]byte("legacy-replacement-report"))); err != nil {
		t.Fatal("a prior writer cannot replace the ordinary observation", err)
	}
	var oldSidecarRetained bool
	if err := fixtureOwner.QueryRow(`SELECT selected_route IS NOT NULL FROM identity_runtime_observations WHERE device=$1`, device).
		Scan(&oldSidecarRetained); err != nil || !oldSidecarRetained {
		t.Fatal("fixture did not reproduce the old-writer sidecar", err)
	}
	requireLegacyRouteView(t, view("runtime-selector-legacy-writer", legacyAt, legacyAt.Add(time.Minute).Unix(), true), "recent")

	rekeyAt := legacyAt.Add(31 * time.Second)
	if _, err := fixtureOwner.Exec(`UPDATE identity_runtime_observations SET key_thumbprint=$1,sequence=4,sampled_at_ms=$2,
		received_at_ms=$2 WHERE device=$3`, identity.Hash([]byte("synthetic-old-public-key")), rekeyAt.UnixMilli(), device); err != nil {
		t.Fatal(err)
	}
	previous := view("runtime-selector-previous-key", rekeyAt, rekeyAt.Add(time.Minute).Unix(), true)
	if previous.State != "none" || previous.Report != nil || previous.SelectedRouteValidUntilMs != 0 {
		t.Fatal("an old device key exposed an observation")
	}
	if _, err := fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1`, n.actor.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := call("runtime-selector-revoked-reader", map[string]any{"includeSelectedRoute": true}); !errors.Is(err, catalog.ErrDenied) {
		t.Fatal("withdrawing the device read grant did not fence route projection", err)
	}
}

func installSelectorFixture(t *testing.T, n *networkFixture) {
	t.Helper()
	for i, change := range n.approved.Layers[0].Changes {
		if change.Path != "/graph" {
			continue
		}
		var graph configuration.Graph
		if err := json.Unmarshal(change.Value, &graph); err != nil {
			t.Fatal(err)
		}
		graph.Balancers = map[string]configuration.Balancer{"pick": {
			Type: "selector", Members: []string{"proxy", "alias"}, Default: "proxy",
		}}
		graph.Final = "pick"
		var err error
		change.Value, err = json.Marshal(graph)
		if err != nil {
			t.Fatal(err)
		}
		n.approved.Layers[0].Changes[i] = change
	}
	n.authority.Layers = networkLayersFunc(func(_ context.Context, target enrollment.ConfigurationTarget, _ time.Time) (*ApprovedNetworkLayers, error) {
		expected := n.target
		if expected.Device != target.Device {
			return nil, enrollment.ErrConfigurationUnassigned
		}
		if expected.CurrentRevision > 0 {
			// The published-device refresh reads canonical effective capabilities.
			expected.Capabilities = slices.Clone(expected.Capabilities)
			slices.Sort(expected.Capabilities)
		}
		if !sameNetworkTarget(expected, target) {
			t.Fatal("the current published binding changed")
		}
		approved := *n.approved
		approved.Target = target
		return &approved, nil
	})
}

func requireLegacyRouteView(t *testing.T, view ConfigurationRuntimeObservation, state string) {
	t.Helper()
	if view.State != state || view.Report == nil || view.Report.Version != 1 || view.Report.SelectedRoute != nil || view.SelectedRouteValidUntilMs != 0 {
		t.Fatal("legacy or expired route evidence changed the ordinary report")
	}
}

func requireSelectedRouteView(t *testing.T, view ConfigurationRuntimeObservation, want enrollment.RuntimeRouteSelection, deadline int64) {
	t.Helper()
	if view.State != "recent" || view.Report == nil || view.Report.Version != 2 || view.Report.SelectedRoute == nil ||
		*view.Report.SelectedRoute != want || view.SelectedRouteValidUntilMs != deadline {
		t.Fatal("the selected route is missing or exceeds its permitted lifetime")
	}
}
