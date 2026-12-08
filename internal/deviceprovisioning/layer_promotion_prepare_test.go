package deviceprovisioning

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

func promotionPureFixture(t *testing.T) (promotionPrepareInput, promotionDeviceView, ConfigurationDraft) {
	t.Helper()
	plan := configuration.NetworkPlan{SchemaVersion: 1,
		Graph:      configuration.Graph{Profiles: map[string]configuration.ProfileReference{"proxy": {SourceID: "synthetic-source", ProfileID: "synthetic-profile"}}, Chains: map[string]configuration.Chain{}, Balancers: map[string]configuration.Balancer{}, Final: "proxy"},
		Network:    configuration.NetworkSettings{SchemaVersion: 1, RequiredNetworks: []string{"tcp"}, DNSFinal: "system", DNSStrategy: "prefer_ipv4"},
		Activation: policy.Gate{TimeoutSeconds: 30, Checks: []policy.Check{{ID: "internet", Type: "https_204", Target: "https://health.example.invalid/generate_204", Required: true}}}}
	raw, _ := json.Marshal(plan)
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		t.Fatal("invalid synthetic plan")
	}
	base := configuration.Layer{Kind: "template", ID: "synthetic-template", Revision: 1, Changes: []configuration.Change{}, Permissions: []configuration.Permission{}}
	for _, name := range []string{"schemaVersion", "graph", "network", "activation"} {
		base.Changes = append(base.Changes, configuration.Change{Path: "/" + name, Operation: "set", Value: fields[name]})
	}
	group := configuration.Layer{Kind: "group", ID: "synthetic-group", Revision: 1, Changes: []configuration.Change{}, Permissions: []configuration.Permission{}}
	input := promotionPrepareInput{SourceDevice: "synthetic-device", SourceBaseRevision: 7, SourceBaseHash: strings.Repeat("a", 64), SourceDraftID: "synthetic-draft", SourceDraftRevision: 3, TargetKind: "group", TargetID: group.ID, TargetDraftID: "synthetic-promotion", Field: promotionStrategyField, ExpectedValue: "prefer_ipv6"}
	view := promotionDeviceView{device: input.SourceDevice, mode: "wifi", hash: input.SourceBaseHash, revision: 7, approvalUntilMs: 1800000600000, layers: []configuration.Layer{base, group}}
	device := configuration.Layer{Kind: "device", ID: input.SourceDevice, Revision: 1, Changes: []configuration.Change{{Path: promotionStrategyField, Operation: "set", Value: json.RawMessage(`"prefer_ipv6"`)}}, Permissions: []configuration.Permission{}}
	draft := ConfigurationDraft{ID: input.SourceDraftID, Revision: 3, SavedAtMs: 1800000000000, Proposal: LayerProposal{DraftID: input.SourceDraftID, DraftRevision: 3, TargetKind: "device", TargetID: input.SourceDevice, Mode: "wifi", ApprovalUntilMs: view.approvalUntilMs, Bundles: []LayerBundle{{Device: input.SourceDevice, BaseRevision: 7, BaseHash: input.SourceBaseHash, Layers: append(append([]configuration.Layer{}, view.layers...), device)}}}}
	return input, view, draft
}

func TestPromotionPrepareClosedScalarScopeAndRedactedDiagnostics(t *testing.T) {
	input, view, _ := promotionPureFixture(t)
	if !input.valid() {
		t.Fatal("valid source selection rejected")
	}
	for _, mutate := range []func(*promotionPrepareInput){
		func(v *promotionPrepareInput) { v.Field = "/graph" }, func(v *promotionPrepareInput) { v.Field = "/network" },
		func(v *promotionPrepareInput) { v.TargetKind = "device" }, func(v *promotionPrepareInput) { v.TargetKind = "user" },
		func(v *promotionPrepareInput) { v.ExpectedValue = "automatic" }, func(v *promotionPrepareInput) { v.SourceBaseHash = strings.Repeat("A", 64) },
		func(v *promotionPrepareInput) { v.SourceBaseRevision = 0 }, func(v *promotionPrepareInput) { v.SourceDraftRevision = 9007199254740992 },
		func(v *promotionPrepareInput) { v.TargetDraftID = v.SourceDraftID }, func(v *promotionPrepareInput) { v.SourceDevice = "*" },
	} {
		candidate := input
		mutate(&candidate)
		if candidate.valid() {
			t.Fatal("invalid scope admitted")
		}
	}
	for _, kind := range []string{"group", "template"} {
		for _, value := range []string{"prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only"} {
			candidate := input
			candidate.TargetKind = kind
			candidate.ExpectedValue = value
			if !candidate.valid() {
				t.Fatal("closed supported value rejected")
			}
		}
	}
	text := fmt.Sprintf("%v %#v %v %#v %v %#v", input, input, view, view, promotionPreparation{}, promotionPreparation{})
	if strings.Contains(text, input.SourceDevice) || strings.Contains(text, input.SourceBaseHash) {
		t.Fatal("diagnostic exposed source identity")
	}
}

func TestPromotionProjectionPreservesOwnedValuesAndRejectsOverlapsInEitherOrder(t *testing.T) {
	layer := configuration.Layer{Kind: "group", ID: "synthetic-group", Revision: 8, Priority: 17, Changes: []configuration.Change{{Path: "/network/dnsFinal", Operation: "set", Value: json.RawMessage(`"system"`)}, {Path: promotionStrategyField, Operation: "set", Value: json.RawMessage(`"prefer_ipv4"`)}}, Permissions: []configuration.Permission{{Path: "/network/dnsFinal", Mode: "locked"}}}
	before, _ := json.Marshal(layer)
	projected, err := projectPromotionStrategy(layer, "prefer_ipv6")
	if err != nil || projected.Revision != 9 || projected.Priority != 17 || !samePromotionValue(projected.Permissions, layer.Permissions) || !samePromotionValue(projected.Changes[0], layer.Changes[0]) {
		t.Fatal("projection clobbered another field", err)
	}
	unchanged, _ := json.Marshal(layer)
	if !bytes.Equal(before, unchanged) {
		t.Fatal("projection mutated caller memory")
	}
	for _, overlap := range []string{"/", "/network", "/network/dnsStrategy/value", promotionStrategyField} {
		for _, first := range []bool{false, true} {
			candidate := layer
			candidate.Changes = append([]configuration.Change(nil), layer.Changes...)
			extra := configuration.Change{Path: overlap, Operation: "set", Value: json.RawMessage(`"prefer_ipv4"`)}
			if first {
				candidate.Changes = append([]configuration.Change{extra}, candidate.Changes...)
			} else {
				candidate.Changes = append(candidate.Changes, extra)
			}
			if _, err := projectPromotionStrategy(candidate, "prefer_ipv6"); err == nil {
				t.Fatal("overlap accepted because of matching leaf position")
			}
		}
	}
	for _, mutate := range []func(*configuration.Layer){func(v *configuration.Layer) { v.Kind = "device" }, func(v *configuration.Layer) { v.Revision = 9007199254740991 }, func(v *configuration.Layer) { v.Changes[1].Operation = "delete" }} {
		candidate := layer
		candidate.Changes = append([]configuration.Change(nil), layer.Changes...)
		mutate(&candidate)
		if _, err := projectPromotionStrategy(candidate, "prefer_ipv6"); err == nil {
			t.Fatal("invalid target layer accepted")
		}
	}
	if _, err := projectPromotionStrategy(layer, "prefer_ipv4"); err == nil {
		t.Fatal("no-op target revision admitted")
	}
	empty := layer
	empty.Changes = []configuration.Change{layer.Changes[0]}
	added, err := projectPromotionStrategy(empty, "ipv6_only")
	if err != nil || len(added.Changes) != 2 || added.Revision != 9 {
		t.Fatal("independent scalar insertion failed", err)
	}
}

func TestPromotionSourceRequiresAnExactCurrentOwnEffectiveDelta(t *testing.T) {
	input, source, draft := promotionPureFixture(t)
	if value, err := sourcePromotionValue(context.Background(), input, source, draft); err != nil || value != input.ExpectedValue {
		t.Fatal("own selected scalar rejected", err)
	}
	for _, mutate := range []func(*promotionPrepareInput, *promotionDeviceView, *ConfigurationDraft){
		func(v *promotionPrepareInput, _ *promotionDeviceView, _ *ConfigurationDraft) { v.SourceDraftRevision++ },
		func(_ *promotionPrepareInput, v *promotionDeviceView, _ *ConfigurationDraft) { v.revision++ },
		func(_ *promotionPrepareInput, v *promotionDeviceView, _ *ConfigurationDraft) {
			v.hash = strings.Repeat("b", 64)
		},
		func(v *promotionPrepareInput, _ *promotionDeviceView, _ *ConfigurationDraft) {
			v.ExpectedValue = "ipv6_only"
		},
		func(_ *promotionPrepareInput, _ *promotionDeviceView, d *ConfigurationDraft) {
			d.Proposal.TargetKind = "group"
		},
		func(_ *promotionPrepareInput, _ *promotionDeviceView, d *ConfigurationDraft) {
			d.Proposal.Bundles[0].BaseRevision++
		},
		func(_ *promotionPrepareInput, _ *promotionDeviceView, d *ConfigurationDraft) {
			d.Proposal.Bundles[0].Layers[0].Revision++
		},
		func(_ *promotionPrepareInput, _ *promotionDeviceView, d *ConfigurationDraft) {
			d.Proposal.Bundles[0].Layers[2].Permissions = []configuration.Permission{{Path: promotionStrategyField, Mode: "locked"}}
		},
		func(_ *promotionPrepareInput, _ *promotionDeviceView, d *ConfigurationDraft) {
			d.Proposal.Bundles[0].Layers[2].ID = "another-device"
		},
		func(_ *promotionPrepareInput, _ *promotionDeviceView, d *ConfigurationDraft) {
			d.Proposal.Bundles[0].Layers[2].Changes[0].Value = json.RawMessage(`"prefer_ipv4"`)
		},
		func(_ *promotionPrepareInput, _ *promotionDeviceView, d *ConfigurationDraft) {
			d.Proposal.ApprovalUntilMs++
		},
	} {
		candidate, view, body := promotionPureFixture(t)
		mutate(&candidate, &view, &body)
		if _, err := sourcePromotionValue(context.Background(), candidate, view, body); err == nil {
			t.Fatal("stale, inherited or unauthorized source delta accepted")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := sourcePromotionValue(ctx, input, source, draft); err == nil {
		t.Fatal("cancelled extraction succeeded")
	}
}

func TestPromotionProtocolOptInPreservesTheLegacyClosedReply(t *testing.T) {
	now := time.Unix(1800000000, 0)
	c := &ConfigurationControl{}
	for _, payload := range []string{`{}`, `{"includePublicationComment":true}`, `{"includePromotionPrepare":true}`, `{"includePromotionPrepare":true,"includePublicationComment":true}`} {
		result, err := c.protocolInformation(context.Background(), json.RawMessage(payload), now.Unix()+60, func() time.Time { return now })
		if err != nil {
			t.Fatal("supported opt-in rejected", err)
		}
		raw, _ := json.Marshal(result)
		var fields map[string]json.RawMessage
		json.Unmarshal(raw, &fields)
		if strings.Contains(payload, "Promotion") {
			if result.PromotionPrepare == nil || result.PromotionPrepare.Version != 1 || !samePromotionValue(result.PromotionPrepare.Fields, []string{promotionStrategyField}) || !samePromotionValue(result.PromotionPrepare.TargetKinds, []string{"group", "template"}) {
				t.Fatal("descriptor widened")
			}
		} else if result.PromotionPrepare != nil || fields["promotionPrepare"] != nil {
			t.Fatal("default or comment-only reply changed")
		}
		if payload == `{}` && string(raw) != `{"version":1,"configurationRequestVersion":1}` {
			t.Fatal("old exact reply changed")
		}
	}
	for _, payload := range []string{`{"includePromotionPrepare":false}`, `{"includePromotionPrepare":null}`, `{"includePromotionPrepare":1}`, `{"includePromotionPrepare":"true"}`, `{"IncludePromotionPrepare":true}`, `{"includePromotionPrepare":true,"extra":1}`, `{"includePromotionPrepare":true,"includePublicationComment":false}`} {
		if _, err := c.protocolInformation(context.Background(), json.RawMessage(payload), now.Unix()+60, func() time.Time { return now }); err == nil {
			t.Fatal("non-closed opt-in accepted")
		}
	}
}

func TestPromotionPrepareBoundReceiptRetainsFreshMfaRequirement(t *testing.T) {
	r, principal, now := operationVersionReceipt(t, promotionPrepareAction, 1, json.RawMessage(`{}`))
	if _, _, _, err := verifyConfigurationReceipt(context.Background(), principal, r, "https://control.example.invalid", "mfa", now); err == nil {
		t.Fatal("preparation weakened source-draft MFA")
	}
	principal.value.ACR = "mfa"
	principal.value.AuthTime = now.Unix()
	principal.value.Methods = []string{"otp"}
	if _, envelope, _, err := verifyConfigurationReceipt(context.Background(), principal, r, "https://control.example.invalid", "mfa", now); err != nil || envelope.Action != promotionPrepareAction {
		t.Fatal("ordinary exact bound receipt rejected", err)
	}
}
