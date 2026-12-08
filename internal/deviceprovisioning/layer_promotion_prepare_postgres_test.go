//go:build postgres

package deviceprovisioning

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/contracts"
	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

type promotionFixtureStage string

const (
	promotionFixtureInitialize        promotionFixtureStage = "initialize"
	promotionFixtureBaselinePreview   promotionFixtureStage = "baseline_preview"
	promotionFixtureBaselineAdmission promotionFixtureStage = "baseline_publish_admission"
	promotionFixtureBaselineCommit    promotionFixtureStage = "baseline_publish_commit"
	promotionFixtureOutsider          promotionFixtureStage = "outsider_seed"
	promotionFixtureSourceSave        promotionFixtureStage = "source_draft_save"
)

func promotionFixtureObservation(t *testing.T, stage promotionFixtureStage, complete bool, err error) {
	t.Helper()
	switch stage {
	case promotionFixtureInitialize, promotionFixtureBaselinePreview, promotionFixtureBaselineAdmission,
		promotionFixtureBaselineCommit, promotionFixtureOutsider, promotionFixtureSourceSave:
	default:
		t.Fatal("promotion_fixture_invalid_stage")
	}
	outcome := "started"
	if complete {
		outcome = "passed"
	}
	if err != nil {
		switch {
		case errors.Is(err, enrollment.ErrDenied):
			outcome = "denied"
		case errors.Is(err, enrollment.ErrConflict):
			outcome = "conflict"
		case errors.Is(err, enrollment.ErrUnavailable):
			outcome = "unavailable"
		default:
			outcome = "failed"
		}
	}
	t.Logf("promotion_fixture stage=%s outcome=%s", stage, outcome)
	if err != nil {
		t.Fatal("promotion_fixture_setup_failed")
	}
}

func advancePromotionFixtureAfterPreview(n networkFixture, preview ConfigurationPreviewResult) {
	// The independent producer stamps issuance after its actual compile work.
	// Subsequent fresh DPoP/publication must use a later synthetic time.
	next := time.UnixMilli(preview.Preview.IssuedAtMs).Add(time.Second)
	if !next.After(n.f.now) {
		next = n.f.now.Add(time.Second)
	}
	n.f.now = next
}

func runPromotionFixturePublication(n networkFixture, publisher *ConfigurationPublisher) error {
	started := time.Now()
	at := n.f.now
	err := publisher.RunOnce(context.Background(), at)
	// Carry the producer's real elapsed interval forward without sleeping or
	// changing a trusted cutoff, so source-save/read cannot precede commit.
	n.f.now = at.Add(time.Since(started) + time.Millisecond)
	return err
}

func promotionSQLFixture(t *testing.T, kind string) (networkFixture, *ConfigurationControl, promotionPrepareInput, *ConfigurationPublisher) {
	t.Helper()
	promotionFixtureObservation(t, promotionFixtureInitialize, false, nil)
	n, c, p, publisher := layerPublisherFixture(t)
	promotionFixtureObservation(t, promotionFixtureInitialize, true, nil)
	p.ApprovalUntilMs = n.approved.UntilMs
	seedConfigurationDevice(t, storedLayersFixture{n: n}, "synthetic-second", true)
	// A granular synthetic template exercises the bounded leaf-only contract.
	// Aggregate /network replacements remain covered as a rejected shape.
	if kind == "template" {
		changes := []configuration.Change{}
		for _, change := range p.Bundles[0].Layers[0].Changes {
			if change.Path != "/network" {
				changes = append(changes, change)
				continue
			}
			var fields map[string]json.RawMessage
			if json.Unmarshal(change.Value, &fields) != nil {
				t.Fatal("invalid synthetic network")
			}
			keys := make([]string, 0, len(fields))
			for key := range fields {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				changes = append(changes, configuration.Change{Path: "/network/" + key, Operation: "set", Value: fields[key]})
			}
		}
		p.Bundles[0].Layers[0].Changes = changes
	}
	group := configuration.Layer{Kind: "group", ID: "synthetic-group", Revision: 1, Changes: []configuration.Change{{Path: promotionStrategyField, Operation: "set", Value: json.RawMessage(`"prefer_ipv4"`)}}, Permissions: []configuration.Permission{}}
	if kind == "group" {
		p.Bundles[0].Layers = append(p.Bundles[0].Layers, group)
	}
	p.TargetKind, p.TargetID = "user", n.target.Owner
	p.Bundles = append(p.Bundles, LayerBundle{Device: "synthetic-second", Layers: p.Bundles[0].Layers})
	sort.Slice(p.Bundles, func(i, j int) bool { return p.Bundles[i].Device < p.Bundles[j].Device })
	promotionFixtureObservation(t, promotionFixtureBaselinePreview, false, nil)
	preview := prepareLayerPreview(t, n, c, p, publisher, "synthetic promotion baseline preview")
	promotionFixtureObservation(t, promotionFixtureBaselinePreview, true, nil)
	advancePromotionFixtureAfterPreview(n, preview)
	promotionFixtureObservation(t, promotionFixtureBaselineAdmission, false, nil)
	queueLayerPublish(t, n, c, preview, "synthetic promotion baseline publish")
	promotionFixtureObservation(t, promotionFixtureBaselineAdmission, true, nil)
	promotionFixtureObservation(t, promotionFixtureBaselineCommit, false, nil)
	promotionFixtureObservation(t, promotionFixtureBaselineCommit, true, runPromotionFixturePublication(n, publisher))
	promotionFixtureObservation(t, promotionFixtureOutsider, false, nil)
	seedConfigurationDevice(t, storedLayersFixture{n: n}, "synthetic-unassigned", true)
	promotionFixtureObservation(t, promotionFixtureOutsider, true, nil)
	var source LayerBundle
	for _, b := range p.Bundles {
		if b.Device == n.target.Device {
			source = b
		}
	}
	if source.Device == "" {
		t.Fatal("source missing from fixture")
	}
	base := ConfigurationDraft{ID: "synthetic-source-draft", Proposal: LayerProposal{DraftID: "synthetic-source-draft", DraftRevision: 1, TargetKind: "device", TargetID: n.target.Device, Mode: p.Mode, ApprovalUntilMs: p.ApprovalUntilMs,
		Bundles: []LayerBundle{{Device: n.target.Device, BaseRevision: 1, BaseHash: preview.Preview.DraftHash, Layers: append(append([]configuration.Layer{}, source.Layers...), configuration.Layer{Kind: "device", ID: n.target.Device, Revision: 1, Changes: []configuration.Change{{Path: promotionStrategyField, Operation: "set", Value: json.RawMessage(`"prefer_ipv6"`)}}, Permissions: []configuration.Permission{}})}}}}
	promotionFixtureObservation(t, promotionFixtureSourceSave, false, nil)
	draft, err := draftCall(t, n, c, "configuration.layers.draft.put", "synthetic promotion source save", map[string]any{"draft": base})
	promotionFixtureObservation(t, promotionFixtureSourceSave, true, err)
	targetID := group.ID
	if kind == "template" {
		targetID = source.Layers[0].ID
	}
	input := promotionPrepareInput{SourceDevice: n.target.Device, SourceBaseRevision: 1, SourceBaseHash: preview.Preview.DraftHash, SourceDraftID: draft.ID, SourceDraftRevision: draft.Revision, TargetKind: kind, TargetID: targetID, TargetDraftID: "synthetic-destination-draft", Field: promotionStrategyField, ExpectedValue: "prefer_ipv6"}
	return n, c, input, publisher
}

func preparePromotionCall(t *testing.T, n networkFixture, c *ConfigurationControl, input promotionPrepareInput, request string) (promotionPreparation, error) {
	t.Helper()
	raw, token, proof := configurationCall(t, n, c, promotionPrepareAction, identity.Hash([]byte(request)), input)
	value, err := c.Dispatch(context.Background(), token, proof, raw, n.f.now)
	if err != nil {
		return promotionPreparation{}, err
	}
	result, ok := value.(promotionPreparation)
	if !ok {
		t.Fatal("unexpected production preparation response")
	}
	return result, nil
}

func TestSQLPromotionPrepareOrdinaryRestrictedApiPreservesScopeAndPublishesThroughExistingAuthority(t *testing.T) {
	for _, kind := range []string{"group", "template"} {
		t.Run(kind, func(t *testing.T) {
			n, c, input, publisher := promotionSQLFixture(t, kind)
			if err := ConfigurationRuntimeRole(context.Background(), c.Store.DB, false); err != nil {
				t.Fatal("fixture API role broadened", err)
			}
			var role string
			if err := c.Store.DB.QueryRow(`SELECT current_user`).Scan(&role); err != nil || role != "syn443_control_api" {
				t.Fatal("not actual API LOGIN", err)
			}
			prepared, err := preparePromotionCall(t, n, c, input, "synthetic promotion prepare")
			if err != nil {
				t.Fatal("ordinary preparation denied", err)
			}
			if len(prepared.Recipients) != 2 || len(prepared.Proposal.Bundles) != 2 || prepared.Source.Device != input.SourceDevice || prepared.Target.Revision != 1 || prepared.Proposal.ApprovalUntilMs != n.approved.UntilMs {
				t.Fatal("scope or original approval horizon changed")
			}
			compiler, err := contracts.NewControlCompiler()
			if err != nil {
				t.Fatal(err)
			}
			schema, err := compiler.Compile(contracts.ControlSchemaURL + "#/components/schemas/ConfigurationPromotionPreparation")
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := json.Marshal(prepared)
			var object any
			if json.Unmarshal(raw, &object) != nil || schema.Validate(object) != nil {
				t.Fatal("actual DTO differs from closed shared contract")
			}
			for _, forbidden := range []string{"\"owner\"", "\"jkt\"", "\"grantHash\"", "\"privateKey\"", "\"password\"", "\"credential\"", "\"ticket\""} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatal("preparation exposed private authority")
				}
			}
			for i, bundle := range prepared.Proposal.Bundles {
				if prepared.Recipients[i].Device != bundle.Device || !prepared.Recipients[i].EffectiveChanged || prepared.Recipients[i].Before != "prefer_ipv4" || prepared.Recipients[i].After != prepared.Value {
					t.Fatal("recipient/effective projection differs")
				}
				if bundle.BaseRevision != 1 || bundle.BaseHash != input.SourceBaseHash {
					t.Fatal("current recipient base lost")
				}
				found := 0
				for _, layer := range bundle.Layers {
					if layer.Kind == kind && layer.ID == input.TargetID {
						found++
						if layer.Revision != 2 {
							t.Fatal("target layer revision skipped")
						}
					}
				}
				if found != 1 {
					t.Fatal("target absent or duplicated")
				}
			}
			var heads, privateDrafts int
			if err := fixtureOwner.QueryRow(`SELECT count(*) FROM managed_configuration_heads WHERE revision<>1 OR device='synthetic-unassigned'`).Scan(&heads); err != nil || heads != 0 {
				t.Fatal("read changed a head", err)
			}
			if err := fixtureOwner.QueryRow(`SELECT count(*) FROM managed_configuration_drafts`).Scan(&privateDrafts); err != nil || privateDrafts != 1 {
				t.Fatal("read saved a destination draft", err)
			}
			// The ordinary reviewed producer remains the only publication authority.
			if _, err := draftCall(t, n, c, "configuration.layers.draft.put", "synthetic prepared destination save", map[string]any{"draft": ConfigurationDraft{ID: prepared.Proposal.DraftID, Proposal: prepared.Proposal}}); err != nil {
				t.Fatal(err)
			}
			preview := prepareLayerPreview(t, n, c, prepared.Proposal, publisher, "synthetic prepared destination preview")
			advancePromotionFixtureAfterPreview(n, preview)
			queueLayerPublish(t, n, c, preview, "synthetic prepared destination publish")
			if err := runPromotionFixturePublication(n, publisher); err != nil {
				t.Fatal(err)
			}
			if err := fixtureOwner.QueryRow(`SELECT count(*) FROM managed_configuration_heads WHERE revision=2`).Scan(&heads); err != nil || heads != 2 {
				t.Fatal("existing publisher did not commit complete cohort", err)
			}
			if err := fixtureOwner.QueryRow(`SELECT count(*) FROM managed_configuration_heads WHERE device='synthetic-unassigned'`).Scan(&heads); err != nil || heads != 0 {
				t.Fatal("publication touched outsider", err)
			}
		})
	}
}

func TestSQLPromotionPrepareRejectsStaleSourceHiddenRecipientsAndUnfreshMfaWithoutDisclosure(t *testing.T) {
	for _, kind := range []string{"draft-revision", "source-head", "wrong-target", "aggregate-template", "hidden-recipient", "unfresh-mfa"} {
		t.Run(kind, func(t *testing.T) {
			n, c, input, _ := promotionSQLFixture(t, "group")
			switch kind {
			case "draft-revision":
				input.SourceDraftRevision++
			case "source-head":
				input.SourceBaseRevision++
			case "wrong-target":
				input.TargetID = "unknown-group"
			case "aggregate-template":
				input.TargetKind = "template"
				input.TargetID = "template-a"
			case "unfresh-mfa":
				n.f.v.p.ACR = "0"
				n.f.v.p.Methods = nil
				n.f.v.p.AuthTime = n.f.now.Add(-time.Hour).Unix()
			case "hidden-recipient":
				if _, err := fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1`, n.actor.ID); err != nil {
					t.Fatal(err)
				}
				for _, action := range []string{"configuration.drafts.read", "configuration.drafts.write", "configuration.preview"} {
					if _, err := fixtureOwner.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES($1,$2,'group',$3,$4)`, n.actor.ID, action, input.TargetID, n.f.now.Unix()+600); err != nil {
						t.Fatal(err)
					}
				}
				for _, grant := range [][3]string{{"configuration.drafts.read", "device", n.target.Device}, {"configuration.assignments.write", "device", n.target.Device}, {"configuration.layers.read", "template", "template-a"}, {"configuration.layers.read", "group", input.TargetID}} {
					if _, err := fixtureOwner.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES($1,$2,$3,$4,$5)`, n.actor.ID, grant[0], grant[1], grant[2], n.f.now.Unix()+600); err != nil {
						t.Fatal(err)
					}
				}
			}
			result, err := preparePromotionCall(t, n, c, input, "synthetic invalid promotion "+kind)
			if err == nil {
				t.Fatal("invalid promotion disclosed a result")
			}
			if kind == "unfresh-mfa" && !errors.Is(err, enrollment.ErrDenied) {
				t.Fatal("first slice unexpectedly introduced an MFA disclosure preflight", err)
			}
			if len(result.Recipients) != 0 || len(result.Proposal.Bundles) != 0 {
				t.Fatal("denial disclosed partial cohort")
			}
			var effects int
			if err := fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_audit WHERE action=$1`, promotionPrepareAction).Scan(&effects); err != nil || effects != 0 {
				t.Fatal("failed preparation committed audit/body", err)
			}
		})
	}
}

func TestSQLPromotionPrepareFreshReadRetryHasNoPublicationReceiptOrEffect(t *testing.T) {
	n, c, input, _ := promotionSQLFixture(t, "group")
	first, err := preparePromotionCall(t, n, c, input, "synthetic repeated advisory read")
	if err != nil {
		t.Fatal(err)
	}
	second, err := preparePromotionCall(t, n, c, input, "synthetic repeated advisory read")
	if err != nil {
		t.Fatal("fresh read reused request ID incorrectly treated as write", err)
	}
	if !samePromotionValue(first.Proposal, second.Proposal) || first.Target != second.Target {
		t.Fatal("unchanged source produced another proposal")
	}
	var count int
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_audit WHERE action=$1 AND request_id=$2`, promotionPrepareAction, identity.Hash([]byte("synthetic repeated advisory read"))).Scan(&count); err != nil || count != 2 {
		t.Fatal("advisory audit retry contract differs", err)
	}
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM managed_configuration_requests WHERE target_kind='group'`).Scan(&count); err != nil || count != 0 {
		t.Fatal("read created a preview/publication job", err)
	}
}

func writePromotionDraftFixture(t *testing.T, tx *sql.Tx, n networkFixture, c *ConfigurationControl, draft ConfigurationDraft, expiry int64) {
	t.Helper()
	raw, err := json.Marshal(draft)
	if err != nil {
		t.Fatal(err)
	}
	sealed := c.Store.Seal(raw, configurationDraftAAD(n.actor.ID, draft.ID, draft.Revision))
	if _, err := tx.Exec(`UPDATE managed_configuration_drafts SET revision=$3,body_hash=$4,body=$5,saved_ms=$6,expires_ms=$7 WHERE actor=$1 AND id=$2`, n.actor.ID, draft.ID, draft.Revision, configurationHash(raw), sealed, draft.SavedAtMs, expiry); err != nil {
		t.Fatal(err)
	}
}

func TestSQLPromotionPrepareOriginalDraftExpiryBoundsAdvisoryOnly(t *testing.T) {
	n, c, input, _ := promotionSQLFixture(t, "group")
	draft, err := c.getDraft(context.Background(), n.actor.ID, input.SourceDraftID, n.f.now.Unix()+300, n.f.now)
	if err != nil {
		t.Fatal(err)
	}
	draft.Revision++
	draft.Proposal.DraftRevision = draft.Revision
	draft.Proposal.ApprovalUntilMs = n.f.now.Add(time.Minute).UnixMilli()
	expires := n.f.now.Add(20 * time.Second).UnixMilli()
	tx, err := fixtureOwner.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	writePromotionDraftFixture(t, tx, n, c, draft, expires)
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	input.SourceDraftRevision = draft.Revision
	result, err := preparePromotionCall(t, n, c, input, "synthetic draft expiry bound")
	if err != nil || result.ExpiresAtMs != expires || result.Proposal.ApprovalUntilMs != n.approved.UntilMs {
		t.Fatal("draft expiry extended or source approval leaked into destination", err)
	}
	if _, err := c.preparePromotion(context.Background(), n.actor.ID, identity.Hash([]byte("synthetic expired draft")), input, n.f.now.Unix()+300, n.f.now.Add(21*time.Second)); err == nil {
		t.Fatal("expired original draft prepared")
	}
}

func TestSQLPromotionPrepareSourceWaitAndSharedPublisherLockFenceInterveningEdits(t *testing.T) {
	n, c, input, _ := promotionSQLFixture(t, "group")
	draft, err := c.getDraft(context.Background(), n.actor.ID, input.SourceDraftID, n.f.now.Unix()+300, n.f.now)
	if err != nil {
		t.Fatal(err)
	}
	blocker, err := fixtureOwner.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback()
	if _, err := blocker.Exec(`SELECT 1 FROM managed_configuration_drafts WHERE actor=$1 AND id=$2 FOR UPDATE`, n.actor.ID, input.SourceDraftID); err != nil {
		t.Fatal(err)
	}
	finished := make(chan error, 1)
	joined := false
	go func() {
		_, err := c.preparePromotion(context.Background(), n.actor.ID, identity.Hash([]byte("synthetic blocked prepare")), input, n.f.now.Unix()+300, n.f.now)
		finished <- err
	}()
	t.Cleanup(func() {
		_ = blocker.Rollback()
		if !joined {
			select {
			case <-finished:
			case <-time.After(6 * time.Second):
				t.Error("owned preparation outlived fixture cleanup")
			}
		}
	})
	limit := time.Now().Add(2 * time.Second)
	blocked := false
	for time.Now().Before(limit) {
		if err := fixtureOwner.QueryRow(`SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename='syn443_control_api' AND wait_event_type='Lock' AND query LIKE 'SELECT target_kind,target_id,revision,body_hash,body,saved_ms,expires_ms,discarded%')`).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !blocked {
		t.Fatal("preparation did not reach the same-transaction source read")
	}
	writer, err := fixtureOwner.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Rollback()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	_, err = writer.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('configuration-layer-authority',0))`)
	expired := errors.Is(ctx.Err(), context.DeadlineExceeded)
	cancel()
	if err == nil || !expired {
		t.Fatal("canonical head/parent/cohort writer bypassed shared capture")
	}
	_ = writer.Rollback()
	draft.Revision++
	draft.Proposal.DraftRevision = draft.Revision
	writePromotionDraftFixture(t, blocker, n, c, draft, n.f.now.Add(time.Hour).UnixMilli())
	if err := blocker.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-finished:
		joined = true
		if !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("old source revision reused after actual row wait", err)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("owned preparation failed to drain")
	}
}

func TestSQLPromotionPrepareOldSnapshotCannotPreviewAnExpandedAssignedCohort(t *testing.T) {
	n, c, input, publisher := promotionSQLFixture(t, "group")
	prepared, err := preparePromotionCall(t, n, c, input, "synthetic pre-expansion preparation")
	if err != nil {
		t.Fatal(err)
	}
	inventory, err := c.inventory(context.Background(), n.actor.ID, n.target.Device, false, n.f.now.Unix()+300, n.f.now)
	if err != nil {
		t.Fatal(err)
	}
	// Another ordinary publication attaches an existing approved device to the
	// same old group. It never receives a caller-invented recipient identity.
	p := LayerProposal{DraftID: "synthetic-new-member", DraftRevision: 1, TargetKind: "device", TargetID: "synthetic-unassigned", Mode: inventory.Mode, ApprovalUntilMs: inventory.ApprovalUntilMs, Bundles: []LayerBundle{{Device: "synthetic-unassigned", Layers: inventory.Layers}}}
	preview := prepareLayerPreview(t, n, c, p, publisher, "synthetic member attachment preview")
	advancePromotionFixtureAfterPreview(n, preview)
	queueLayerPublish(t, n, c, preview, "synthetic member attachment publish")
	if err := runPromotionFixturePublication(n, publisher); err != nil {
		t.Fatal(err)
	}
	job := queueConfigurationWork(t, n, c, prepared.Proposal, "synthetic stale cohort preview")
	if err := publisher.RunOnce(context.Background(), n.f.now); err == nil {
		t.Fatal("stale prepared cohort unexpectedly verified")
	}
	var state string
	if err := fixtureOwner.QueryRow(`SELECT state FROM managed_configuration_requests WHERE id=$1`, job.ID).Scan(&state); err != nil || state != "rejected" {
		t.Fatal("stale preview did not fail closed", err)
	}
	var changed int
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM managed_configuration_heads WHERE revision<>1`).Scan(&changed); err != nil || changed != 0 {
		t.Fatal("stale preparation partly changed assigned heads", err)
	}
}

func TestSQLPromotionPrepareRejectsMixedApprovalHorizonsWithoutShortening(t *testing.T) {
	n, c, input, publisher := promotionSQLFixture(t, "group")
	// An ordinary device publication can narrow that recipient's approval while
	// leaving the shared group body unchanged.
	inventory, err := c.inventory(context.Background(), n.actor.ID, "synthetic-second", false, n.f.now.Unix()+300, n.f.now)
	if err != nil {
		t.Fatal(err)
	}
	p := LayerProposal{DraftID: "synthetic-shorter-approval", DraftRevision: 1, TargetKind: "device", TargetID: inventory.Device, Mode: inventory.Mode, ApprovalUntilMs: inventory.ApprovalUntilMs - 60000, Bundles: []LayerBundle{{Device: inventory.Device, BaseRevision: inventory.Revision, BaseHash: inventory.Hash, Layers: inventory.Layers}}}
	preview := prepareLayerPreview(t, n, c, p, publisher, "synthetic shorter approval preview")
	advancePromotionFixtureAfterPreview(n, preview)
	queueLayerPublish(t, n, c, preview, "synthetic shorter approval publish")
	if err := runPromotionFixturePublication(n, publisher); err != nil {
		t.Fatal(err)
	}
	if _, err := preparePromotionCall(t, n, c, input, "synthetic incompatible approval"); err == nil {
		t.Fatal("DNS-only projection silently shortened another horizon")
	}
}

func TestSQLPromotionPrepareShowsPreservedDeviceOverrideWithoutClaimingAnEffectiveChange(t *testing.T) {
	n, c, input, publisher := promotionSQLFixture(t, "group")
	inventory, err := c.inventory(context.Background(), n.actor.ID, "synthetic-second", false, n.f.now.Unix()+300, n.f.now)
	if err != nil {
		t.Fatal(err)
	}
	layers := append(append([]configuration.Layer{}, inventory.Layers...), configuration.Layer{Kind: "device", ID: inventory.Device, Revision: 1, Changes: []configuration.Change{{Path: promotionStrategyField, Operation: "set", Value: json.RawMessage(`"ipv4_only"`)}}, Permissions: []configuration.Permission{}})
	p := LayerProposal{DraftID: "synthetic-device-override", DraftRevision: 1, TargetKind: "device", TargetID: inventory.Device, Mode: inventory.Mode, ApprovalUntilMs: inventory.ApprovalUntilMs, Bundles: []LayerBundle{{Device: inventory.Device, BaseRevision: inventory.Revision, BaseHash: inventory.Hash, Layers: layers}}}
	preview := prepareLayerPreview(t, n, c, p, publisher, "synthetic preserved override preview")
	advancePromotionFixtureAfterPreview(n, preview)
	queueLayerPublish(t, n, c, preview, "synthetic preserved override publish")
	if err := runPromotionFixturePublication(n, publisher); err != nil {
		t.Fatal(err)
	}
	prepared, err := preparePromotionCall(t, n, c, input, "synthetic masked effect preparation")
	if err != nil {
		t.Fatal(err)
	}
	for i, effect := range prepared.Recipients {
		if effect.Device == inventory.Device {
			if effect.Before != "ipv4_only" || effect.After != "ipv4_only" || effect.EffectiveChanged || prepared.Proposal.Bundles[i].BaseRevision != 2 || !samePromotionValue(prepared.Proposal.Bundles[i].Layers[len(layers)-1], layers[len(layers)-1]) {
				t.Fatal("device override was removed or effect fabricated")
			}
			return
		}
	}
	t.Fatal("masked recipient omitted from full cohort")
}

func TestSQLPromotionPrepareDiagnosticsRedactActualFixtureBindings(t *testing.T) {
	n, c, input, _ := promotionSQLFixture(t, "group")
	prepared, err := preparePromotionCall(t, n, c, input, "synthetic diagnostic preparation")
	if err != nil {
		t.Fatal(err)
	}
	text := fmt.Sprintf("%v %#v", prepared, prepared)
	if strings.Contains(text, n.target.Device) || strings.Contains(text, input.SourceBaseHash) || strings.Contains(text, n.target.Owner) {
		t.Fatal("diagnostic formatting exposed a binding")
	}
}
