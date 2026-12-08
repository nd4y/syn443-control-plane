//go:build postgres

package deviceprovisioning

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func promotionDraftPayload(prepared promotionPreparation) map[string]any {
	return map[string]any{"draft": ConfigurationDraft{ID: prepared.Proposal.DraftID, Proposal: prepared.Proposal}, "promotion": promotionDraftReview(prepared)}
}

func editPromotionSource(t *testing.T, n networkFixture, c *ConfigurationControl, input promotionPrepareInput) {
	t.Helper()
	draft, err := c.getDraft(context.Background(), n.actor.ID, input.SourceDraftID, n.f.now.Unix()+300, n.f.now)
	if err != nil {
		t.Fatal("ordinary source read denied", err)
	}
	draft.SavedAtMs = 0
	draft.Proposal.DraftRevision = draft.Revision + 1
	for i := range draft.Proposal.Bundles[0].Layers {
		layer := &draft.Proposal.Bundles[0].Layers[i]
		if layer.Kind == "device" && layer.ID == input.SourceDevice {
			layer.Changes[0].Value = json.RawMessage(`"ipv4_only"`)
		}
	}
	if _, err := draftCall(t, n, c, "configuration.layers.draft.put", "synthetic later source edit", map[string]any{"draft": draft}); err != nil {
		t.Fatal("ordinary source revision denied", err)
	}
}

func assertPromotionDraftAbsent(t *testing.T, n networkFixture, destination, operation string) {
	t.Helper()
	var count int
	if err := fixtureOwner.QueryRow(`SELECT
 (SELECT count(*) FROM managed_configuration_drafts WHERE actor=$1 AND id=$2)+
 (SELECT count(*) FROM managed_configuration_draft_ops WHERE actor=$1 AND request_id=$3)+
 (SELECT count(*) FROM managed_configuration_operations WHERE actor=$1 AND family='draft' AND request_id=$3)`, n.actor.ID, destination, identity.Hash([]byte(operation))).Scan(&count); err != nil || count != 0 {
		t.Fatal("denied copy left a draft or receipt effect", err)
	}
}

func TestSQLPromotionDraftCreateOrdinaryApiSavesPrivateSnapshotAndUsesSignedPublication(t *testing.T) {
	for _, kind := range []string{"group", "template"} {
		t.Run(kind, func(t *testing.T) {
			n, c, input, publisher := promotionSQLFixture(t, kind)
			if err := ConfigurationRuntimeRole(context.Background(), c.Store.DB, false); err != nil {
				t.Fatal("API role changed", err)
			}
			prepared, err := preparePromotionCall(t, n, c, input, "synthetic guarded draft review")
			if err != nil {
				t.Fatal("review denied", err)
			}
			saved, err := draftCall(t, n, c, "configuration.layers.draft.put", "synthetic guarded destination save", promotionDraftPayload(prepared))
			if err != nil || saved.Revision != 1 || saved.SavedAtMs <= 0 || !samePromotionValue(saved.Proposal, prepared.Proposal) {
				t.Fatal("guarded snapshot save denied or changed", err)
			}
			readback, err := c.getDraft(context.Background(), n.actor.ID, saved.ID, n.f.now.Unix()+300, n.f.now)
			if err != nil || !samePromotionValue(readback, saved) {
				t.Fatal("ordinary actor-private readback differs", err)
			}
			var count int
			if err := fixtureOwner.QueryRow(`SELECT count(*) FROM managed_configuration_heads WHERE revision<>1`).Scan(&count); err != nil || count != 0 {
				t.Fatal("draft save published a configuration", err)
			}
			preview := prepareLayerPreview(t, n, c, saved.Proposal, publisher, "synthetic guarded snapshot preview")
			advancePromotionFixtureAfterPreview(n, preview)
			queueLayerPublish(t, n, c, preview, "synthetic guarded snapshot publish")
			if err := runPromotionFixturePublication(n, publisher); err != nil {
				t.Fatal("ordinary signed publication denied", err)
			}
			if err := fixtureOwner.QueryRow(`SELECT count(*) FROM managed_configuration_heads WHERE revision=2`).Scan(&count); err != nil || count != 2 {
				t.Fatal("publication missed exact cohort", err)
			}
			if err := fixtureOwner.QueryRow(`SELECT count(*) FROM managed_configuration_heads WHERE device='synthetic-unassigned'`).Scan(&count); err != nil || count != 0 {
				t.Fatal("publication touched outsider", err)
			}
		})
	}
}

func TestSQLPromotionDraftCreateRejectsStaleOrTamperedReviewWithoutEffects(t *testing.T) {
	for _, name := range []string{"source-edit", "source-base", "target-review", "recipient-review", "proposal-horizon", "hidden-recipient", "unfresh-mfa"} {
		t.Run(name, func(t *testing.T) {
			n, c, input, _ := promotionSQLFixture(t, "group")
			prepared, err := preparePromotionCall(t, n, c, input, "synthetic guarded negative review")
			if err != nil {
				t.Fatal("review denied", err)
			}
			payload := promotionDraftPayload(prepared)
			review := payload["promotion"].(promotionDraftCreation)
			switch name {
			case "source-edit":
				editPromotionSource(t, n, c, input)
			case "source-base":
				review.Source.BaseRevision++
			case "target-review":
				review.Target.Hash = strings.Repeat("c", 64)
			case "recipient-review":
				review.Recipients[0].Before = "ipv4_only"
			case "proposal-horizon":
				draft := payload["draft"].(ConfigurationDraft)
				draft.Proposal.ApprovalUntilMs--
				payload["draft"] = draft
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
			case "unfresh-mfa":
				n.f.v.p.ACR, n.f.v.p.Methods, n.f.v.p.AuthTime = "0", nil, n.f.now.Add(-time.Hour).Unix()
			}
			payload["promotion"] = review
			operation := "synthetic guarded denied save " + name
			if _, err := draftCall(t, n, c, "configuration.layers.draft.put", operation, payload); err == nil || (name == "unfresh-mfa" && !errors.Is(err, enrollment.ErrDenied)) {
				t.Fatal("invalid copy was admitted or assurance scope changed", err)
			}
			assertPromotionDraftAbsent(t, n, input.TargetDraftID, operation)
		})
	}
}

func TestSQLPromotionDraftCreateLostReplyReconcilesOriginalSnapshotAfterSourceChanges(t *testing.T) {
	n, c, input, _ := promotionSQLFixture(t, "group")
	prepared, err := preparePromotionCall(t, n, c, input, "synthetic lost reply review")
	if err != nil {
		t.Fatal(err)
	}
	payload := promotionDraftPayload(prepared)
	operation := "synthetic guarded lost reply save"
	raw, token, proof := configurationCall(t, n, c, "configuration.layers.draft.put", identity.Hash([]byte(operation)), payload)
	first, err := c.Dispatch(context.Background(), token, proof, raw, n.f.now)
	if err != nil {
		t.Fatal("initial guarded save denied", err)
	}
	editPromotionSource(t, n, c, input)
	// The exact committed body is replayed before rechecking the changed source.
	replayed, err := draftCall(t, n, c, "configuration.layers.draft.put", operation, payload)
	if err != nil || !samePromotionValue(replayed, first) {
		t.Fatal("lost reply did not retain the exact independent snapshot", err)
	}
	outcome, err := reconcileCall(t, n, c, raw, "lookup")
	if err != nil || outcome.Outcome != "RECORDED" || outcome.EffectID != input.TargetDraftID || outcome.EffectRevision != 1 {
		t.Fatal("guarded body could not reconcile ordinary receipt", err)
	}
	if _, err := draftCall(t, n, c, "configuration.layers.draft.put", "synthetic guarded stale new operation", payload); err == nil {
		t.Fatal("new operation reused an already-created destination")
	}
	stale := promotionDraftPayload(prepared)
	staleDraft := stale["draft"].(ConfigurationDraft)
	staleDraft.ID, staleDraft.Proposal.DraftID = "synthetic-stale-new-copy", "synthetic-stale-new-copy"
	stale["draft"] = staleDraft
	staleOperation := "synthetic guarded new destination old source"
	if _, err := draftCall(t, n, c, "configuration.layers.draft.put", staleOperation, stale); err == nil {
		t.Fatal("new destination copied stale source revision")
	}
	assertPromotionDraftAbsent(t, n, staleDraft.ID, staleOperation)
	current := input
	current.SourceDraftRevision++
	current.TargetDraftID, current.ExpectedValue = "synthetic-fresh-new-copy", "ipv4_only"
	fresh, err := preparePromotionCall(t, n, c, current, "synthetic fresh source review")
	if err != nil {
		t.Fatal("current source could not be reviewed", err)
	}
	if _, err := draftCall(t, n, c, "configuration.layers.draft.put", "synthetic fresh guarded copy", promotionDraftPayload(fresh)); err != nil {
		t.Fatal("new copy of current source denied", err)
	}
	changed := promotionDraftPayload(prepared)
	review := changed["promotion"].(promotionDraftCreation)
	review.Source.DraftRevision++
	changed["promotion"] = review
	if _, err := draftCall(t, n, c, "configuration.layers.draft.put", operation, changed); !errors.Is(err, enrollment.ErrConflict) {
		t.Fatal("same request accepted changed guard", err)
	}
	var count int
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM managed_configuration_operations WHERE actor=$1 AND family='draft' AND request_id=$2`, n.actor.ID, identity.Hash([]byte(operation))).Scan(&count); err != nil || count != 1 {
		t.Fatal("replay duplicated the mutation receipt", err)
	}
}

func TestSQLPromotionDraftCreateRechecksAssignedCohortBeforeSaving(t *testing.T) {
	n, c, input, publisher := promotionSQLFixture(t, "group")
	prepared, err := preparePromotionCall(t, n, c, input, "synthetic pre-expansion guarded review")
	if err != nil {
		t.Fatal(err)
	}
	inventory, err := c.inventory(context.Background(), n.actor.ID, n.target.Device, false, n.f.now.Unix()+300, n.f.now)
	if err != nil {
		t.Fatal(err)
	}
	proposal := LayerProposal{DraftID: "synthetic-added-member", DraftRevision: 1, TargetKind: "device", TargetID: "synthetic-unassigned", Mode: inventory.Mode, ApprovalUntilMs: inventory.ApprovalUntilMs,
		Bundles: []LayerBundle{{Device: "synthetic-unassigned", Layers: inventory.Layers}}}
	preview := prepareLayerPreview(t, n, c, proposal, publisher, "synthetic guarded cohort attachment preview")
	advancePromotionFixtureAfterPreview(n, preview)
	queueLayerPublish(t, n, c, preview, "synthetic guarded cohort attachment publish")
	if err := runPromotionFixturePublication(n, publisher); err != nil {
		t.Fatal(err)
	}
	operation := "synthetic expanded cohort guarded save"
	if _, err := draftCall(t, n, c, "configuration.layers.draft.put", operation, promotionDraftPayload(prepared)); !errors.Is(err, enrollment.ErrConflict) {
		t.Fatal("old review copied an expanded cohort", err)
	}
	assertPromotionDraftAbsent(t, n, input.TargetDraftID, operation)
}

func TestSQLPromotionDraftCreateWaitsForSourceWithinItsAtomicSave(t *testing.T) {
	n, c, input, _ := promotionSQLFixture(t, "group")
	prepared, err := preparePromotionCall(t, n, c, input, "synthetic blocked guarded review")
	if err != nil {
		t.Fatal(err)
	}
	source, err := c.getDraft(context.Background(), n.actor.ID, input.SourceDraftID, n.f.now.Unix()+300, n.f.now)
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
	draft := ConfigurationDraft{ID: input.TargetDraftID, Proposal: prepared.Proposal}
	review := promotionDraftReview(prepared)
	operation := "synthetic blocked guarded save"
	finished := make(chan error, 1)
	joined := false
	go func() {
		_, err := c.putDraftVersionGuarded(context.Background(), n.actor.ID, identity.Hash([]byte(operation)), strings.Repeat("d", 64), draft, &review, n.f.now.Unix()+300, n.f.now, 1)
		finished <- err
	}()
	t.Cleanup(func() {
		_ = blocker.Rollback()
		if !joined {
			select {
			case <-finished:
			case <-time.After(6 * time.Second):
				t.Error("guarded save outlived owned cleanup")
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
		t.Fatal("guarded save did not reach its in-transaction source read")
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
		t.Fatal("publisher writer bypassed guarded shared snapshot")
	}
	_ = writer.Rollback()
	source.Revision++
	source.Proposal.DraftRevision = source.Revision
	writePromotionDraftFixture(t, blocker, n, c, source, n.f.now.Add(time.Hour).UnixMilli())
	if err := blocker.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-finished:
		joined = true
		if !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("old source revision survived the actual row wait", err)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("guarded save failed to drain")
	}
	assertPromotionDraftAbsent(t, n, input.TargetDraftID, operation)
}
