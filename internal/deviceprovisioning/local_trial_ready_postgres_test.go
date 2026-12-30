//go:build postgres

package deviceprovisioning

import (
	"context"
	"fmt"
	"maps"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

func enableTrialReady(t *testing.T, c *ConfigurationControl) {
	t.Helper()
	c.ConfigurationRequestVersion = 2
	if err := c.EnableLocalTrialPreflight(t.Context()); err != nil {
		t.Fatal("explicit Control preflight", err)
	}
}

func denyTrialDestination(t *testing.T, ctx context.Context, c *ConfigurationControl, req enrollment.LocalTrialDeliveryRequest, now time.Time) {
	t.Helper()
	if got, err := c.resolveLocalTrial(ctx, req, now); err == nil || got != (localTrialDestination{}) {
		t.Fatal("denied route returned a destination or pending state")
	}
}

func TestLocalTrialReadyTracksCommittedStagesWithoutEffects(t *testing.T) {
	x := newAuthenticatedTrialPolicyFixture(t)
	f := x.f
	// Only the fixture owner reconstructs Enrollment's committed request here,
	// before invoking either signer. Control has no access to these tables.
	var req enrollment.LocalTrialDeliveryRequest
	var cutoff int64
	err := fixtureOwner.QueryRowContext(t.Context(), `SELECT w.id,w.trial_id,w.device,w.owner,w.key_thumbprint,w.grant_hash,
 w.envelope_hash,w.content_hash,w.intent_hash,w.security_epoch,w.session_generation,w.revision,w.activation_generation,w.until_ms,a.until_ms
 FROM managed_local_trial_witnesses w JOIN managed_local_trial_admissions a ON a.witness_id=w.id WHERE a.id=$1`, x.id).
		Scan(&req.WitnessID, &req.TrialID, &req.TargetDevice, &req.Owner, &req.KeyThumbprint, &req.GrantHash,
			&req.BaselineEnvelopeHash, &req.BaselineContentHash, &req.AdminIntentHash, &req.SecurityEpoch, &req.SessionGeneration,
			&req.BaselinePolicyRevision, &req.BaselineActivationGeneration, &req.UntilMs, &cutoff)
	if err != nil {
		t.Fatal("read synthetic holder", err)
	}
	req.ServiceAuthority = x.signer.approver.authority.(*authenticatedTrialAuthority).scope.ServiceAuthority
	f.control.ConfigurationRequestVersion = 2
	denyTrialDestination(t, t.Context(), f.control, req, f.now())
	enableTrialReady(t, f.control)
	check := func(request enrollment.LocalTrialDeliveryRequest, ready bool) {
		t.Helper()
		before := trialProtocolCounts(t)
		for range 2 {
			got, err := f.control.resolveLocalTrial(t.Context(), request, f.now())
			if err != nil || got.id != x.id || got.untilMs != min(request.UntilMs, cutoff) || got.ready != ready {
				t.Fatal("incorrect routing state or deadline", err)
			}
			if fmt.Sprint(got) != "LocalTrialDestination([redacted])" || fmt.Sprintf("%#v", got) != got.String() {
				t.Fatal("destination is not redacted")
			}
		}
		if !maps.Equal(before, trialProtocolCounts(t)) {
			t.Fatal("routing changed ordinary, admission, clock or audit records")
		}
	}
	check(req, false)
	x.check(t, 0, 0, 0)
	d := trialDeliveryFromPolicy(t, x)
	if d.request != req {
		t.Fatal("fixture holder disagrees with enrolled delivery request")
	}
	check(req, false)
	d.check(t)
	d.issue(t)
	check(req, true)
	short := req
	short.UntilMs = f.now().Add(5 * time.Second).UnixMilli()
	check(short, true)
	d.check(t)
}

func TestLocalTrialReadyRejectsAmbiguousOrForeignAudit(t *testing.T) {
	d := newTrialDeliveryCase(t)
	d.issue(t)
	f := d.x.f
	enableTrialReady(t, f.control)
	reject := func(t *testing.T) {
		t.Helper()
		denyTrialDestination(t, t.Context(), f.control, d.request, f.now())
	}
	for _, event := range []struct{ name, action, request string }{
		{"witness", "configuration.local-trial.witness", d.request.WitnessID},
		{"admission", localtrial.Action, f.requestID},
		{"lineage", "configuration.local-trial.lineage", f.requestID},
		{"projection", "configuration.local-trial.project", d.x.id},
		{"issuance", "configuration.local-trial.issue", d.x.id},
		{"foreign_insert", "configuration.local-trial.issue", d.x.id},
	} {
		t.Run(event.name, func(t *testing.T) {
			db := fixtureOwner
			if event.name == "foreign_insert" {
				db = fixtureControl
			}
			var added int64
			if err := db.QueryRowContext(t.Context(), `INSERT INTO catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
 SELECT actor,action,target,request_id,observed_at,before_hash,after_hash,outcome FROM catalog_audit
 WHERE action=$1 AND request_id=$2 RETURNING id`, event.action, event.request).Scan(&added); err != nil {
				t.Fatal("insert duplicate audit", err)
			}
			t.Cleanup(func() {
				if _, err := fixtureOwner.Exec("DELETE FROM catalog_audit WHERE id=$1", added); err != nil {
					t.Error("restore synthetic audit", err)
				}
			})
			reject(t)
		})
	}
	for _, change := range []struct{ name, action, field string }{
		{"foreign_principal", "configuration.local-trial.issue", "service_actor"},
		{"foreign_actor", "configuration.local-trial.project", "actor"},
		{"foreign_target", "configuration.local-trial.issue", "target"},
		{"missing_projection", "configuration.local-trial.project", "action"},
		{"missing_retention", "configuration.local-trial.retain", "action"},
		{"wrong_approval", "configuration.local-trial.approve", "after_hash"},
		{"wrong_permit_reference", "configuration.local-trial.issue", "before_hash"},
		{"wrong_outcome", "configuration.local-trial.issue", "outcome"},
	} {
		t.Run(change.name, func(t *testing.T) {
			// Column names are from the fixed test table above.
			var id int64
			var prior string
			if err := fixtureOwner.QueryRow("SELECT id,"+change.field+" FROM catalog_audit WHERE action=$1 AND request_id=$2",
				change.action, d.x.id).Scan(&id, &prior); err != nil {
				t.Fatal("locate fixture audit", err)
			}
			update := "UPDATE catalog_audit SET " + change.field + "=$1 WHERE id=$2"
			if _, err := fixtureOwner.Exec(update, identity.Hash([]byte(change.name)), id); err != nil {
				t.Fatal("change fixture audit", err)
			}
			t.Cleanup(func() {
				if _, err := fixtureOwner.Exec(update, prior, id); err != nil {
					t.Error("restore fixture audit", err)
				}
			})
			reject(t)
		})
	}
	if got, err := f.control.resolveLocalTrial(t.Context(), d.request, f.now()); err != nil || !got.ready || got.id != d.x.id {
		t.Fatal("restored synthetic custody did not resolve", err)
	}
	d.check(t)
}

func TestLocalTrialReadyRechecksOwnerEpochAndDeadline(t *testing.T) {
	d := newTrialDeliveryCase(t)
	f := d.x.f
	c := f.control
	enableTrialReady(t, c)
	before := trialProtocolCounts(t)
	other := identity.Hash([]byte("other synthetic holder"))
	for _, field := range []string{"witness", "target", "owner", "baseline", "epoch", "generation"} {
		t.Run(field, func(t *testing.T) {
			req := d.request
			switch field {
			case "witness":
				req.WitnessID = other
			case "target":
				req.TargetDevice = other
			case "owner":
				req.Owner = other
			case "baseline":
				req.BaselineEnvelopeHash = other
			case "epoch":
				req.SecurityEpoch++
			case "generation":
				req.SessionGeneration = -1
			}
			denyTrialDestination(t, t.Context(), c, req, f.now())
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	denyTrialDestination(t, ctx, c, d.request, f.now())
	denyTrialDestination(t, t.Context(), c, d.request, time.UnixMilli(d.request.UntilMs))
	long := d.request
	long.UntilMs += 60000
	denyTrialDestination(t, t.Context(), c, long, time.UnixMilli(d.request.UntilMs))
	for _, change := range []string{"epoch_after_read", "owner_after_read", "cancel_after_read"} {
		t.Run(change, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			version, head := c.ConfigurationRequestVersion, c.LocalTrialAdmission.head
			defer func() { c.ConfigurationRequestVersion, c.LocalTrialAdmission.head = version, head }()
			calls := 0
			c.LocalTrialAdmission.head = func(ctx context.Context) (int64, error) {
				calls++
				if calls == 2 {
					switch change {
					case "epoch_after_read":
						return d.request.SecurityEpoch + 1, nil
					case "owner_after_read":
						c.ConfigurationRequestVersion = 1
					case "cancel_after_read":
						cancel()
					}
				}
				return head(ctx)
			}
			denyTrialDestination(t, ctx, c, d.request, f.now())
			if calls != 2 {
				t.Fatal("independent post-read head check missing")
			}
		})
	}
	if !maps.Equal(before, trialProtocolCounts(t)) {
		t.Fatal("failed route changed business records")
	}
	if _, err := fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1 AND action=$2 AND target_kind='device' AND target_id=$3`,
		f.n.actor.ID, localtrial.Action, f.n.target.Device); err != nil {
		t.Fatal("revoke exact admission ACL", err)
	}
	denyTrialDestination(t, t.Context(), c, d.request, f.now())
	if _, err := fixtureOwner.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES($1,$2,'device',$3,$4)`,
		f.n.actor.ID, localtrial.Action, f.n.target.Device, f.n.f.now.Add(3*time.Minute).Unix()); err != nil {
		t.Fatal("grant new ACL incarnation", err)
	}
	denyTrialDestination(t, t.Context(), c, d.request, f.now())
	d.check(t)
}
