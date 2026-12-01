//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

type reconnectConfigFixture struct {
	reconnectAdmissionFixture
	publisher *ConfigurationPublisher
	now       time.Time
	head      supportstatusauthority.EpochHead
}

func newReconnectConfigFixture(t *testing.T) reconnectConfigFixture {
	t.Helper()
	f := newReconnectAdmissionFixture(t)
	for _, migration := range []string{reconnectConfigSchema, reconnectConfigRoles} {
		if _, err := fixtureOwner.Exec(migration); err != nil {
			t.Fatal("disposable CONFIG migration", err)
		}
	}
	worker, now := configStatusWorkerForFixture(t, f.f)
	head := worker.supportStatusEpoch
	backend, err := NewSupportReconnectOperator(f.a.store, head)
	if err != nil {
		t.Fatal(err)
	}
	f.f.control.SupportReconnect = backend
	return reconnectConfigFixture{f, worker.publisher, now, head}
}

func (f reconnectConfigFixture) request(t *testing.T) ReconnectOperatorMetadata {
	t.Helper()
	payload := reconnectOperatorTestRequest(f.f.supportOperatorTestFixture)
	payload.TTLSeconds = 300
	operation := identity.Hash([]byte("synthetic reconnect CONFIG worker command"))
	raw, _ := f.f.call(t, supportstatus.ReconnectRequestGrant, operation, payload, http.StatusOK)
	var metadata ReconnectOperatorMetadata
	if err := identity.Decode(raw, &metadata, true); err != nil {
		t.Fatal("closed reconnect admission", err)
	}
	return metadata
}

func (f reconnectConfigFixture) afterAdmission(view ReconnectOperatorMetadata) time.Time {
	return time.UnixMilli(max(f.now.UnixMilli(), view.RequestedAtMs+1))
}

type reconnectConfigCounts struct{ proofs, approvals, audits, lineage int }

func reconnectWorkerCounts(t *testing.T, id string, expected reconnectConfigCounts) {
	t.Helper()
	var actual reconnectConfigCounts
	if err := fixtureOwner.QueryRow(`SELECT
	 (SELECT count(*) FROM managed_support_reconnect_admission_proofs WHERE command_id=$1),
	 (SELECT count(*) FROM managed_support_reconnect_approvals WHERE command_id=$1),
	 (SELECT count(*) FROM catalog_audit WHERE action='support.reconnect.config.approve' AND request_id=$1),
	 (SELECT count(*) FROM managed_support_reconnect_admissions WHERE command_id=$1)`, id).
		Scan(&actual.proofs, &actual.approvals, &actual.audits, &actual.lineage); err != nil || actual != expected {
		t.Fatal("unexpected proof, approval, audit or lineage count", actual, err)
	}
}

func TestSupportReconnectConfigWorkerApprovesOnceAndConsumesOriginal(t *testing.T) {
	f := newReconnectConfigFixture(t)
	view := f.request(t)
	now := f.afterAdmission(view)
	reconnectWorkerCounts(t, view.CommandID, reconnectConfigCounts{proofs: 1, lineage: 1})
	if err := f.publisher.runSupportReconnectApproval(t.Context(), now, f.head); err != nil {
		t.Fatal("restricted CONFIG step", err)
	}
	reconnectWorkerCounts(t, view.CommandID, reconnectConfigCounts{approvals: 1, audits: 1, lineage: 1})
	var raw, first []byte
	var until, originalUntil, incarnation int64
	var actor, service, owner string
	if err := fixtureOwner.QueryRow(`SELECT c.command,a.approval,a.expires_at_ms,i.admission_until_ms,
	  c.request_grant_incarnation,c.requested_by,l.service_actor,current_user
	 FROM managed_support_reconnect_commands c JOIN managed_support_reconnect_admissions i ON i.command_id=c.id
	 JOIN managed_support_reconnect_approvals a ON a.command_id=c.id JOIN catalog_audit l ON l.request_id=c.id
	  AND l.actor=c.requested_by AND l.target=c.device AND l.action='support.reconnect.config.approve'
	  AND l.after_hash=c.request_hash AND l.outcome='allowed' WHERE c.id=$1`, view.CommandID).
		Scan(&raw, &first, &until, &originalUntil, &incarnation, &actor, &service, &owner); err != nil {
		t.Fatal("read disposable first approval", err)
	}
	command, err := supportstatus.DecodeReconnectCommand(raw)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := policy.VerifySupportReconnectApproval(string(first), command, supportstatus.ReconnectOperatorBinding{
		RequesterHash: actor, GrantIncarnation: incarnation, UntilMs: originalUntil,
	}, f.publisher.Roots, now.Add(time.Second))
	if err != nil || claims.ExpiresAtMs != until || until != originalUntil || service != owner {
		t.Fatal("stored CONFIG signature, deadline or audit binding differs", err)
	}
	if f.request(t) != view {
		t.Fatal("exact Control retry lost admitted lineage")
	}
	if err := f.publisher.runSupportReconnectApproval(t.Context(), now.Add(time.Second), f.head); err != nil {
		t.Fatal(err)
	}
	var again []byte
	if err := fixtureOwner.QueryRow(`SELECT approval FROM managed_support_reconnect_approvals WHERE command_id=$1`, view.CommandID).
		Scan(&again); err != nil || !bytes.Equal(first, again) {
		t.Fatal("retry replaced first CONFIG approval", err)
	}
	reconnectWorkerCounts(t, view.CommandID, reconnectConfigCounts{approvals: 1, audits: 1, lineage: 1})
}

type reconnectConfigVerifierFunc func(context.Context, string, time.Time) (identity.Principal, error)

func (f reconnectConfigVerifierFunc) Verify(ctx context.Context, token string, now time.Time) (identity.Principal, error) {
	return f(ctx, token, now)
}

func TestSupportReconnectConfigWorkerRejectsRegrantAndPrunesExpiredProof(t *testing.T) {
	f := newReconnectConfigFixture(t)
	view := f.request(t)
	now := f.afterAdmission(view)
	source := f.publisher.Verifier
	calls := 0
	f.publisher.Verifier = reconnectConfigVerifierFunc(func(ctx context.Context, token string, now time.Time) (identity.Principal, error) {
		actor, err := source.Verify(ctx, token, now)
		calls++
		if _, execErr := fixtureOwner.ExecContext(ctx, `DELETE FROM catalog_acl
		 WHERE actor=$1 AND action=$2 AND target_kind='device' AND target_id=$3`,
			f.f.n.actor.ID, supportstatus.ReconnectRequestGrant, view.TargetDevice); execErr != nil {
			t.Fatal("CONFIG held authority locks while resolving original proof", execErr)
		}
		f.f.grant(t, supportstatus.ReconnectRequestGrant, view.TargetDevice, f.now.Add(time.Hour))
		return actor, err
	})
	if err := f.publisher.runSupportReconnectApproval(t.Context(), now, f.head); err != nil || calls != 1 {
		t.Fatal("candidate did not advance through unlocked original verification", err)
	}
	reconnectWorkerCounts(t, view.CommandID, reconnectConfigCounts{proofs: 1, lineage: 1})
	if err := f.publisher.runSupportReconnectApproval(t.Context(), now.Add(180*time.Second), f.head); err != nil || calls != 1 {
		t.Fatal("expired proof reached verifier or cleanup failed", err)
	}
	reconnectWorkerCounts(t, view.CommandID, reconnectConfigCounts{lineage: 1})
}

func TestSupportReconnectConfigWorkerAuditAndFinalEpochRollBack(t *testing.T) {
	for _, failure := range []string{"audit", "final external epoch"} {
		t.Run(failure, func(t *testing.T) {
			f := newReconnectConfigFixture(t)
			view := f.request(t)
			head := f.head
			var expected error
			if failure == "audit" {
				expected = enrollment.ErrUnavailable
				if _, err := fixtureOwner.Exec(`CREATE FUNCTION reconnect_config_fixture_audit_fail() RETURNS trigger LANGUAGE plpgsql AS $$
				 BEGIN IF NEW.action='support.reconnect.config.approve' THEN RAISE EXCEPTION 'synthetic CONFIG audit failure'; END IF; RETURN NEW; END$$;
				 CREATE TRIGGER reconnect_config_fixture_audit_fail BEFORE INSERT ON catalog_audit
				 FOR EACH ROW EXECUTE FUNCTION reconnect_config_fixture_audit_fail()`); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if _, err := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS reconnect_config_fixture_audit_fail ON catalog_audit;
					 DROP FUNCTION IF EXISTS reconnect_config_fixture_audit_fail()`); err != nil {
						t.Error(err)
					}
				})
			} else {
				samples := 0
				head = func(ctx context.Context) (int64, error) {
					samples++
					// Candidate, both fences, record, then final external head.
					if samples == 5 {
						return 8, nil
					}
					return f.head(ctx)
				}
				defer func() {
					if samples != 5 {
						t.Fatal("candidate did not reach post-record readback")
					}
				}()
			}
			err := f.publisher.runSupportReconnectApproval(t.Context(), f.afterAdmission(view), head)
			if !errors.Is(err, expected) {
				t.Fatal("incorrect audited failure result", err)
			}
			reconnectWorkerCounts(t, view.CommandID, reconnectConfigCounts{proofs: 1, lineage: 1})
		})
	}
}

func TestSupportReconnectConfigWorkerRolesCannotBypassOrReadRaw(t *testing.T) {
	f := newReconnectConfigFixture(t)
	for name, db := range map[string]*sql.DB{"control": fixtureControl, "device": fixtureDevice, "source": fixtureSourceWorker, "owner": fixtureOwner} {
		t.Run(name, func(t *testing.T) {
			_, err := db.Exec(`SELECT public.managed_support_reconnect_config_prune($1)`, f.now.UnixMilli())
			if err == nil {
				t.Fatal("foreign role could run CONFIG proof cleanup")
			}
		})
	}
	var exposed bool
	if err := fixtureSigner.QueryRow(`SELECT has_any_column_privilege(current_user,'public.managed_support_reconnect_approvals','SELECT,INSERT,UPDATE')
	 OR has_table_privilege(current_user,'public.managed_support_reconnect_approvals','DELETE')
	 OR has_any_column_privilege(current_user,'public.managed_support_reconnect_admission_proofs','SELECT,INSERT,UPDATE')
	 OR has_function_privilege(current_user,'public.managed_support_reconnect_admission_authority(text,text,bigint,bigint)','EXECUTE')`).
		Scan(&exposed); err != nil || exposed {
		t.Fatal("CONFIG has broad raw or helper privileges", err)
	}
}
