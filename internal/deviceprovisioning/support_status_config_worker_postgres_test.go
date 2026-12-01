//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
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

func configStatusWorkerForFixture(t *testing.T, f *statusRuntimeAdmissionFixture) (*ConfigurationWorker, time.Time) {
	t.Helper()
	store, err := enrollment.NewStore(fixtureSigner, bytes.Repeat([]byte{91}, 32))
	if err != nil {
		t.Fatal(err)
	}
	key := f.n.f.key
	return &ConfigurationWorker{
		publisher: &ConfigurationPublisher{
			Store: store, Verifier: f.control.Verifier, Origin: f.control.Origin, AssuranceACR: f.control.AssuranceACR,
			Key: key, KeyID: "fixture-config", Roots: map[string]*ecdsa.PublicKey{"fixture-config": &key.PublicKey},
		},
		supportStatusEpoch: supportstatusauthority.EpochHead(func(context.Context) (int64, error) { return f.head.Load(), nil }),
	}, f.n.f.now.Add(time.Second)
}

func requestStatusForConfigWorker(t *testing.T, f *statusRuntimeAdmissionFixture) supportstatus.Metadata {
	t.Helper()
	got, _ := f.call(t, supportstatus.RequestGrant, f.createID, f.request(300), http.StatusOK)
	var metadata supportstatus.Metadata
	if err := identity.Decode(got, &metadata, true); err != nil {
		t.Fatal(err)
	}
	return metadata
}

func countStatusConfigRecords(t *testing.T, id string) (proofs, approvals, audits int) {
	t.Helper()
	err := fixtureOwner.QueryRow(`SELECT
	 (SELECT count(*) FROM managed_support_status_admission_proofs WHERE command_id=$1),
	 (SELECT count(*) FROM managed_support_status_approvals WHERE command_id=$1),
	 (SELECT count(*) FROM catalog_audit WHERE request_id=$1 AND action='support.status.config.approve')`, id).
		Scan(&proofs, &approvals, &audits)
	if err != nil {
		t.Fatal(err)
	}
	return
}

func TestSupportStatusConfigWorkerApprovesOnceAndRemovesOnlyReceipt(t *testing.T) {
	f := newStatusRuntimeAdmissionFixture(t)
	view := requestStatusForConfigWorker(t, f)
	worker, now := configStatusWorkerForFixture(t, f)
	if !worker.SupportStatusApprovalEnabled() {
		t.Fatal("fixture CONFIG worker lost its explicit external head")
	}
	if err := worker.RunSupportStatusApprovalOnce(t.Context(), now); err != nil {
		t.Fatal(err)
	}
	if proofs, approvals, audits := countStatusConfigRecords(t, view.CommandID); proofs != 0 || approvals != 1 || audits != 1 {
		t.Fatalf("successful approval retained the credential proof or reported incorrect counts: %d %d %d", proofs, approvals, audits)
	}
	var first, raw []byte
	var approvedUntil, originalUntil int64
	var serviceActor, functionOwner string
	err := fixtureOwner.QueryRow(`SELECT c.command,a.admission_until_ms,s.approval,s.expires_at_ms,
	 (SELECT service_actor FROM catalog_audit WHERE request_id=c.id AND action='support.status.config.approve'),
	 current_user
	 FROM managed_support_status_commands c JOIN managed_support_status_admissions a ON a.command_id=c.id
	 JOIN managed_support_status_approvals s ON s.command_id=c.id WHERE c.id=$1`, view.CommandID).
		Scan(&raw, &originalUntil, &first, &approvedUntil, &serviceActor, &functionOwner)
	if err != nil {
		t.Fatal(err)
	}
	command, err := supportstatus.DecodeCommand(raw)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := policy.VerifySupportStatusApproval(string(first), command, f.n.actor.ID, worker.publisher.Roots, now.Add(time.Second))
	if err != nil || claims.ExpiresAtMs != approvedUntil || approvedUntil > originalUntil || serviceActor != functionOwner {
		t.Fatal("stored CONFIG signature or audit identity was unexpected", err)
	}
	if retry := requestStatusForConfigWorker(t, f); retry != view {
		t.Fatal("request retry lost its retained metadata after proof deletion")
	}
	if err := worker.RunSupportStatusApprovalOnce(t.Context(), now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var next []byte
	if err := fixtureOwner.QueryRow(`SELECT approval FROM managed_support_status_approvals WHERE command_id=$1`, view.CommandID).Scan(&next); err != nil || !bytes.Equal(first, next) {
		t.Fatal("exact first CONFIG approval changed on retry", err)
	}
	if proofs, approvals, audits := countStatusConfigRecords(t, view.CommandID); proofs != 0 || approvals != 1 || audits != 1 {
		t.Fatal("CONFIG retry resurrected proof or duplicated a mutation")
	}
}

func TestSupportStatusConfigWorkerProofExpiryAndWrongEpochFailClosed(t *testing.T) {
	f := newStatusRuntimeAdmissionFixture(t)
	view := requestStatusForConfigWorker(t, f)
	worker, now := configStatusWorkerForFixture(t, f)
	f.head.Store(8)
	if err := worker.RunSupportStatusApprovalOnce(t.Context(), now); err != nil {
		t.Fatal(err)
	}
	if proofs, approvals, audits := countStatusConfigRecords(t, view.CommandID); proofs != 1 || approvals != 0 || audits != 0 {
		t.Fatal("restored snapshot received an approval under a different external head")
	}
	if err := worker.RunSupportStatusApprovalOnce(t.Context(), now.Add(180*time.Second)); err != nil {
		t.Fatal(err)
	}
	if proofs, approvals, audits := countStatusConfigRecords(t, view.CommandID); proofs != 0 || approvals != 0 || audits != 0 {
		t.Fatal("expired proof remained or an expired approval was written")
	}
	var lineage int
	err := fixtureOwner.QueryRow(`SELECT count(*) FROM managed_support_status_admissions WHERE command_id=$1`, view.CommandID).Scan(&lineage)
	if err != nil || lineage != 1 {
		t.Fatal("proof expiry removed immutable admission identity", err)
	}
}

func TestSupportStatusConfigWorkerRoleAndAuditRollback(t *testing.T) {
	f := newStatusRuntimeAdmissionFixture(t)
	view := requestStatusForConfigWorker(t, f)
	worker, now := configStatusWorkerForFixture(t, f)
	for _, tc := range []struct {
		q  string
		db *enrollment.Store
	}{
		{`SELECT receipt FROM managed_support_status_admission_proofs`, worker.publisher.Store},
		{`SELECT approval FROM managed_support_status_approvals`, worker.publisher.Store},
		{`SELECT * FROM managed_support_status_config_candidates(7,1)`, f.control.Store},
	} {
		if _, err := tc.db.DB.Exec(tc.q); !errors.Is(supportStatusConfigSQLError(err), enrollment.ErrDenied) {
			t.Fatal("direct protected reads or wrong-role queue access unexpectedly allowed", err)
		}
	}
	if _, err := fixtureOwner.Exec(`
	 CREATE FUNCTION support_status_config_fixture_audit_guard() RETURNS trigger LANGUAGE plpgsql AS $$
	  BEGIN IF NEW.action='support.status.config.approve' THEN RAISE EXCEPTION 'synthetic audit failure'; END IF; RETURN NEW; END; $$;
	 CREATE TRIGGER support_status_config_fixture_audit_guard BEFORE INSERT ON catalog_audit
	 FOR EACH ROW EXECUTE FUNCTION support_status_config_fixture_audit_guard()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS support_status_config_fixture_audit_guard ON catalog_audit;
		 DROP FUNCTION IF EXISTS support_status_config_fixture_audit_guard()`); err != nil {
			t.Error(err)
		}
	})
	if err := worker.RunSupportStatusApprovalOnce(t.Context(), now); !errors.Is(err, enrollment.ErrUnavailable) {
		t.Fatal("worker missed mandatory audit failure", err)
	}
	if proofs, approvals, audits := countStatusConfigRecords(t, view.CommandID); proofs != 1 || approvals != 0 || audits != 0 {
		t.Fatal("failed approval still modified the proof or accepted state")
	}
}
