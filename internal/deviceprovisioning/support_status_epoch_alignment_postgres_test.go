//go:build postgres

package deviceprovisioning

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

func epochAlignmentState(t *testing.T, wantEpoch int64, wantAudits int) {
	t.Helper()
	var epoch int64
	var audits int
	err := fixtureOwner.QueryRow(`SELECT COALESCE((SELECT security_epoch FROM managed_support_status_epoch WHERE singleton),0),
	 (SELECT count(*) FROM catalog_audit WHERE action='support.status.epoch.align')`).Scan(&epoch, &audits)
	if err != nil || epoch != wantEpoch || audits != wantAudits {
		t.Fatalf("unexpected epoch or audit count: epoch=%d audit_count=%d", epoch, audits)
	}
}

func TestSupportStatusEpochAlignmentInitializesAndRetriesWithoutChangingIdentity(t *testing.T) {
	f := newStatusBoundFixture(t)
	var originalOwner string
	if err := fixtureOwner.QueryRow(`SELECT owner FROM identity_devices WHERE id=$1`, f.command.TargetDevice).Scan(&originalOwner); err != nil {
		t.Fatal(err)
	}
	if _, err := fixtureOwner.Exec(`TRUNCATE managed_support_status_epoch`); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "epoch")
	if err := os.WriteFile(path, []byte("8\n"), 0600); err != nil {
		t.Fatal(err)
	}
	head, err := supportstatusauthority.FileEpochHead(path)
	if err != nil {
		t.Fatal(err)
	}
	type observation struct {
		result supportstatusauthority.EpochAlignment
		err    error
	}
	results := make(chan observation, 2)
	var workers sync.WaitGroup
	for range 2 {
		workers.Go(func() {
			result, err := supportstatusauthority.AlignDatabaseEpoch(t.Context(), fixtureOwner, head, 0)
			results <- observation{result, err}
		})
	}
	workers.Wait()
	close(results)
	changes := 0
	for item := range results {
		if item.err != nil || item.result.Epoch != 8 {
			t.Fatal("concurrent exact alignment did not settle on the external epoch", item.err)
		}
		if item.result.Changed {
			changes++
		}
	}
	if changes != 1 {
		t.Fatal("initialization and exact repeat wrote more than one change")
	}
	epochAlignmentState(t, 8, 1)
	var jkt, owner string
	err = fixtureOwner.QueryRow(`SELECT jkt,owner FROM identity_devices WHERE id=$1`, f.command.TargetDevice).Scan(&jkt, &owner)
	if err != nil || jkt != f.command.KeyThumbprint || owner != originalOwner {
		t.Fatal("epoch alignment changed the original device binding")
	}
}

func TestSupportStatusEpochAlignmentDeniesWrongExpectationRollbackAndRuntimeRole(t *testing.T) {
	newStatusBoundFixture(t)
	fixed := func(n int64) supportstatusauthority.EpochHead {
		return func(context.Context) (int64, error) { return n, nil }
	}
	ctx := t.Context()
	for _, attempt := range []struct {
		db                *sql.DB
		desired, expected int64
	}{
		{fixtureOwner, 8, 6},
		{fixtureOwner, 6, 7},
		{fixtureControl, 8, 7},
		{fixtureDevice, 8, 7},
	} {
		_, err := supportstatusauthority.AlignDatabaseEpoch(ctx, attempt.db, fixed(attempt.desired), attempt.expected)
		if !errors.Is(err, supportstatusauthority.ErrDenied) {
			t.Fatal("wrong expectation, rollback or non-owner alignment did not fail closed", err)
		}
	}
	epochAlignmentState(t, 7, 0)
}

func TestSupportStatusEpochAlignmentRechecksHeadAndRollsBackAuditFailure(t *testing.T) {
	newStatusBoundFixture(t)
	calls := 0
	changedHead := func(context.Context) (int64, error) {
		calls++
		return int64(7 + calls), nil
	}
	if _, err := supportstatusauthority.AlignDatabaseEpoch(t.Context(), fixtureOwner, changedHead, 7); !errors.Is(err, supportstatusauthority.ErrDenied) {
		t.Fatal("an external epoch transition during the transaction did not roll back", err)
	}
	epochAlignmentState(t, 7, 0)
	if _, err := fixtureOwner.Exec(`
	 CREATE FUNCTION support_status_epoch_fixture_audit_guard() RETURNS trigger LANGUAGE plpgsql AS $$
	  BEGIN IF NEW.action='support.status.epoch.align' THEN RAISE EXCEPTION 'synthetic audit failure'; END IF; RETURN NEW; END; $$;
	 CREATE TRIGGER support_status_epoch_fixture_audit_guard BEFORE INSERT ON catalog_audit
	 FOR EACH ROW EXECUTE FUNCTION support_status_epoch_fixture_audit_guard()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS support_status_epoch_fixture_audit_guard ON catalog_audit;
		 DROP FUNCTION IF EXISTS support_status_epoch_fixture_audit_guard()`); err != nil {
			t.Error(err)
		}
	})
	fixed := func(context.Context) (int64, error) { return 8, nil }
	if _, err := supportstatusauthority.AlignDatabaseEpoch(t.Context(), fixtureOwner, fixed, 7); !errors.Is(err, supportstatusauthority.ErrUnavailable) {
		t.Fatal("mandatory audit failure did not stop the owner operation", err)
	}
	epochAlignmentState(t, 7, 0)
}

func TestSupportStatusEpochAlignmentCanRecoverAfterPostCommitRotation(t *testing.T) {
	newStatusBoundFixture(t)
	calls := 0
	head := func(context.Context) (int64, error) {
		calls++
		if calls <= 2 {
			return 8, nil
		}
		return 9, nil
	}
	result, err := supportstatusauthority.AlignDatabaseEpoch(t.Context(), fixtureOwner, head, 7)
	if !errors.Is(err, supportstatusauthority.ErrUnavailable) || result != (supportstatusauthority.EpochAlignment{}) {
		t.Fatal("a post-commit rotation could not be distinguished from verified alignment", err)
	}
	epochAlignmentState(t, 8, 1)
	result, err = supportstatusauthority.AlignDatabaseEpoch(t.Context(), fixtureOwner, head, 8)
	if err != nil || !result.Changed || result.Epoch != 9 {
		t.Fatal("owner could not reconcile the newly observed external epoch", err)
	}
	epochAlignmentState(t, 9, 2)
}
