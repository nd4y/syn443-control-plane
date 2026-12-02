//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

func TestLocalTrialAdmissionProofReopensOnlyFirstOriginalReceipt(t *testing.T) {
	f := newTrialAdmissionFixture(t)
	f.witness(t)
	action := f.api.Configurations
	var originalHash, originalProofID string
	f.api.Configurations = func(ctx context.Context, access, proof string, raw []byte, at time.Time) (any, error) {
		receipt := invitation.Receipt{Token: access, Proof: proof, URI: f.control.Origin + "/v1/control/action", Body: raw, AcceptedAt: at.Unix()}
		if originalHash == "" {
			scope, err := verifyLocalTrialAdmission(ctx, f.control.Verifier, receipt, f.control.Origin, f.control.AssuranceACR, at)
			if err != nil {
				return nil, err
			}
			originalProofID = scope.proof.Claims.Jti
			originalHash, err = localTrialOriginalReceiptHash(receipt)
			if err != nil {
				return nil, err
			}
		}
		return action(ctx, access, proof, raw, at)
	}
	first := trialAdmissionView(t, f.call(t))
	fetch := func() []byte {
		t.Helper()
		var sealed []byte
		var expiry int64
		var digest string
		if err := fixtureOwner.QueryRow(`SELECT p.sealed,p.expires_at_ms,a.original_receipt_hash
 FROM managed_local_trial_admission_proofs p JOIN managed_local_trial_admissions a ON a.id=p.admission_id
 WHERE a.id=$1`, first.AdmissionID).Scan(&sealed, &expiry, &digest); err != nil ||
			expiry != first.ExpiresAtMs || digest != originalHash || len(sealed) < 29 || json.Valid(sealed) {
			t.Fatal("first ciphertext or expiry was not recorded", err)
		}
		return sealed
	}
	sealed := fetch()
	if retry := trialAdmissionView(t, f.call(t)); first != retry || !bytes.Equal(sealed, fetch()) {
		t.Fatal("fresh action proof replaced the first custody")
	}
	publisher, err := enrollment.NewStore(fixtureSigner, bytes.Repeat([]byte{91}, 32))
	if err != nil {
		t.Fatal(err)
	}
	read := func(store *enrollment.Store, id string, now time.Time) (verifiedLocalTrialProof, error) {
		return readLocalTrialOriginalProof(t.Context(), store, f.control.Verifier, f.epoch, f.control.Origin, f.control.AssuranceACR, id, now)
	}
	opened, err := read(publisher, first.AdmissionID, f.now())
	if err != nil || opened.scope.id != first.AdmissionID || opened.scope.actor != f.n.actor.ID || opened.scope.request != f.request || opened.scope.proof.Claims.Jti != originalProofID {
		t.Fatal("publisher did not independently verify the exact first OIDC and DPoP evidence", err)
	}
	if _, err := read(f.control.Store, first.AdmissionID, f.now()); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("CONTROL could read the proof", err)
	}
	if _, err := read(publisher, identity.Hash([]byte("synthetic unrelated adoption")), f.now()); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("unrelated locator read a proof", err)
	}
	if _, err := read(publisher, first.AdmissionID, time.UnixMilli(first.ExpiresAtMs)); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("proof remained readable at its expiry", err)
	}
	f.head.Store(8)
	if _, err := read(publisher, first.AdmissionID, f.now()); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("changed epoch read the proof", err)
	}
	if _, err := fixtureOwner.Exec(`UPDATE managed_local_trial_admission_proofs SET sealed=$2 WHERE admission_id=$1`, first.AdmissionID, sealed); err == nil {
		t.Fatal("proof ciphertext could be updated")
	}
}

func TestLocalTrialAdmissionProofWriteFailureRollsBackAdmission(t *testing.T) {
	f := newTrialAdmissionFixture(t)
	f.witness(t)
	if _, err := fixtureOwner.Exec(`CREATE FUNCTION fixture_local_trial_deny_proof() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN RAISE EXCEPTION 'synthetic proof insert failure'; END$$;
 CREATE TRIGGER fixture_local_trial_deny_proof BEFORE INSERT ON managed_local_trial_admission_proofs
 FOR EACH ROW EXECUTE FUNCTION fixture_local_trial_deny_proof()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS fixture_local_trial_deny_proof ON managed_local_trial_admission_proofs;
 DROP FUNCTION IF EXISTS fixture_local_trial_deny_proof()`); err != nil {
			t.Error(err)
		}
	})
	req := f.controlRequest(t, f.request, f.requestID)
	raw, err := io.ReadAll(req.Body)
	if err != nil {
		t.Fatal(err)
	}
	submit := func() *httptest.ResponseRecorder {
		clone := req.Clone(t.Context())
		clone.Body = io.NopCloser(bytes.NewReader(raw))
		w := httptest.NewRecorder()
		f.api.ServeHTTP(&trialDeadlineRecorder{ResponseRecorder: w}, clone)
		return w
	}
	if failed := submit(); failed.Code != http.StatusServiceUnavailable {
		t.Fatal("proof insertion failure was not opaque", failed.Code)
	}
	f.counts(t, 1, 0, 1)
	if _, err := fixtureOwner.Exec(`DROP TRIGGER fixture_local_trial_deny_proof ON managed_local_trial_admission_proofs`); err != nil {
		t.Fatal(err)
	}
	if first := trialAdmissionView(t, submit()); first.AdmissionID == "" {
		t.Fatal("the exact proof was consumed by the rolled-back admission")
	}
}

func TestLocalTrialAdmissionProofPurgesOnlyExpiredCiphertext(t *testing.T) {
	f := newTrialAdmissionFixture(t)
	f.witness(t)
	first := trialAdmissionView(t, f.call(t))
	if _, err := localtrial.PurgeExpiredAdmissionProofs(t.Context(), fixtureControl, 1); !errors.Is(err, localtrial.ErrMaintenanceDenied) {
		t.Fatal("CONTROL could purge restricted proof custody", err)
	}
	check := func(want int64) {
		t.Helper()
		n, err := localtrial.PurgeExpiredAdmissionProofs(t.Context(), fixtureOwner, 1)
		if err != nil || n != want {
			t.Fatal("incorrect bounded purge", n, err)
		}
	}
	original := trialLineageRow(t, first.AdmissionID)
	if _, err := fixtureOwner.Exec(`WITH active AS (
 DELETE FROM managed_local_trial_admission_proofs WHERE admission_id=$1 RETURNING *)
 INSERT INTO managed_local_trial_admission_proofs(admission_id,expires_at_ms,sealed)
 SELECT admission_id,(floor(extract(epoch FROM clock_timestamp())*1000)::bigint)+60000,sealed FROM active`, first.AdmissionID); err != nil {
		t.Fatal(err)
	}
	check(0)
	if _, err := fixtureOwner.Exec(`WITH expired AS (
 DELETE FROM managed_local_trial_admission_proofs WHERE admission_id=$1 RETURNING *)
 INSERT INTO managed_local_trial_admission_proofs(admission_id,expires_at_ms,sealed)
 SELECT admission_id,1,sealed FROM expired`, first.AdmissionID); err != nil {
		t.Fatal(err)
	}
	check(1)
	check(0)
	if !bytes.Equal(original, trialLineageRow(t, first.AdmissionID)) {
		t.Fatal("ciphertext purge changed immutable admission")
	}
	if retry := f.call(t); retry.Code == http.StatusOK {
		t.Fatal("a retry was able to replenish the original proof")
	}
}

func TestLocalTrialAdmissionProofRechecksExpiryAfterRowLock(t *testing.T) {
	f := newTrialAdmissionFixture(t)
	f.witness(t)
	first := trialAdmissionView(t, f.call(t))
	holder, err := fixtureOwner.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback()
	var held string
	if err := holder.QueryRowContext(t.Context(), `SELECT admission_id FROM managed_local_trial_admission_proofs WHERE admission_id=$1 FOR UPDATE`, first.AdmissionID).Scan(&held); err != nil || held != first.AdmissionID {
		t.Fatal("test could not hold the exact proof row", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	reader, err := fixtureSigner.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Rollback()
	var pid int
	if err := reader.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	finish := make(chan error, 1)
	started := time.Now()
	go func() {
		var cutoff int64
		finish <- reader.QueryRowContext(ctx, `SELECT current_until_ms FROM public.managed_local_trial_admission_proof($1,$2,$3)`,
			first.AdmissionID, f.head.Load(), first.ExpiresAtMs-2000).Scan(&cutoff)
	}()
	blocked := false
	for time.Since(started) < time.Second {
		if err := fixtureOwner.QueryRowContext(ctx, `SELECT cardinality(pg_blocking_pids($1))>0`, pid).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !blocked {
		t.Fatal("proof read never waited for its row lock")
	}
	select {
	case <-time.After(time.Until(started.Add(2100 * time.Millisecond))):
	case <-ctx.Done():
		t.Fatal("proof-lock test deadline expired before release")
	}
	if err := holder.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := <-finish; !errors.Is(localTrialSQLFailure(err), enrollment.ErrDenied) {
		t.Fatal("restricted SQL read did not recheck its cutoff after waiting", err)
	}
}
