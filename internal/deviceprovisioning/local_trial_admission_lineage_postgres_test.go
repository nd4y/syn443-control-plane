//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

func trialLineageRow(t *testing.T, id string) []byte {
	t.Helper()
	var raw []byte
	if err := fixtureOwner.QueryRow(`SELECT to_jsonb(a)::text FROM managed_local_trial_admissions a WHERE id=$1`, id).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestLocalTrialAdmissionLineagePreservesFirstReceiptOnFreshProofRetry(t *testing.T) {
	f := newTrialAdmissionFixture(t)
	f.witness(t)
	original := f.api.Configurations
	var receiptHash string
	var accepted int64
	f.api.Configurations = func(ctx context.Context, access, proof string, raw []byte, at time.Time) (any, error) {
		var err error
		receiptHash, err = localTrialOriginalReceiptHash(invitation.Receipt{Token: access, Proof: proof, URI: f.control.Origin + "/v1/control/action", Body: raw, AcceptedAt: at.Unix()})
		if err != nil {
			return nil, err
		}
		accepted = at.UnixMilli() / 1000 * 1000
		return original(ctx, access, proof, raw, at)
	}
	first := trialAdmissionView(t, f.call(t))
	firstHash := receiptHash
	before := trialLineageRow(t, first.AdmissionID)
	var valid bool
	if err := fixtureOwner.QueryRow(`SELECT original_receipt_hash=$2 AND original_accepted_at_ms=$3
 AND original_accepted_at_ms<=requested_at_ms AND until_ms<=original_principal_until_ms
 AND original_principal_until_ms<=original_accepted_at_ms+180000
 AND public.managed_local_trial_admission_lineage_valid(id,$4) FROM managed_local_trial_admissions WHERE id=$1`, first.AdmissionID, firstHash, accepted, f.n.target.Device).Scan(&valid); err != nil || !valid {
		t.Fatal("original exact authenticated receipt/time/audit", err)
	}
	if next := trialAdmissionView(t, f.call(t)); next != first || receiptHash == firstHash || !bytes.Equal(before, trialLineageRow(t, first.AdmissionID)) {
		t.Fatal("fresh valid DPoP replaced original commitment or lifetime")
	}
	var n int
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_audit WHERE action='configuration.local-trial.lineage'`).Scan(&n); err != nil || n != 1 {
		t.Fatal("lineage audit was repeated", err)
	}
	if _, err := fixtureOwner.Exec(`UPDATE managed_local_trial_admissions SET original_accepted_at_ms=original_accepted_at_ms+1000 WHERE id=$1`, first.AdmissionID); err == nil {
		t.Fatal("original lineage became mutable")
	}
}

func TestLocalTrialAdmissionLineageRejectsExpiredAndHistoricalUnboundRows(t *testing.T) {
	for _, name := range []string{"expired", "historical"} {
		t.Run(name, func(t *testing.T) {
			f := newTrialAdmissionFixture(t)
			f.witness(t)
			first := trialAdmissionView(t, f.call(t))
			if name == "expired" {
				f.offset.Add(time.UnixMilli(first.ExpiresAtMs).Sub(f.now()).Nanoseconds() + int64(time.Millisecond))
			} else {
				// An owner-only old-format row, without disabling any trigger or
				// changing current identity/authority, models an earlier install.
				if _, err := fixtureOwner.Exec(`WITH old AS (DELETE FROM managed_local_trial_admissions WHERE id=$1 RETURNING *)
 INSERT INTO managed_local_trial_admissions(id,actor,request_id,body_hash,intent_hash,witness_id,preview_id,preview_hash,incarnation,requested_at_ms,until_ms,audit_id)
 SELECT id,actor,request_id,body_hash,intent_hash,witness_id,preview_id,preview_hash,incarnation,requested_at_ms,until_ms,audit_id FROM old`, first.AdmissionID); err != nil {
					t.Fatal(err)
				}
				if _, err := fixtureOwner.Exec(localtrial.AdmissionSchema); err != nil {
					t.Fatal("repeat installation", err)
				}
			}
			before := trialLineageRow(t, first.AdmissionID)
			if got := f.call(t); got.Code == http.StatusOK || bytes.Contains(got.Body.Bytes(), []byte("admissionId")) {
				t.Fatal("expired/unbound admission adopted fresh proof")
			}
			if !bytes.Equal(before, trialLineageRow(t, first.AdmissionID)) {
				t.Fatal("denial repaired historical lineage")
			}
		})
	}
}

func TestLocalTrialAdmissionLineageAuditFailureRollsBackExactProof(t *testing.T) {
	f := newTrialAdmissionFixture(t)
	f.witness(t)
	if _, err := fixtureOwner.Exec(`CREATE FUNCTION fixture_trial_lineage_audit() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN
 IF NEW.action='configuration.local-trial.lineage' THEN RAISE EXCEPTION 'synthetic lineage failure'; END IF; RETURN NEW; END$$;
 CREATE TRIGGER fixture_trial_lineage_audit BEFORE INSERT ON catalog_audit FOR EACH ROW EXECUTE FUNCTION fixture_trial_lineage_audit()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		fixtureOwner.Exec(`DROP TRIGGER IF EXISTS fixture_trial_lineage_audit ON catalog_audit; DROP FUNCTION IF EXISTS fixture_trial_lineage_audit()`)
	})
	req := f.controlRequest(t, f.request, f.requestID)
	raw, err := io.ReadAll(req.Body)
	if err != nil {
		t.Fatal(err)
	}
	run := func() *httptest.ResponseRecorder {
		clone := req.Clone(t.Context())
		clone.Body = io.NopCloser(bytes.NewReader(raw))
		w := httptest.NewRecorder()
		f.api.ServeHTTP(&trialDeadlineRecorder{ResponseRecorder: w}, clone)
		return w
	}
	if got := run(); got.Code != http.StatusServiceUnavailable {
		t.Fatal("failed lineage audit not opaque", got.Code)
	}
	f.counts(t, 1, 0, 1)
	proof, err := identity.VerifyProof(req.Header.Get("DPoP"), identity.ProofContext{Method: "POST", URI: f.control.Origin + "/v1/control/action", Token: token, BodyHash: identity.Hash(raw), Now: f.now()})
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if err = fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_proofs WHERE actor=$1 AND jkt=$2 AND jti=$3`, f.n.actor.ID, proof.Thumbprint, proof.Claims.Jti).Scan(&n); err != nil || n != 0 {
		t.Fatal("proof survived rollback", err)
	}
	if _, err = fixtureOwner.Exec(`DROP TRIGGER fixture_trial_lineage_audit ON catalog_audit`); err != nil {
		t.Fatal(err)
	}
	trialAdmissionView(t, run())
	if run().Code == http.StatusOK {
		t.Fatal("consumed exact proof replayed")
	}
}

// Authentication and preview verification use the real production functions;
// this helper only exposes the fixed SQL boundary for counterfactual timings.
func trialLineageSQLInput(t *testing.T, f *trialAdmissionFixture, requested time.Time) map[string]any {
	t.Helper()
	r := f.controlRequest(t, f.request, f.requestID)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	receipt := invitation.Receipt{Token: token, Proof: r.Header.Get("DPoP"), URI: f.control.Origin + "/v1/control/action", Body: raw, AcceptedAt: requested.Unix()}
	scope, err := verifyLocalTrialAdmission(t.Context(), f.control.Verifier, receipt, f.control.Origin, f.control.AssuranceACR, f.now())
	if err != nil {
		t.Fatal("real original authentication", err)
	}
	hash, err := localTrialOriginalReceiptHash(receipt)
	if err != nil {
		t.Fatal(err)
	}
	var ticket string
	if err = fixtureOwner.QueryRow(`SELECT ticket FROM managed_configuration_previews WHERE id=$1`, f.request.PreviewID).Scan(&ticket); err != nil {
		t.Fatal(err)
	}
	p, err := configuration.VerifyPreview(t.Context(), ticket, f.configRoots, f.control.Origin, scope.actor, f.now())
	if err != nil || len(p.Recipients) != 1 {
		t.Fatal("real first preview", err)
	}
	to := p.Recipients[0]
	return map[string]any{"id": scope.id, "actor": scope.actor, "requestId": scope.requestID, "bodyHash": scope.bodyHash, "intentHash": scope.intentHash,
		"witnessId": f.request.WitnessID, "previewId": f.request.PreviewID, "previewHash": f.request.PreviewHash, "trialId": f.request.TrialID,
		"jkt": scope.proof.Thumbprint, "jti": scope.proof.Claims.Jti, "epoch": f.head.Load(), "authorityUntilMs": scope.until, "requestedAtMs": requested.UnixMilli(),
		"previewDevice": to.Device, "previewOwner": to.Owner, "previewKey": to.Thumbprint, "previewGrant": to.GrantHash, "previewUntilMs": p.ExpiresAtMs,
		"acceptedAtMs": receipt.AcceptedAt * 1000, "receiptHash": hash}
}

func TestLocalTrialAdmissionLineageUsesOneAnchorAcrossSQLDispatchDelay(t *testing.T) {
	for _, expired := range []bool{false, true} {
		name := "valid"
		if expired {
			name = "expired"
		}
		t.Run(name, func(t *testing.T) {
			f := newTrialAdmissionFixture(t)
			f.witness(t)
			tx, err := fixtureControl.BeginTx(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			anchor := f.now()
			q := trialLineageSQLInput(t, f, anchor)
			if expired {
				q["authorityUntilMs"] = anchor.UnixMilli() + 100
			}
			raw, err := json.Marshal(q)
			if err != nil {
				t.Fatal(err)
			}
			// Bounded real pre-function dispatch delay, not a shifted timestamp
			// inside the function. Both subsequent fences retain this anchor.
			if _, err = tx.ExecContext(t.Context(), `SELECT pg_sleep(0.2)`); err != nil {
				t.Fatal(err)
			}
			var id string
			var until int64
			err = tx.QueryRowContext(t.Context(), `SELECT * FROM public.managed_local_trial_admission_record($1,$2)`, raw, anchor.UnixMilli()).Scan(&id, &until)
			if expired {
				if err == nil {
					t.Fatal("pre-SQL elapsed extended principal authority")
				}
				return
			}
			if err != nil {
				t.Fatal("valid delayed request", err)
			}
			for range 2 {
				var cutoff int64
				if err = tx.QueryRowContext(t.Context(), `SELECT public.managed_local_trial_admission_fence($1,$2,$3,$4)`, id, f.n.actor.ID, f.head.Load(), anchor.UnixMilli()).Scan(&cutoff); err != nil || cutoff > until {
					t.Fatal("same transaction fence", err)
				}
			}
			if err = tx.Commit(); err != nil {
				t.Fatal(err)
			}
			var exact bool
			if err = fixtureOwner.QueryRow(`SELECT requested_at_ms=$2 AND original_accepted_at_ms=$3 FROM managed_local_trial_admissions WHERE id=$1`, id, anchor.UnixMilli(), q["acceptedAtMs"]).Scan(&exact); err != nil || !exact {
				t.Fatal("dispatch delay moved original time", err)
			}
		})
	}
}

func TestLocalTrialAdmissionLineageRejectsCounterfactualSQLBounds(t *testing.T) {
	for _, name := range []string{"future_receipt", "fractional_receipt", "overlong_principal", "before_anchor", "future_request"} {
		t.Run(name, func(t *testing.T) {
			f := newTrialAdmissionFixture(t)
			f.witness(t)
			tx, err := fixtureControl.BeginTx(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			anchor := f.now()
			q := trialLineageSQLInput(t, f, anchor)
			switch name {
			case "future_receipt":
				q["acceptedAtMs"] = (anchor.Unix() + 1) * 1000
			case "fractional_receipt":
				q["acceptedAtMs"] = anchor.Unix()*1000 + 1
			case "overlong_principal":
				q["authorityUntilMs"] = q["acceptedAtMs"].(int64) + 180001
			case "before_anchor":
				q["requestedAtMs"] = anchor.UnixMilli() - 1
			case "future_request":
				q["requestedAtMs"] = anchor.Add(10 * time.Second).UnixMilli()
			}
			raw, _ := json.Marshal(q)
			if _, err = tx.ExecContext(t.Context(), `SELECT * FROM public.managed_local_trial_admission_record($1,$2)`, raw, anchor.UnixMilli()); err == nil {
				t.Fatal("counterfactual SQL time accepted")
			}
			if err = tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
				t.Fatal(err)
			}
			f.counts(t, 1, 0, 1)
		})
	}
}

func TestLocalTrialAdmissionLineagePreservesPrivateRolesAndCompactionCommitment(t *testing.T) {
	f := newTrialAdmissionFixture(t)
	f.witness(t)
	first := trialAdmissionView(t, f.call(t))
	index := func() string {
		t.Helper()
		var oid string
		var exact bool
		err := fixtureOwner.QueryRow(`SELECT i.indexrelid::text,
 i.indrelid='public.catalog_audit'::regclass AND NOT i.indisunique AND i.indisvalid AND i.indisready
 AND i.indnkeyatts=2 AND i.indnatts=2 AND i.indexprs IS NULL AND am.amname='btree'
 AND i.indkey[0]=(SELECT attnum FROM pg_attribute WHERE attrelid=i.indrelid AND attname='actor')
 AND i.indkey[1]=(SELECT attnum FROM pg_attribute WHERE attrelid=i.indrelid AND attname='request_id')
 AND pg_get_expr(i.indpred,i.indrelid)=$1
 FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid JOIN pg_am am ON am.oid=c.relam
 WHERE i.indexrelid=to_regclass('public.managed_local_trial_lineage_audit_lookup')`,
			`(action = 'configuration.local-trial.lineage'::text)`).Scan(&oid, &exact)
		if err != nil || !exact {
			t.Fatal("exact non-unique partial lineage audit index", err)
		}
		return oid
	}
	originalIndex := index()
	beforeInstall := trialLineageRow(t, first.AdmissionID)
	for range 2 {
		if _, err := fixtureOwner.Exec(localtrial.AdmissionSchema); err != nil {
			t.Fatal("repeat explicit owner definition", err)
		}
		if index() != originalIndex || !bytes.Equal(beforeInstall, trialLineageRow(t, first.AdmissionID)) {
			t.Fatal("repeat installation replaced index or first lineage")
		}
	}
	for _, db := range []*sql.DB{fixtureControl, fixtureDevice, fixtureSigner, fixtureSourceWorker} {
		if _, err := db.Exec(`SELECT original_receipt_hash FROM managed_local_trial_admissions`); err == nil {
			t.Fatal("raw lineage read")
		}
		if _, err := db.Exec(`SELECT public.managed_local_trial_admission_lineage_valid($1,$2)`, first.AdmissionID, f.n.target.Device); err == nil {
			t.Fatal("private lineage helper exposed")
		}
	}
	var original string
	var sourceAudit int64
	if err := fixtureOwner.QueryRow(`SELECT admission_lineage_hash,lineage_audit_id FROM managed_local_trial_admissions WHERE id=$1`, first.AdmissionID).Scan(&original, &sourceAudit); err != nil {
		t.Fatal(err)
	}
	var body string
	var until, admissionAudit int64
	if err := fixtureOwner.QueryRow(`SELECT body_hash,until_ms,audit_id FROM managed_local_trial_admissions WHERE id=$1`, first.AdmissionID).Scan(&body, &until, &admissionAudit); err != nil {
		t.Fatal(err)
	}
	commitment, err := json.Marshal(map[string]any{"domain": "syn443.local-trial-compaction/v1", "kind": "admission", "id": first.AdmissionID,
		"parent": f.request.WitnessID, "bodyHash": body, "intentHash": original, "untilMs": until, "sourceAudit": admissionAudit})
	if err != nil {
		t.Fatal(err)
	}
	trialCompact(t, trialCompactionExpiry(t, f).Add(localtrial.MinAdmissionRetention), 1)
	var exact bool
	if err := fixtureOwner.QueryRow(`SELECT EXISTS(SELECT 1 FROM catalog_audit WHERE id=$1 AND after_hash=$2 AND action='configuration.local-trial.lineage')
 AND EXISTS(SELECT 1 FROM managed_local_trial_admission_tombstones WHERE id=$3 AND lineage_hash=$4)`, sourceAudit, original, first.AdmissionID, identity.Hash(commitment)).Scan(&exact); err != nil || !exact {
		t.Fatal("compaction lost first audit/identity", err)
	}
	if f.call(t).Code == http.StatusOK {
		t.Fatal("compacted first identity revived")
	}
}

func TestLocalTrialAdmissionLineageDeniesChangedOriginalAudit(t *testing.T) {
	for _, name := range []string{"altered", "duplicate"} {
		t.Run(name, func(t *testing.T) {
			f := newTrialAdmissionFixture(t)
			f.witness(t)
			first := trialAdmissionView(t, f.call(t))
			before := trialLineageRow(t, first.AdmissionID)
			var err error
			if name == "altered" {
				_, err = fixtureOwner.Exec(`UPDATE catalog_audit SET after_hash=$1 WHERE action='configuration.local-trial.lineage'`, identity.Hash([]byte("synthetic altered lineage")))
			} else {
				// The lookup index is intentionally non-unique. Even an otherwise
				// exact owner-written duplicate must fail the existing count guard.
				_, err = fixtureOwner.Exec(`INSERT INTO catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
 SELECT actor,action,target,request_id,observed_at,before_hash,after_hash,outcome FROM catalog_audit WHERE action='configuration.local-trial.lineage'`)
			}
			if err != nil {
				t.Fatal(err)
			}
			if f.call(t).Code == http.StatusOK || !bytes.Equal(before, trialLineageRow(t, first.AdmissionID)) {
				t.Fatal("changed or duplicated audit accepted or repaired")
			}
			if _, err := localtrial.MaintainAdmissions(t.Context(), fixtureOwner, trialCompactionExpiry(t, f).Add(localtrial.MinAdmissionRetention), localtrial.MinAdmissionRetention, 1); !errors.Is(err, localtrial.ErrMaintenanceUnavailable) {
				t.Fatal("changed or duplicated original audit compacted", err)
			}
			trialCompactionCounts(t, 1, 1, 0, 0, 0)
		})
	}
}
