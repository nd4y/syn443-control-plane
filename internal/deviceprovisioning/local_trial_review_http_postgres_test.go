//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

const trialReviewPath = "/v1/device/local-trial/review"

// Build the expected review from the original administrator, enrolled holder,
// CONFIG authority and compiled approval, independently of the HTTP result.
func (c *trialDeliveryCase) expectedReview(t *testing.T) []byte {
	t.Helper()
	return c.expectedReviewWindow(t, 30_000, 10_000)
}

func (c *trialDeliveryCase) expectedReviewWindow(t *testing.T, trialMs, reserveMs int64) []byte {
	t.Helper()
	f := c.x.f
	a, err := c.x.signer.approver.authority.Capture(t.Context(), c.x.id, f.now())
	b := a.Binding
	trial := c.approval.Trial
	authorization := identity.Hash([]byte(c.request.KeyThumbprint + "\x00" + c.request.GrantHash))
	if err != nil || a.ID != c.x.id || a.PreviewHash != f.request.PreviewHash || a.PreviewID != f.request.PreviewID ||
		b.AuthorizationBinding != authorization || b.TrialID != c.request.TrialID || b.ProposalHash != trial.ProposalHash ||
		a.CreatedAtMs != trial.CreatedAtMs || a.TrialUntilMs != trial.TrialUntilMs || a.RestoreUntilMs != trial.RestoreUntilMs ||
		a.TrialUntilMs-a.CreatedAtMs != trialMs || a.RestoreUntilMs-a.TrialUntilMs != reserveMs ||
		b.TrialAuthorityUntilMs <= trial.TrialUntilMs || b.TrialAuthorityUntilMs > c.request.UntilMs ||
		b.BaselineAuthorityUntilMs <= trial.RestoreUntilMs || b.BaselineAuthorityUntilMs > f.baseline.OfflineUntilMs {
		t.Fatal("expected the original admitted preview, signed trial and independent authority windows", err)
	}
	want, err := json.Marshal(map[string]any{
		"schemaVersion": 1, "admissionId": c.x.id, "adminIntentHash": c.request.AdminIntentHash,
		"previewHash": f.request.PreviewHash, "proposalHash": b.ProposalHash, "authorizationBinding": authorization,
		"candidateContentHash": trial.CandidateContentHash, "createdAtMs": a.CreatedAtMs,
		"trialUntilMs": a.TrialUntilMs, "restoreUntilMs": a.RestoreUntilMs,
		"trialAuthorityUntilMs": b.TrialAuthorityUntilMs, "baselineAuthorityUntilMs": b.BaselineAuthorityUntilMs,
	})
	if err != nil {
		t.Fatal("encode independent review", err)
	}
	return want
}

func checkTrialReviewHTTP(t *testing.T, w *httptest.ResponseRecorder, want []byte) {
	t.Helper()
	raw := w.Body.Bytes()
	var fields map[string]json.RawMessage
	if w.Code != http.StatusOK || len(w.Header().Values("Content-Type")) != 1 || w.Header().Get("Content-Type") != "application/json" ||
		len(w.Header().Values("Cache-Control")) != 1 || w.Header().Get("Cache-Control") != "no-store" ||
		len(raw) != len(want) || identity.DecodeConfiguration(raw, &fields) != nil || len(fields) != 12 {
		t.Fatal("expected the closed non-cacheable review without trailing bytes", w.Code)
	}
	// Permit different field order only. Exact JSON values and byte count rule
	// out extra fields, duplicate names, raw candidate, permit and trailing LF.
	got, err := json.Marshal(fields)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("review differs from the original CONFIG and enrolled evidence")
	}
}

func trialReviewAudit(t *testing.T) string {
	t.Helper()
	var digest string
	err := fixtureOwner.QueryRowContext(t.Context(), `SELECT encode(sha256(convert_to(
 jsonb_agg(to_jsonb(a) ORDER BY a.id)::text,'UTF8')),'hex') FROM catalog_audit a`).Scan(&digest)
	if err != nil || digest == "" {
		t.Fatal("snapshot the original catalog audit", err)
	}
	return digest
}

func (c *trialDeliveryCase) checkReviewUnchanged(t *testing.T, audit string) {
	t.Helper()
	c.check(t)
	if trialReviewAudit(t) != audit {
		t.Fatal("review changed the catalog audit")
	}
}

func (c *trialDeliveryCase) sendReviewRequest(r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	c.x.f.device.ServeHTTP(&trialDeadlineRecorder{ResponseRecorder: w}, r)
	return w
}

// Keep the transferred slice, never a copy. Both a successful projection and
// a rejected one must clear the actual candidate obtained from the compiler.
func (c *trialDeliveryCase) reviewWithSource(t *testing.T, source *trialDeliveryHTTPSource, r *http.Request,
	alter func(*enrollment.LocalTrialDeliveryResult)) *httptest.ResponseRecorder {
	t.Helper()
	before := source.calls
	var candidate []byte
	defer func() {
		source.alter = nil
		clear(candidate)
	}()
	source.alter = func(result *enrollment.LocalTrialDeliveryResult) {
		candidate = result.Candidate
		if result.Permit != c.permit || c.permit == "" || result.Trial != c.approval.Trial ||
			localtrial.MatchCompiledCandidate(c.approval.Trial, candidate) != nil {
			t.Fatal("review did not use the first permit and exact compiled candidate")
		}
		if alter != nil {
			alter(result)
		}
	}
	w := c.sendReviewRequest(r)
	if source.calls != before+1 || len(candidate) == 0 {
		t.Fatal("expected one actual custody read before the Enrollment fence", w.Code)
	}
	for _, b := range candidate {
		if b != 0 {
			t.Fatal("review retained candidate bytes")
		}
	}
	return w
}

func TestLocalTrialReviewHTTPRequiresFreshPurposeBoundProof(t *testing.T) {
	c := newTrialDeliveryCase(t)
	f, body := c.x.f, c.x.witness
	request := func(path string) *http.Request {
		return f.deviceRequest(t, http.MethodPost, path, body, f.n.f.phone)
	}
	if w := c.sendReviewRequest(request(trialReviewPath)); w.Code != http.StatusNotFound {
		t.Fatal("a witness alone enabled review", w.Code)
	}
	source := c.installHTTP(t)
	checkTrialDeliveryUnavailable(t, c.sendReviewRequest(request(trialReviewPath)))
	if source.calls != 1 {
		t.Fatal("missing POLICY permit bypassed first custody")
	}
	c.check(t)
	c.issue(t)
	want, audit := c.expectedReview(t), trialReviewAudit(t)
	// A review is not an implicit new prerequisite for the existing delivery.
	c.checkHTTP(t, c.sendReviewRequest(request(trialDeliveryPath)))
	firstRequest := request(trialReviewPath)
	proof := firstRequest.Header.Get("DPoP")
	first := c.reviewWithSource(t, source, firstRequest, nil)
	checkTrialReviewHTTP(t, first, want)

	reject := func(r *http.Request) {
		t.Helper()
		before := source.calls
		if w := c.sendReviewRequest(r); w.Code < 400 || source.calls != before {
			t.Fatal("unbound proof reached the source or received a result", w.Code)
		}
	}
	reject(f.deviceRequest(t, http.MethodGet, trialReviewPath, nil, f.n.f.phone))
	replay := request(trialReviewPath)
	replay.Header.Set("DPoP", proof)
	reject(replay)
	// Fresh, unused signatures isolate URI binding from replay rejection.
	for _, pair := range [][2]string{{trialReviewPath, trialDeliveryPath}, {trialDeliveryPath, trialReviewPath}, {trialWitnessPath, trialReviewPath}} {
		r := request(pair[1])
		r.Header.Set("DPoP", request(pair[0]).Header.Get("DPoP"))
		reject(r)
	}
	reject(f.deviceRequest(t, http.MethodPost, trialReviewPath, f.witnessBody(t, f.request, f.requestID), f.n.f.phone))
	again := request(trialReviewPath)
	if again.Header.Get("DPoP") == proof {
		t.Fatal("expected a fresh review proof")
	}
	second := c.reviewWithSource(t, source, again, nil)
	checkTrialReviewHTTP(t, second, want)
	if !bytes.Equal(first.Body.Bytes(), second.Body.Bytes()) {
		t.Fatal("a new device proof changed the original review")
	}
	c.checkHTTP(t, c.sendReviewRequest(request(trialDeliveryPath)))
	c.checkReviewUnchanged(t, audit)
}

func TestLocalTrialReviewHTTPKeepsMobileRecoveryReserve(t *testing.T) {
	// Choose the reserve before CONFIG captures the first clock. Both signers
	// and both HTTP reads must use that original plan without extending it.
	clock := trialClockPolicyForTest(1, 30_000, 60_000)
	c := trialDeliveryFromPolicy(t, newAuthenticatedTrialPolicyFixtureWithClock(t, clock))
	c.issue(t)
	source := c.installHTTP(t)
	f := c.x.f
	request := func(path string) *http.Request {
		return f.deviceRequest(t, http.MethodPost, path, c.x.witness, f.n.f.phone)
	}
	want, audit := c.expectedReviewWindow(t, 30_000, 60_000), trialReviewAudit(t)
	review := c.reviewWithSource(t, source, request(trialReviewPath), nil)
	checkTrialReviewHTTP(t, review, want)
	c.checkHTTP(t, c.sendReviewRequest(request(trialDeliveryPath)))

	var created, trialUntil, restoreUntil int64
	var policyHash string
	err := fixtureOwner.QueryRowContext(t.Context(), `SELECT created_ms,trial_until_ms,restore_until_ms,policy_hash
 FROM managed_local_trial_clocks WHERE admission_id=$1`, c.x.id).Scan(&created, &trialUntil, &restoreUntil, &policyHash)
	trial := c.approval.Trial
	if err != nil || policyHash != clock.hash || created != trial.CreatedAtMs || trialUntil != trial.TrialUntilMs ||
		restoreUntil != trial.RestoreUntilMs || restoreUntil-trialUntil <= 48_000 {
		t.Fatal("review and delivery must preserve the signed mobile recovery reserve", err)
	}
	c.checkReviewUnchanged(t, audit)
}

func TestLocalTrialReviewHTTPRejectsChangedEvidenceAndClearsCandidate(t *testing.T) {
	c := newTrialDeliveryCase(t)
	c.issue(t)
	source := c.installHTTP(t)
	f := c.x.f
	fetch := func(alter func(*enrollment.LocalTrialDeliveryResult)) *httptest.ResponseRecorder {
		r := f.deviceRequest(t, http.MethodPost, trialReviewPath, c.x.witness, f.n.f.phone)
		return c.reviewWithSource(t, source, r, alter)
	}
	want, audit := c.expectedReview(t), trialReviewAudit(t)
	checkTrialReviewHTTP(t, fetch(nil), want)
	other := identity.Hash([]byte("unrelated synthetic review"))
	for _, alter := range []func(*enrollment.LocalTrialDeliveryResult){
		func(r *enrollment.LocalTrialDeliveryResult) { r.Review.AdminIntentHash = other },
		func(r *enrollment.LocalTrialDeliveryResult) { r.Review.AdmissionID = "" },
		func(r *enrollment.LocalTrialDeliveryResult) { r.Review.PreviewHash = "" },
		func(r *enrollment.LocalTrialDeliveryResult) { r.Review.TrialAuthorityUntilMs = r.Trial.TrialUntilMs },
		func(r *enrollment.LocalTrialDeliveryResult) { r.Review.TrialAuthorityUntilMs = c.request.UntilMs + 1 },
		func(r *enrollment.LocalTrialDeliveryResult) {
			r.Review.BaselineAuthorityUntilMs = r.Trial.RestoreUntilMs
		},
		func(r *enrollment.LocalTrialDeliveryResult) {
			r.Review.BaselineAuthorityUntilMs = f.baseline.OfflineUntilMs + 1
		},
		func(r *enrollment.LocalTrialDeliveryResult) { r.Trial.AuthorizationBinding = other },
		func(r *enrollment.LocalTrialDeliveryResult) { r.Trial.ProposalHash = other },
		func(r *enrollment.LocalTrialDeliveryResult) { r.Candidate[0] ^= 1 },
	} {
		checkTrialDeliveryUnavailable(t, fetch(alter))
	}
	checkTrialReviewHTTP(t, fetch(nil), want)
	c.checkReviewUnchanged(t, audit)
}

func TestLocalTrialReviewHTTPFencesSessionAfterSource(t *testing.T) {
	c := newTrialDeliveryCase(t)
	c.issue(t)
	source := c.installHTTP(t)
	f := c.x.f
	request := func() *http.Request {
		return f.deviceRequest(t, http.MethodPost, trialReviewPath, c.x.witness, f.n.f.phone)
	}
	want, audit := c.expectedReview(t), trialReviewAudit(t)
	checkTrialReviewHTTP(t, c.reviewWithSource(t, source, request(), nil), want)
	w := c.reviewWithSource(t, source, request(), func(*enrollment.LocalTrialDeliveryResult) {
		var inactive bool
		err := fixtureOwner.QueryRowContext(t.Context(), `UPDATE identity_sessions AS s SET active=false
 FROM managed_local_trial_witnesses AS w
 WHERE w.id=$1 AND s.id=w.session AND s.device=w.device AND s.device=$2 AND s.active
 AND s.access_hash=$3 AND s.generation=w.session_generation AND s.generation=$4
 RETURNING NOT s.active`, c.request.WitnessID, c.request.TargetDevice, identity.Hash([]byte(f.session.AccessToken)), f.session.Generation).Scan(&inactive)
		if err != nil || !inactive {
			t.Fatal("retire only the original witnessed session after compilation", err)
		}
	})
	checkTrialDeliveryUnavailable(t, w)
	if retry := c.sendReviewRequest(request()); retry.Code < 400 || source.calls != 2 {
		t.Fatal("an inactive session reached review custody", retry.Code)
	}
	c.checkReviewUnchanged(t, audit)
}
