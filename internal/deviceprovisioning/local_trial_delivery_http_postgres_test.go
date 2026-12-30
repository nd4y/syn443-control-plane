//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

const trialDeliveryPath = "/v1/device/local-trial/delivery"

// Exercise the real custody and compiler even when testing the last
// Enrollment check on a result changed after the provider returned.
type trialDeliveryHTTPSource struct {
	reader *LocalTrialDelivery
	calls  int
	alter  func(*enrollment.LocalTrialDeliveryResult)
}

func (s *trialDeliveryHTTPSource) DeliverLocalTrial(ctx context.Context, req enrollment.LocalTrialDeliveryRequest, now time.Time) (enrollment.LocalTrialDeliveryResult, error) {
	s.calls++
	result, err := s.reader.DeliverLocalTrial(ctx, req, now)
	if err == nil && s.alter != nil {
		s.alter(&result)
	}
	return result, err
}

func (c *trialDeliveryCase) installHTTP(t *testing.T) *trialDeliveryHTTPSource {
	t.Helper()
	source := &trialDeliveryHTTPSource{reader: c.reader(t)}
	api := c.x.f.device
	api.Roots["joined-policy"] = &c.x.policyKey.PublicKey
	if err := api.InstallLocalTrialDelivery(t.Context(), source); err != nil {
		t.Fatal("install delivery over enrolled v2 witness", err)
	}
	return source
}

func (c *trialDeliveryCase) checkHTTP(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	var reply struct {
		SchemaVersion int    `json:"schemaVersion"`
		Permit        string `json:"permit"`
		Candidate     string `json:"candidate"`
	}
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "no-store" ||
		identity.DecodeConfiguration(w.Body.Bytes(), &reply) != nil || reply.SchemaVersion != 1 ||
		reply.Permit != c.permit || c.permit == "" {
		t.Fatal("expected only the original permit and candidate in a non-cacheable reply", w.Code)
	}
	encoded := reply.Candidate
	raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	defer clear(raw)
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != encoded || localtrial.MatchCompiledCandidate(c.approval.Trial, raw) != nil {
		t.Fatal("response changed the original compiled bytes or their wire encoding")
	}
}

func checkTrialDeliveryUnavailable(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	var reply map[string]string
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Cache-Control") != "no-store" ||
		identity.DecodeConfiguration(w.Body.Bytes(), &reply) != nil || len(reply) != 1 || reply["code"] != "temporarily_unavailable" {
		t.Fatal("unavailable delivery exposed state or changed status", w.Code)
	}
}

func TestLocalTrialDeliveryHTTPRequiresFreshDeviceProofAndReplaysFirst(t *testing.T) {
	c := newTrialDeliveryCase(t)
	f, body := c.x.f, c.x.witness
	request := func(raw []byte) *http.Request {
		return f.deviceRequest(t, http.MethodPost, trialDeliveryPath, raw, f.n.f.phone)
	}
	send := func(r *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		f.device.ServeHTTP(&trialDeadlineRecorder{ResponseRecorder: w}, r)
		return w
	}
	if w := send(request(body)); w.Code != http.StatusNotFound {
		t.Fatal("witness alone enabled delivery", w.Code)
	}
	source := c.installHTTP(t)
	checkTrialDeliveryUnavailable(t, send(request(body)))
	if source.calls != 1 {
		t.Fatal("missing permit did not reach actual custody")
	}
	c.check(t)
	c.issue(t)

	firstRequest := request(body)
	firstProof := firstRequest.Header.Get("DPoP")
	first := send(firstRequest)
	c.checkHTTP(t, first)
	calls := source.calls
	reject := func(r *http.Request) {
		t.Helper()
		w := send(r)
		if w.Code < 400 || source.calls != calls {
			t.Fatal("replayed or unbound proof reached the delivery source", w.Code)
		}
	}
	replay := request(body)
	replay.Header.Set("DPoP", firstProof)
	reject(replay)
	wrongPath := request(body)
	wrongPath.Header.Set("DPoP", f.deviceRequest(t, http.MethodPost, trialWitnessPath, body, f.n.f.phone).Header.Get("DPoP"))
	reject(wrongPath)
	other := bytes.Replace(body, []byte(c.request.TrialID), []byte(identity.Hash([]byte("other delivery trial"))), 1)
	if bytes.Equal(other, body) {
		t.Fatal("trial substitution missed its original field")
	}
	wrongBody := request(body)
	wrongBody.Header.Set("DPoP", request(other).Header.Get("DPoP"))
	reject(wrongBody)
	reject(request(append(bytes.Clone(body), ' ')))
	reject(request(f.witnessBody(t, f.request, f.requestID)))
	// An authentic new proof for a different trial still cannot retrieve the first.
	if w := send(request(other)); w.Code < 400 {
		t.Fatal("an unrelated witness obtained a delivery", w.Code)
	}
	secondRequest := request(body)
	if secondRequest.Header.Get("DPoP") == firstProof {
		t.Fatal("expected an independent proof for the retry")
	}
	second := send(secondRequest)
	c.checkHTTP(t, second)
	if !bytes.Equal(first.Body.Bytes(), second.Body.Bytes()) {
		t.Fatal("fresh proof changed the first response")
	}
	c.check(t)

	// Advance only the fixture clock. No waiting or renewed trial window.
	f.offset.Add(int64(time.UnixMilli(c.approval.Trial.TrialUntilMs).Sub(f.now())))
	checkTrialDeliveryUnavailable(t, send(request(body)))
	c.check(t)
}

func TestLocalTrialDeliveryHTTPRejectsChangedResultAndLostAuthority(t *testing.T) {
	c := newTrialDeliveryCase(t)
	c.issue(t)
	source := c.installHTTP(t)
	f := c.x.f
	fetch := func() *httptest.ResponseRecorder {
		return f.deviceCall(t, http.MethodPost, trialDeliveryPath, c.x.witness, f.n.f.phone, true)
	}
	c.checkHTTP(t, fetch())
	changed := false
	source.alter = func(result *enrollment.LocalTrialDeliveryResult) {
		if len(result.Candidate) > 0 {
			result.Candidate[0] ^= 1
			changed = true
		}
	}
	checkTrialDeliveryUnavailable(t, fetch())
	if !changed {
		t.Fatal("did not exercise a substituted candidate")
	}
	changed = false
	source.alter = func(result *enrollment.LocalTrialDeliveryResult) {
		// Preserve the header, payload and signature length.
		i := strings.LastIndexByte(result.Permit, '.') + 1
		if i > 0 && i < len(result.Permit) {
			replacement := "A"
			if result.Permit[i] == 'A' {
				replacement = "B"
			}
			result.Permit = result.Permit[:i] + replacement + result.Permit[i+1:]
			changed = true
		}
	}
	checkTrialDeliveryUnavailable(t, fetch())
	if !changed {
		t.Fatal("did not exercise a substituted permit signature")
	}
	source.alter = nil
	c.checkHTTP(t, fetch())
	c.check(t)
	withdrawTrialCompilerInput(t, c.x, "source")
	checkTrialDeliveryUnavailable(t, fetch())
	c.check(t)
}

func TestLocalTrialDeliveryHTTPFencesSessionAfterSource(t *testing.T) {
	c := newTrialDeliveryCase(t)
	c.issue(t)
	source := c.installHTTP(t)
	f := c.x.f
	fetch := func() *httptest.ResponseRecorder {
		return f.deviceCall(t, http.MethodPost, trialDeliveryPath, c.x.witness, f.n.f.phone, true)
	}
	c.checkHTTP(t, fetch())

	var candidate []byte
	defer func() { clear(candidate) }()
	var generation int64
	source.alter = func(result *enrollment.LocalTrialDeliveryResult) {
		if result.Permit != c.permit || result.Trial != c.approval.Trial || result.UntilMs <= f.now().UnixMilli() ||
			localtrial.MatchCompiledCandidate(c.approval.Trial, result.Candidate) != nil {
			t.Fatal("expected a valid delivery before the session change")
		}
		// Keep the original slice to observe Enrollment's cleanup on denial.
		candidate = result.Candidate
		err := fixtureOwner.QueryRowContext(t.Context(), `UPDATE identity_sessions AS s SET generation=s.generation+1
 FROM managed_local_trial_witnesses AS w
 WHERE w.id=$1 AND s.id=w.session AND s.device=w.device AND s.device=$2 AND s.active
 AND s.access_hash=$3 AND s.generation=w.session_generation AND s.generation=$4
 RETURNING s.generation`, c.request.WitnessID, c.request.TargetDevice, identity.Hash([]byte(f.session.AccessToken)), f.session.Generation).Scan(&generation)
		if err != nil {
			t.Fatal("advance only the witnessed active session", err)
		}
	}
	checkTrialDeliveryUnavailable(t, fetch())
	if generation != f.session.Generation+1 || source.calls != 2 || len(candidate) == 0 {
		t.Fatal("did not reach the post-source session fence")
	}
	for _, b := range candidate {
		if b != 0 {
			t.Fatal("denied delivery retained candidate bytes")
		}
	}
	c.check(t)
}
