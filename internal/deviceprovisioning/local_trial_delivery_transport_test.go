package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

// The private transport treats the compact as opaque. The PostgreSQL journey
// verifies actual first signatures through the independent Enrollment owner.
func deliveryFixture(t *testing.T, at time.Time) (enrollment.LocalTrialDeliveryRequest, enrollment.LocalTrialDeliveryResult) {
	t.Helper()
	req := trialRouterRequest(at)
	body := []byte(`{"route":{"final":"synthetic"}}`)
	trial := localtrial.Trial{
		SchemaVersion: 1, Action: localtrial.Action, Completion: localtrial.Completion,
		TrialID: req.TrialID, TargetDevice: req.TargetDevice, KeyThumbprint: req.KeyThumbprint,
		ServiceAuthority: req.ServiceAuthority, AuthorizationBinding: identity.Hash([]byte(req.KeyThumbprint + "\x00" + req.GrantHash)),
		SecurityEpoch: req.SecurityEpoch, RevocationFloor: 1, BaselinePolicyRevision: req.BaselinePolicyRevision,
		BaselineEnvelopeHash: req.BaselineEnvelopeHash, BaselineContentHash: req.BaselineContentHash,
		CandidateContentHash: fmt.Sprintf("%x", sha256.Sum256(body)), ProposalHash: identity.Hash([]byte("proposal")),
		CreatedAtMs: at.UnixMilli() - 1000, TrialUntilMs: at.UnixMilli() + 29000, RestoreUntilMs: at.UnixMilli() + 89000,
	}
	if !localTrialRouteRequest(req, at) || localtrial.MatchCompiledCandidate(trial, body) != nil {
		t.Fatal("invalid synthetic delivery")
	}
	return req, enrollment.LocalTrialDeliveryResult{
		Review: enrollment.LocalTrialDeliveryReview{
			AdmissionID: identity.Hash([]byte("admission")), AdminIntentHash: req.AdminIntentHash, PreviewHash: identity.Hash([]byte("preview")),
			TrialAuthorityUntilMs: req.UntilMs, BaselineAuthorityUntilMs: at.UnixMilli() + 90000,
		},
		Candidate: body, Permit: "synthetic-compact", Trial: trial, UntilMs: at.UnixMilli() + 20000,
	}
}

func deliveryFixtureJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal("encode delivery fixture")
	}
	return raw
}

func TestLocalTrialDeliveryQueryRequiresExactWitnessProjection(t *testing.T) {
	req, _ := deliveryFixture(t, time.Unix(1800000000, 0))
	req.BaselineActivationGeneration = 11
	q := trialQuery(req)
	raw := deliveryFixtureJSON(t, q)
	want := fmt.Sprintf(`{"version":1,"witness":%q,"trial":%q,"target":%q,"owner":%q,"thumbprint":%q,"grant":%q,`+
		`"service":%q,"envelope":%q,"content":%q,"intent":%q,"epoch":%d,"session":%d,"revision":%d,"activation":%d,"untilMs":%d}`,
		req.WitnessID, req.TrialID, req.TargetDevice, req.Owner, req.KeyThumbprint, req.GrantHash, req.ServiceAuthority,
		req.BaselineEnvelopeHash, req.BaselineContentHash, req.AdminIntentHash, req.SecurityEpoch, req.SessionGeneration,
		req.BaselinePolicyRevision, req.BaselineActivationGeneration, req.UntilMs)
	if string(raw) != want || q.request() != req || fmt.Sprint(q) != "trialDeliveryQuery([redacted])" || fmt.Sprintf("%#v", q) != q.String() {
		t.Fatal("request must contain only the version and fifteen ordered witness fields")
	}
	request := func(data string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(data))
		r.Header.Set("Content-Type", "application/json")
		return r
	}
	got, hash, ok := readTrialQuery(request(want))
	if !ok || got != req || hash != identity.Hash(raw) {
		t.Fatal("query did not bind the exact canonical body")
	}
	reject := func(r *http.Request) {
		t.Helper()
		if got, hash, ok := readTrialQuery(r); ok || got != (enrollment.LocalTrialDeliveryRequest{}) || hash != "" {
			t.Fatal("invalid query disclosed a projection or digest")
		}
	}
	for _, data := range []string{
		"", "{", want + "\n", strings.Repeat(" ", trialQueryLimit+1),
		strings.Replace(want, `"version":1`, `"version":2`, 1),
		strings.Replace(want, `"version":1`, `"version":1,"version":1`, 1),
		strings.Replace(want, `"session":0,`, "", 1),
		strings.Replace(want, `"session":0`, `"session":null`, 1),
		strings.Replace(want, `"session":0`, `"session":-0`, 1),
		strings.Replace(want, `"witness"`, `"Witness"`, 1),
		strings.Replace(want, `"epoch":2`, `"epoch":2.0`, 1),
	} {
		reject(request(data))
	}
	for _, name := range []string{"admissionId", "candidate", "permit", "origin", "token", "sessionId", "proof", "now"} {
		reject(request(want[:len(want)-1] + fmt.Sprintf(`,%q:"synthetic"}`, name)))
	}
	for _, name := range []string{"Authorization", "DPoP", "Cookie", "Content-Encoding", "Content-Type", "X-Forwarded-Host"} {
		r := request(want)
		r.Header.Add(name, "synthetic")
		reject(r)
	}
	for _, change := range []func(*http.Request){
		func(r *http.Request) { r.Body = nil },
		func(r *http.Request) { r.ContentLength = -1 },
		func(r *http.Request) { r.ContentLength++ },
		func(r *http.Request) { r.ContentLength-- },
		func(r *http.Request) { r.TransferEncoding = []string{"chunked"} },
		func(r *http.Request) { r.Trailer = http.Header{"Other": {"value"}} },
	} {
		r := request(want)
		change(r)
		reject(r)
	}
}

func TestLocalTrialDeliveryHeaderBindsQueryAndTrial(t *testing.T) {
	at := time.Unix(1800000000, 0)
	req, result := deliveryFixture(t, at)
	hash := identity.Hash(deliveryFixtureJSON(t, trialQuery(req)))
	h := trialReplyHeader(result, hash)
	if h.QueryHash != hash || !h.matches(req, hash, at) || fmt.Sprint(h) != "trialDeliveryHeader([redacted])" || fmt.Sprintf("%#v", h) != h.String() {
		t.Fatal("expected a sealed reply for this request")
	}
	var fields map[string]json.RawMessage
	want := map[string]any{
		"version": 1, "queryHash": hash, "admissionId": result.Review.AdmissionID,
		"adminIntentHash": req.AdminIntentHash, "previewHash": result.Review.PreviewHash,
		"trialAuthorityUntilMs": result.Review.TrialAuthorityUntilMs, "baselineAuthorityUntilMs": result.Review.BaselineAuthorityUntilMs,
		"permit": result.Permit, "trial": result.Trial, "untilMs": result.UntilMs,
	}
	if json.Unmarshal(deliveryFixtureJSON(t, h), &fields) != nil || len(fields) != len(want) {
		t.Fatal("expected only the ten delivery header fields")
	}
	for name, value := range want {
		if !bytes.Equal(fields[name], deliveryFixtureJSON(t, value)) {
			t.Fatal("incorrect delivery header field", name)
		}
	}
	other := identity.Hash([]byte("foreign"))
	changed := req
	changed.SessionGeneration++
	if h.matches(changed, identity.Hash(deliveryFixtureJSON(t, trialQuery(changed))), at) {
		t.Fatal("old result crossed session generations")
	}
	changed = req
	changed.GrantHash = other
	if h.matches(changed, hash, at) {
		t.Fatal("approval was not bound to the current grant")
	}
	changed = req
	changed.UntilMs = h.TrialAuthorityUntilMs - 1
	if h.matches(changed, hash, at) {
		t.Fatal("oversized authority window")
	}
	for index, change := range []func(*trialDeliveryHeader){
		func(v *trialDeliveryHeader) { v.Version++ },
		func(v *trialDeliveryHeader) { v.QueryHash = other },
		func(v *trialDeliveryHeader) { v.AdmissionID = "" },
		func(v *trialDeliveryHeader) { v.PreviewHash = strings.Repeat("!", 43) },
		func(v *trialDeliveryHeader) { v.AdminIntentHash = other },
		func(v *trialDeliveryHeader) { v.UntilMs = at.UnixMilli() },
		func(v *trialDeliveryHeader) { v.UntilMs = v.Trial.TrialUntilMs + 1 },
		func(v *trialDeliveryHeader) { v.TrialAuthorityUntilMs = v.Trial.TrialUntilMs },
		func(v *trialDeliveryHeader) { v.BaselineAuthorityUntilMs = v.Trial.RestoreUntilMs },
		func(v *trialDeliveryHeader) { v.BaselineAuthorityUntilMs = localtrial.MaxInteger + 1 },
		func(v *trialDeliveryHeader) { v.Permit = "" },
		func(v *trialDeliveryHeader) { v.Permit = strings.Repeat("x", localtrial.MaxSignedBytes+1) },
		func(v *trialDeliveryHeader) { v.Trial.Action = "publish" },
		func(v *trialDeliveryHeader) { v.Trial.TrialID = other },
		func(v *trialDeliveryHeader) { v.Trial.TargetDevice = other },
		func(v *trialDeliveryHeader) {
			v.Trial.KeyThumbprint = other
			v.Trial.AuthorizationBinding = identity.Hash([]byte(other + "\x00" + req.GrantHash))
		},
		func(v *trialDeliveryHeader) { v.Trial.AuthorizationBinding = other },
		func(v *trialDeliveryHeader) { v.Trial.ServiceAuthority = other },
		func(v *trialDeliveryHeader) { v.Trial.SecurityEpoch++ },
		func(v *trialDeliveryHeader) { v.Trial.BaselinePolicyRevision++ },
		func(v *trialDeliveryHeader) { v.Trial.BaselineEnvelopeHash = other },
		func(v *trialDeliveryHeader) { v.Trial.BaselineContentHash = strings.Repeat("a", 64) },
	} {
		bad := h
		change(&bad)
		if bad.matches(req, hash, at) {
			t.Fatal("accepted substituted delivery binding", index)
		}
	}
	h.QueryHash = strings.Repeat("!", 43)
	if h.matches(req, h.QueryHash, at) {
		t.Fatal("accepted a malformed expected query hash")
	}
}

// Track the actual destinations of ReadFull, including partially written
// buffers on a short read. No copy can prove that the original was erased.
type deliveryFixtureBody struct {
	reader *bytes.Reader
	writes [][]byte
	onEnd  func() error
}

func (b *deliveryFixtureBody) Read(dst []byte) (int, error) {
	n, err := b.reader.Read(dst)
	if n > 0 {
		b.writes = append(b.writes, dst[:n:n])
	}
	if err == io.EOF && b.onEnd != nil {
		err = b.onEnd()
	}
	return n, err
}

func deliveryFixtureFrame(header, data []byte) []byte {
	prefix := binary.BigEndian.AppendUint32(nil, uint32(len(header)))
	return append(append(prefix, header...), data...)
}

func deliveryFixtureResponse(frame []byte, size int) (*http.Response, *deliveryFixtureBody) {
	body := &deliveryFixtureBody{reader: bytes.NewReader(frame)}
	resp := &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(body), ContentLength: int64(size), Header: http.Header{
		"Content-Type": {"application/octet-stream"}, "Content-Length": {strconv.Itoa(size)}, "Cache-Control": {"no-store"},
	}}
	return resp, body
}

func (b *deliveryFixtureBody) reject(t *testing.T, resp *http.Response, req enrollment.LocalTrialDeliveryRequest, hash string, now func() time.Time) {
	t.Helper()
	got, err := readTrialReply(resp, req, hash, now)
	if err != enrollment.ErrUnavailable || got.Candidate != nil || got.Permit != "" || got.UntilMs != 0 ||
		got.Review != (enrollment.LocalTrialDeliveryReview{}) || got.Trial != (localtrial.Trial{}) {
		t.Fatal("invalid reply leaked a partial trial or external error")
	}
	for i, dst := range b.writes {
		if i != 0 && !bytes.Equal(dst, make([]byte, len(dst))) {
			t.Fatal("reply left header, candidate or trailing data in a rejected buffer", i)
		}
	}
}

func TestLocalTrialDeliveryReplyTransfersOnlyVerifiedCandidateBytes(t *testing.T) {
	at := time.Unix(1800000000, 0)
	req, result := deliveryFixture(t, at)
	hash := identity.Hash(deliveryFixtureJSON(t, trialQuery(req)))
	maxCandidate := append(bytes.Repeat([]byte(" "), localtrial.MaxCandidateBytes-len(result.Candidate)), result.Candidate...)
	for _, data := range [][]byte{result.Candidate, []byte("0"), maxCandidate} {
		h := trialReplyHeader(result, hash)
		h.Trial.CandidateContentHash = fmt.Sprintf("%x", sha256.Sum256(data))
		if len(data) == localtrial.MaxCandidateBytes {
			h.Permit = strings.Repeat("x", localtrial.MaxSignedBytes)
			h.UntilMs = h.Trial.TrialUntilMs
		}
		w := httptest.NewRecorder()
		w.Header().Set("Cache-Control", "no-store")
		writeTrialReply(w, h, data, func() bool { return true })
		raw := w.Body.Bytes()
		expected := deliveryFixtureFrame(deliveryFixtureJSON(t, h), data)
		if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/octet-stream" ||
			w.Header().Get("Content-Length") != strconv.Itoa(len(expected)) || !bytes.Equal(raw, expected) {
			t.Fatal("reply changed the length, canonical header or exact candidate bytes")
		}
		resp, body := deliveryFixtureResponse(raw, len(raw))
		got, err := readTrialReply(resp, req, hash, func() time.Time { return time.UnixMilli(h.UntilMs - 1) })
		if err != nil || got.Permit != h.Permit || got.Trial != h.Trial || got.Review != result.Review ||
			got.UntilMs != h.UntilMs || !bytes.Equal(got.Candidate, data) || len(body.writes) != 3 ||
			&got.Candidate[0] != &body.writes[2][0] || !bytes.Equal(body.writes[1], make([]byte, len(body.writes[1]))) {
			t.Fatal("successful read must erase only the header and transfer ownership of the exact candidate")
		}
		clear(got.Candidate)
		if !bytes.Equal(raw, expected) {
			t.Fatal("caller cleanup changed the wire input")
		}
	}
}

func TestLocalTrialDeliveryReplyRejectsMalformedFramesAndClearsBuffers(t *testing.T) {
	at := time.Unix(1800000000, 0)
	req, result := deliveryFixture(t, at)
	hash := identity.Hash(deliveryFixtureJSON(t, trialQuery(req)))
	h := trialReplyHeader(result, hash)
	header := deliveryFixtureJSON(t, h)
	data := result.Candidate
	valid := deliveryFixtureFrame(header, data)
	reject := func(raw []byte, length int) {
		t.Helper()
		resp, body := deliveryFixtureResponse(raw, length)
		body.reject(t, resp, req, hash, func() time.Time { return at })
	}
	for _, end := range []int{0, 3, 4, 4 + len(header) - 1, len(valid) - 1} {
		reject(valid[:end], len(valid))
	}
	reject(append(bytes.Clone(valid), '!'), len(valid))
	reject(valid, len(valid)-1)
	reject(valid, len(valid)+1)
	for _, prefix := range []uint32{0, 1, trialHeaderLimit + 1, 0xffffffff, uint32(len(valid) - 4)} {
		raw := bytes.Clone(valid)
		binary.BigEndian.PutUint32(raw, prefix)
		reject(raw, len(raw))
	}
	for _, bad := range []string{
		"{", string(header) + "\n", strings.Repeat(" ", trialHeaderLimit+1),
		strings.Replace(string(header), `"version":1`, `"version":1,"version":1`, 1),
		strings.Replace(string(header), `"queryHash"`, `"QueryHash"`, 1),
		strings.Replace(string(header), hash, identity.Hash([]byte("another query")), 1),
		strings.Replace(string(header), `"trialId":`, `"token":"synthetic","trialId":`, 1),
	} {
		frame := deliveryFixtureFrame([]byte(bad), data)
		reject(frame, len(frame))
	}
	for _, key := range []string{"candidate", "endpoint", "proof", "privateKey", "credentials", "redirect"} {
		bad := string(header[:len(header)-1]) + fmt.Sprintf(`,%q:"synthetic"}`, key)
		frame := deliveryFixtureFrame([]byte(bad), data)
		reject(frame, len(frame))
	}
	for _, bad := range [][]byte{nil, {0xff, 0xfe}, bytes.Repeat([]byte("x"), localtrial.MaxCandidateBytes+1)} {
		altered := h
		altered.Trial.CandidateContentHash = fmt.Sprintf("%x", sha256.Sum256(bad))
		frame := deliveryFixtureFrame(deliveryFixtureJSON(t, altered), bad)
		reject(frame, len(frame))
	}
	changed := bytes.Clone(valid)
	changed[len(changed)-1] ^= 1
	reject(changed, len(changed))
}

func TestLocalTrialDeliveryReplyRejectsUnexpectedHTTPMetadata(t *testing.T) {
	at := time.Unix(1800000000, 0)
	req, result := deliveryFixture(t, at)
	hash := identity.Hash(deliveryFixtureJSON(t, trialQuery(req)))
	frame := deliveryFixtureFrame(deliveryFixtureJSON(t, trialReplyHeader(result, hash)), result.Candidate)
	for index, change := range []func(*http.Response){
		func(r *http.Response) { r.StatusCode = http.StatusPartialContent },
		func(r *http.Response) { r.Uncompressed = true },
		func(r *http.Response) { r.Trailer = http.Header{"Extra": {"value"}} },
		func(r *http.Response) { r.TransferEncoding = []string{"chunked"} },
		func(r *http.Response) { r.ContentLength = -1 },
		func(r *http.Response) {
			r.ContentLength = 4 + trialHeaderLimit + localtrial.MaxCandidateBytes + 1
			r.Header.Set("Content-Length", strconv.FormatInt(r.ContentLength, 10))
		},
		func(r *http.Response) { r.Header.Del("Content-Length") },
		func(r *http.Response) { r.Header.Set("Content-Length", "0"+strconv.Itoa(len(frame))) },
		func(r *http.Response) { r.Header.Add("Content-Length", strconv.Itoa(len(frame))) },
		func(r *http.Response) { r.Header.Add("Content-Type", trialReadType) },
		func(r *http.Response) { r.Header.Set("Content-Type", "application/json") },
		func(r *http.Response) { r.Header.Set("Cache-Control", "private") },
		func(r *http.Response) { r.Header.Add("Cache-Control", "no-store") },
		func(r *http.Response) { r.Header.Set("Content-Encoding", "gzip") },
		func(r *http.Response) { r.Header.Set("Location", "/elsewhere") },
		func(r *http.Response) { r.Header.Set("Set-Cookie", "synthetic") },
		func(r *http.Response) { r.Header.Set("Authorization", "synthetic") },
	} {
		resp, body := deliveryFixtureResponse(frame, len(frame))
		change(resp)
		body.reject(t, resp, req, hash, func() time.Time { return at })
		if len(body.writes) != 0 {
			t.Fatal("read an untrusted reply before validating its framing", index)
		}
	}
}

func TestLocalTrialDeliveryReplyStopsOnCancellationAndExpiry(t *testing.T) {
	at := time.Unix(1800000000, 0)
	req, result := deliveryFixture(t, at)
	hash := identity.Hash(deliveryFixtureJSON(t, trialQuery(req)))
	h := trialReplyHeader(result, hash)
	header := deliveryFixtureJSON(t, h)
	frame := deliveryFixtureFrame(header, result.Candidate)
	for _, end := range []string{"cancelled", "trailer", "expired"} {
		resp, body := deliveryFixtureResponse(frame, len(frame))
		now := at
		body.onEnd = func() error {
			switch end {
			case "cancelled":
				return context.Canceled
			case "trailer":
				resp.Trailer = http.Header{"Late": {"value"}}
			case "expired":
				now = time.UnixMilli(h.UntilMs)
			}
			return io.EOF
		}
		body.reject(t, resp, req, hash, func() time.Time { return now })
		if len(body.writes) != 3 || len(body.writes[2]) != len(result.Candidate) {
			t.Fatal("did not reach the final read after candidate transfer", end)
		}
	}

	// Revoke permission before each write. No incomplete frame may decode.
	for i, written := range []int{0, 0, 4, 4 + len(header)} {
		w := httptest.NewRecorder()
		checks := 0
		writeTrialReply(w, h, result.Candidate, func() bool {
			checks++
			return checks <= i
		})
		if w.Body.Len() != written || !bytes.Equal(w.Body.Bytes(), frame[:written]) ||
			(i == 0 && w.Code != http.StatusServiceUnavailable) || (i != 0 && w.Code != http.StatusOK) {
			t.Fatal("delivery continued after cancellation", i)
		}
		resp, body := deliveryFixtureResponse(w.Body.Bytes(), len(frame))
		body.reject(t, resp, req, hash, func() time.Time { return at })
	}
}
