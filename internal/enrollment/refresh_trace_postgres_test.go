//go:build postgres

package enrollment

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/iotest"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/telemetry"
)

func TestSessionRefreshTraceShowsClosedActualRequestOutcomes(t *testing.T) {
	f, key, original := newRefreshBoundaryFixture(t)
	f.now = time.UnixMilli(original.AccessUntilMs).Add(time.Minute)
	trace := newSessionRefreshLog()
	f.api.refreshLog = trace
	_, body := refreshBoundaryRequest(t)
	requireStatus := func(response *httptest.ResponseRecorder, status int) {
		t.Helper()
		if response.Code != status {
			t.Fatalf("unexpected fixture HTTP status %d, expected %d", response.Code, status)
		}
	}

	// Noncanonical requests and other routes never enter the refresh trace.
	requireStatus(f.rawCall(http.MethodPost, sessionRefreshPath+"?extra=1", "", "", nil), http.StatusNotFound)
	requireStatus(f.rawCall(http.MethodGet, sessionRefreshPath, "", "", nil), http.StatusNotFound)
	requireStatus(f.rawCall(http.MethodGet, "/v1/device/policy", "", "", nil), http.StatusUnauthorized)
	requireSessionRefreshEvents(t, trace)

	requireStatus(f.rawCall(http.MethodPost, sessionRefreshPath, "", "", body), http.StatusUnauthorized)
	next := refreshBoundarySession(t, f.call(t, key, http.MethodPost, sessionRefreshPath, original.RefreshToken, original.Nonce, body))
	requireRefreshBoundaryRotation(t, original, next, f.now.Add(10*time.Minute).UnixMilli())
	requireStatus(f.call(t, key, http.MethodPost, sessionRefreshPath, original.RefreshToken, original.Nonce, body),
		http.StatusUnauthorized)
	cachedProof := signed(t, key, http.MethodPost, f.origin+sessionRefreshPath, original.RefreshToken, next.Nonce, body, f.now)
	requireStatus(f.rawCall(http.MethodPost, sessionRefreshPath, original.RefreshToken, cachedProof, body), http.StatusOK)
	requireStatus(f.rawCall(http.MethodPost, sessionRefreshPath, original.RefreshToken, cachedProof, body), http.StatusUnauthorized)
	requireStatus(f.call(t, key, http.MethodPost, sessionRefreshPath, random(), next.Nonce, body), http.StatusForbidden)

	for f.api.requests.admit("127.0.0.1", f.now) {
		// Fill the same pre-authentication budget exercised by the router.
	}
	rate := f.call(t, key, http.MethodPost, sessionRefreshPath, next.RefreshToken, next.Nonce, body)
	requireStatus(rate, http.StatusTooManyRequests)
	if rate.Header().Get("Retry-After") != "60" {
		t.Fatal("trace changed admission response")
	}

	requireSessionRefreshEvents(t, trace,
		sessionRefreshEvent{outcome: "identity_invalid", status: http.StatusUnauthorized},
		sessionRefreshEvent{outcome: "accepted", status: http.StatusOK},
		sessionRefreshEvent{outcome: "use_dpop_nonce", status: http.StatusUnauthorized},
		sessionRefreshEvent{outcome: "proof_replayed", status: http.StatusUnauthorized},
		sessionRefreshEvent{outcome: "access_denied", status: http.StatusForbidden},
		sessionRefreshEvent{outcome: "rate_limited", status: http.StatusTooManyRequests},
	)
}

func TestInterruptedDeviceBodyDoesNotInvalidateSessionOrConsumeProof(t *testing.T) {
	f, k, session := newRefreshBoundaryFixture(t)
	f.enableTelemetry(t)
	before := readRefreshBoundaryState(t, f, session.DeviceID)
	_, body := refreshBoundaryRequest(t)
	proof := signed(t, k, http.MethodPost, f.origin+sessionRefreshPath, session.RefreshToken, session.Nonce, body, f.now)
	interrupted := func(path, token, dpop string, raw []byte, status int, code string) {
		t.Helper()
		reader := io.MultiReader(bytes.NewReader(raw), iotest.ErrReader(io.ErrUnexpectedEOF))
		req := httptest.NewRequest(http.MethodPost, f.origin+path, reader)
		req.Header.Set("Authorization", "DPoP "+token)
		req.Header.Set("DPoP", dpop)
		req.Header.Set("Content-Type", "application/json")
		resp := httptest.NewRecorder()
		f.api.ServeHTTP(resp, req)
		var problem struct {
			Code string `json:"code"`
		}
		if resp.Code != status || identity.Decode(resp.Body.Bytes(), &problem, true) != nil || problem.Code != code ||
			resp.Header().Get("DPoP-Nonce") != "" || resp.Header().Get("WWW-Authenticate") != "" {
			t.Fatalf("unexpected device read failure for %s (status %d)", path, resp.Code)
		}
	}
	// Even a complete JSON prefix is unusable when the reader failed before EOF.
	f.api.refreshLog = newSessionRefreshLog()
	interrupted(sessionRefreshPath, session.RefreshToken, proof, body, http.StatusServiceUnavailable, "temporarily_unavailable")
	requireSessionRefreshEvents(t, f.api.refreshLog, sessionRefreshEvent{outcome: "temporarily_unavailable", status: http.StatusServiceUnavailable})
	for _, path := range []string{activationStatusPath, runtimeObservationPath, telemetryPath} {
		dpop := signed(t, k, http.MethodPost, f.origin+path, session.AccessToken, session.Nonce, body, f.now)
		interrupted(path, session.AccessToken, dpop, body[:1], http.StatusServiceUnavailable, "temporarily_unavailable")
	}
	batch := make([]byte, telemetry.MaxBatchBytes+1)
	batchProof := signed(t, k, http.MethodPost, f.origin+telemetryPath, session.AccessToken, session.Nonce, batch, f.now)
	interrupted(telemetryPath, session.AccessToken, batchProof, batch[:telemetry.MaxBatchBytes], http.StatusServiceUnavailable, "temporarily_unavailable")
	interrupted(telemetryPath, session.AccessToken, batchProof, batch, http.StatusUnauthorized, "identity_invalid")
	interrupted(sessionRefreshPath, session.RefreshToken, proof, nil, http.StatusServiceUnavailable, "temporarily_unavailable")
	interrupted(sessionRefreshPath, session.RefreshToken, proof, make([]byte, 8192), http.StatusServiceUnavailable, "temporarily_unavailable")
	interrupted(sessionRefreshPath, session.RefreshToken, proof, make([]byte, 8193), http.StatusUnauthorized, "identity_invalid")
	expect(t, f.rawCall(http.MethodPost, sessionRefreshPath, session.RefreshToken, proof, body[:1]), http.StatusUnauthorized)
	expect(t, f.call(t, k, http.MethodPost, sessionRefreshPath, session.RefreshToken, session.Nonce, body[:1]), http.StatusUnauthorized)
	if readRefreshBoundaryState(t, f, session.DeviceID) != before {
		t.Fatal("failed reads or invalid requests changed the session")
	}
	next := refreshBoundarySession(t, f.rawCall(http.MethodPost, sessionRefreshPath, session.RefreshToken, proof, body))
	requireRefreshBoundaryRotation(t, session, next, f.now.Add(10*time.Minute).UnixMilli())
	requireRefreshBoundaryStored(t, f, next, 2, 1)
}

type refreshTraceWriterFunc func([]byte) (int, error)

func (write refreshTraceWriterFunc) Write(p []byte) (int, error) { return write(p) }

func TestSessionRefreshTraceBlockedSinkDoesNotDelayRotation(t *testing.T) {
	f, key, original := newRefreshBoundaryFixture(t)
	f.now = time.UnixMilli(original.AccessUntilMs).Add(time.Minute)
	writing := make(chan string, 1)
	release := make(chan struct{})
	defer close(release)
	f.api.EnableSessionRefreshTrace(t.Context(), refreshTraceWriterFunc(func(p []byte) (int, error) {
		select {
		case writing <- string(p):
		default:
		}
		<-release
		return len(p), nil
	}))
	trace := f.api.refreshLog
	now := time.Now()
	trace.record(http.StatusUnauthorized, "identity_invalid", now)
	select {
	case line := <-writing:
		if line != "session_refresh outcome=identity_invalid status=401\n" {
			t.Fatal("unexpected session refresh trace format")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("session refresh trace sink did not enter the blocking write")
	}
	for i := range sessionRefreshQueueSize + 1 {
		trace.record(http.StatusTooManyRequests, "", now.Add(time.Duration(i)*time.Minute))
	}
	if len(trace.pending) != sessionRefreshQueueSize {
		t.Fatal("the blocked writer must have a full bounded queue")
	}

	server := httptest.NewTLSServer(f.api)
	t.Cleanup(server.Close)
	client := server.Client()
	client.Timeout = 5 * time.Second
	_, body := refreshBoundaryRequest(t)
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+sessionRefreshPath, bytes.NewReader(body))
	if err != nil {
		t.Fatal("could not create fixture refresh request")
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "DPoP "+original.RefreshToken)
	request.Header.Set("DPoP", signed(t, key, http.MethodPost, f.origin+sessionRefreshPath, original.RefreshToken, original.Nonce, body, f.now))
	response, err := client.Do(request)
	if err != nil {
		t.Fatal("refresh did not return while the trace was blocked")
	}
	defer response.Body.Close()
	var next Session
	raw, err := io.ReadAll(io.LimitReader(response.Body, 4097))
	if err != nil || len(raw) > 4096 || response.StatusCode != http.StatusOK || identity.Decode(raw, &next, true) != nil {
		t.Fatal("refresh did not return a valid session while the trace was blocked")
	}
	requireRefreshBoundaryRotation(t, original, next, f.now.Add(10*time.Minute).UnixMilli())
	if len(trace.pending) != sessionRefreshQueueSize {
		t.Fatal("an observation must not expand the blocked queue")
	}
}
