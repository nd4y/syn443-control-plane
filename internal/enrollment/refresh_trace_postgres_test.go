//go:build postgres

package enrollment

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSessionRefreshTraceShowsClosedActualRequestOutcomes(t *testing.T) {
	f, key, original := newRefreshBoundaryFixture(t)
	f.now = time.UnixMilli(original.AccessUntilMs).Add(time.Minute)
	var output bytes.Buffer
	f.api.EnableSessionRefreshTrace(&output)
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
	if output.Len() != 0 {
		t.Fatal("other requests reached the refresh trace")
	}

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

	want := "session_refresh outcome=identity_invalid status=401\n" +
		"session_refresh outcome=accepted status=200\n" +
		"session_refresh outcome=use_dpop_nonce status=401\n" +
		"session_refresh outcome=proof_replayed status=401\n" +
		"session_refresh outcome=access_denied status=403\n" +
		"session_refresh outcome=rate_limited status=429\n"
	if output.String() != want {
		t.Fatal("refresh trace must contain only closed outcome and status pairs")
	}
}
