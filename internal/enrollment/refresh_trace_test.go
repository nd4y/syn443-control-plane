package enrollment

import (
	"bytes"
	"net/http"
	"sync"
	"testing"
	"time"
)

func TestSessionRefreshTraceSamplingByOutcome(t *testing.T) {
	var output bytes.Buffer
	api := &API{}
	api.EnableSessionRefreshTrace(&output)
	trace := api.refreshLog
	now := time.Unix(1800000000, 0)

	// Rate pressure cannot consume a slot reserved for a different outcome.
	var calls sync.WaitGroup
	for range 50 {
		calls.Go(func() { trace.record(http.StatusTooManyRequests, "", now) })
	}
	calls.Wait()
	trace.record(http.StatusTooManyRequests, "", now.Add(time.Minute-time.Nanosecond))
	trace.record(http.StatusOK, "", now)
	trace.record(http.StatusTooManyRequests, "", now.Add(time.Minute))
	trace.record(http.StatusUnauthorized, "unrecognized", now)
	trace.record(http.StatusNotFound, "", now)
	want := "session_refresh outcome=rate_limited status=429\n" +
		"session_refresh outcome=accepted status=200\n" +
		"session_refresh outcome=rate_limited status=429\n"
	if output.String() != want {
		t.Fatal("refresh trace must bound each closed outcome independently")
	}
}
