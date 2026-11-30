package enrollment

import (
	"net/http"
	"sync"
	"testing"
	"time"
)

func TestSessionRefreshTraceSamplingByOutcome(t *testing.T) {
	trace := newSessionRefreshLog()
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
	requireSessionRefreshEvents(t, trace,
		sessionRefreshEvent{outcome: "rate_limited", status: http.StatusTooManyRequests},
		sessionRefreshEvent{outcome: "accepted", status: http.StatusOK},
		sessionRefreshEvent{outcome: "rate_limited", status: http.StatusTooManyRequests},
	)
}

func requireSessionRefreshEvents(t *testing.T, trace *sessionRefreshLog, want ...sessionRefreshEvent) {
	t.Helper()
	if len(trace.pending) != len(want) {
		t.Fatal("unexpected number of session refresh events")
	}
	for _, expected := range want {
		if <-trace.pending != expected {
			t.Fatal("refresh trace must queue only closed outcome and status pairs in order")
		}
	}
}
