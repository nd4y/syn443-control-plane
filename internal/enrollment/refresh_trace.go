package enrollment

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

const sessionRefreshPath = "/v1/device/session/refresh"
const sessionRefreshQueueSize = 16

type sessionRefreshEvent struct {
	outcome string
	status  int
}

type sessionRefreshLog struct {
	pending chan sessionRefreshEvent
	mu      sync.Mutex
	last    map[string]time.Time
}

func newSessionRefreshLog() *sessionRefreshLog {
	return &sessionRefreshLog{
		pending: make(chan sessionRefreshEvent, sessionRefreshQueueSize),
		last:    make(map[string]time.Time),
	}
}

// EnableSessionRefreshTrace starts one output worker before serving. Request
// handlers may drop samples and never wait for output or worker shutdown.
func (a *API) EnableSessionRefreshTrace(ctx context.Context, output io.Writer) {
	if a.refreshLog != nil {
		return
	}
	trace := newSessionRefreshLog()
	a.refreshLog = trace
	go trace.write(ctx, output)
}

func (l *sessionRefreshLog) write(ctx context.Context, output io.Writer) {
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case event := <-l.pending:
			_, _ = fmt.Fprintf(output, "session_refresh outcome=%s status=%d\n", event.outcome, event.status)
		}
	}
}

type refreshResponse struct {
	http.ResponseWriter
	status int
	code   string
}

func (w *refreshResponse) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *refreshResponse) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(body)
}

func refreshOutcome(status int, code string) string {
	switch status {
	case http.StatusOK:
		return "accepted"
	case http.StatusUnauthorized:
		switch code {
		case "identity_invalid", "use_dpop_nonce", "proof_replayed", "session_reuse":
			return code
		}
	case http.StatusForbidden:
		if code == "access_denied" {
			return code
		}
	case http.StatusConflict:
		if code == "idempotency_conflict" {
			return code
		}
	case http.StatusTooManyRequests:
		return "rate_limited"
	case http.StatusServiceUnavailable:
		if code == "" {
			return "capacity_unavailable"
		}
		if code == "temporarily_unavailable" {
			return code
		}
	}
	return ""
}

func (l *sessionRefreshLog) record(status int, code string, now time.Time) {
	outcome := refreshOutcome(status, code)
	if outcome == "" || !l.mu.TryLock() {
		return
	}
	defer l.mu.Unlock()
	last, emitted := l.last[outcome]
	if emitted && now.Sub(last) < time.Minute {
		return
	}
	select {
	case l.pending <- sessionRefreshEvent{outcome: outcome, status: status}:
		l.last[outcome] = now
	default:
	}
}
