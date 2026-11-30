package enrollment

import (
	"io"
	"log"
	"net/http"
	"sync"
	"time"
)

const sessionRefreshPath = "/v1/device/session/refresh"

type sessionRefreshLog struct {
	output *log.Logger
	mu     sync.Mutex
	last   map[string]time.Time
}

// EnableSessionRefreshTrace configures a bounded outcome log before serving.
func (a *API) EnableSessionRefreshTrace(output io.Writer) {
	a.refreshLog = &sessionRefreshLog{output: log.New(output, "", 0), last: make(map[string]time.Time)}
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
	if outcome == "" {
		return
	}
	l.mu.Lock()
	last, emitted := l.last[outcome]
	if emitted && now.Sub(last) < time.Minute {
		l.mu.Unlock()
		return
	}
	l.last[outcome] = now
	l.mu.Unlock()
	l.output.Printf("session_refresh outcome=%s status=%d", outcome, status)
}
