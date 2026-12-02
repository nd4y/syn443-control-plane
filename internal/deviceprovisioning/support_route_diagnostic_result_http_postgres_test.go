//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
)

type routeResultHTTPFixture struct {
	*routeResultFixture
	controlAPI *catalog.API
	server     *httptest.Server
}

func routeResultHTTPServer(t *testing.T, f *routeResultFixture, enabled bool, wrap func(http.Handler) http.Handler) *routeResultHTTPFixture {
	t.Helper()
	a, err := catalog.NewAPI(f.routeControlFixture.api.Store, f.v, f.control.Origin, f.control.AssuranceACR, false)
	if err != nil {
		t.Fatal(err)
	}
	a.Clock = func() time.Time { return f.readNow }
	if enabled {
		if err = a.InstallRouteDiagnosticResult(t.Context(), f.reader); err != nil {
			t.Fatal("explicit private HTTP opt-in", err)
		}
	}
	var h http.Handler = a
	if wrap != nil {
		h = wrap(h)
	}
	server := httptest.NewServer(h)
	server.Client().Timeout = 4 * time.Second
	t.Cleanup(server.Close)
	return &routeResultHTTPFixture{f, a, server}
}
func (f *routeResultHTTPFixture) input(t *testing.T, label string) ([]byte, string) {
	t.Helper()
	raw := f.routeResultFixture.input(t, label).Body
	return raw, signed(t, f.key, f.control.Origin+contract.ResultReadPath, token, "", raw, f.readNow)
}
func (f *routeResultHTTPFixture) call(t *testing.T, method, path string, raw []byte, proof string, alter func(*http.Request)) (int, []byte, http.Header) {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), method, f.server.URL+path, bytes.NewReader(raw))
	if err != nil {
		t.Fatal("synthetic HTTP request")
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "DPoP "+token)
	r.Header.Set("DPoP", proof)
	if alter != nil {
		alter(r)
	}
	reply, err := f.server.Client().Do(r)
	if err != nil {
		t.Fatal("isolated result transport", err)
	}
	defer reply.Body.Close()
	body, err := io.ReadAll(io.LimitReader(reply.Body, 4097))
	if err != nil || len(body) > 4096 {
		t.Fatal("bounded result reply", err)
	}
	if reply.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("cacheable retained response")
	}
	return reply.StatusCode, body, reply.Header
}
func routeResultHTTPCode(t *testing.T, raw []byte) string {
	t.Helper()
	var value map[string]string
	if json.Unmarshal(raw, &value) != nil || len(value) != 1 {
		t.Fatal("closed failure")
	}
	return value["code"]
}

func TestRouteResultHTTPJoinsActualProducersWithExactPrivateProof(t *testing.T) {
	base := newRouteResultFixture(t)
	disabled := routeResultHTTPServer(t, base, false, nil)
	raw, proof := disabled.input(t, "first HTTP")
	if status, _, _ := disabled.call(t, "POST", contract.ResultReadPath, raw, proof, nil); status != 404 || base.audits(t) != 0 {
		t.Fatal("default enabled", status)
	}
	f := routeResultHTTPServer(t, base, true, nil)
	status, body, headers := f.call(t, "POST", contract.ResultReadPath, raw, proof, nil)
	var view contract.RetainedResultView
	var fields map[string]json.RawMessage
	canonical, ce := policy.Canonical(body)
	if status != 200 || ce != nil || !bytes.Equal(body, canonical) || json.Unmarshal(body, &view) != nil || view.Validate() != nil || json.Unmarshal(body, &fields) != nil || len(fields) != 11 ||
		view.CommandID != f.command.CommandID || view.AcceptedAtMs != f.accepted || view.RetainedUntilMs != f.retained || headers.Get("Content-Type") != "application/json" || f.audits(t) != 1 {
		t.Fatal("real retained response", status)
	}
	var consumed int
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_proofs WHERE actor=$1`, f.readerActor).Scan(&consumed); err != nil || consumed != 1 {
		t.Fatal("one proof consumer", err)
	}
	if status, body, _ = f.call(t, "POST", contract.ResultReadPath, raw, proof, nil); status != 403 || routeResultHTTPCode(t, body) != "catalog_denied" || f.audits(t) != 1 {
		t.Fatal("proof replay", status)
	}
	raw, _ = f.input(t, "foreign URI")
	wrong := signed(t, f.key, f.control.Origin+"/v1/control/action", token, "", raw, f.readNow)
	if status, _, _ = f.call(t, "POST", contract.ResultReadPath, raw, wrong, nil); status != 401 {
		t.Fatal("generic action proof adopted", status)
	}
	raw, proof = f.input(t, "changed body")
	raw = bytes.Replace(raw, []byte(f.command.CommandID), []byte(identity.Hash([]byte("different command"))), 1)
	if status, _, _ = f.call(t, "POST", contract.ResultReadPath, raw, proof, nil); status != 401 || f.audits(t) != 1 {
		t.Fatal("body proof mismatch", status)
	}
	raw, _ = f.input(t, "no generic fallback")
	genericProof := signed(t, f.key, f.control.Origin+"/v1/control/action", token, "", raw, f.readNow)
	if status, _, _ = f.call(t, "POST", "/v1/control/action", raw, genericProof, nil); status != 400 || f.audits(t) != 1 {
		t.Fatal("generic action adopted new private operation", status)
	}
	f.unchanged(t)
}
func TestRouteResultHTTPRejectsSelectorsHeadersMethodsAndOversize(t *testing.T) {
	f := routeResultHTTPServer(t, newRouteResultFixture(t), true, nil)
	raw, proof := f.input(t, "invalid HTTP")
	for _, method := range []string{"GET", "HEAD", "PUT", "DELETE"} {
		status, _, _ := f.call(t, method, contract.ResultReadPath, raw, proof, nil)
		if status != 404 {
			t.Fatal("private method visibility", status)
		}
	}
	for _, path := range []string{contract.ResultReadPath + "?extra=1", contract.ResultReadPath + "?", contract.ResultReadPath + "/", strings.Replace(contract.ResultReadPath, "result", "%72esult", 1)} {
		status, _, _ := f.call(t, "POST", path, raw, proof, nil)
		if status != 404 {
			t.Fatal("private path variant", status)
		}
	}
	for _, header := range []string{"Origin", "Range", "Content-Encoding", "Content-Type"} {
		status, _, _ := f.call(t, "POST", contract.ResultReadPath, raw, proof, func(r *http.Request) { r.Header.Set(header, "synthetic-invalid") })
		if status != 400 {
			t.Fatal("unsupported header", status)
		}
	}
	for _, header := range []string{"Authorization", "DPoP"} {
		status, _, _ := f.call(t, "POST", contract.ResultReadPath, raw, proof, func(r *http.Request) { r.Header.Add(header, "synthetic-duplicate") })
		if status != 401 {
			t.Fatal("ambiguous authentication", status)
		}
	}
	status, _, _ := f.call(t, "POST", contract.ResultReadPath, bytes.Repeat([]byte{' '}, 4097), proof, nil)
	if status != 413 {
		t.Fatal("unbounded body", status)
	}
	for _, bad := range [][]byte{append(bytes.Clone(raw), ' '), bytes.Replace(raw, []byte(`"payload":{`), []byte(`"payload":{"url":"https://example.invalid",`), 1), bytes.Replace(raw, []byte(contract.ReadResultGrant), []byte(contract.RequestGrant), 1)} {
		status, _, _ = f.call(t, "POST", contract.ResultReadPath, bad, proof, nil)
		if status != 400 {
			t.Fatal("selector or noncanonical body", status)
		}
	}
	if f.audits(t) != 0 {
		t.Fatal("malformed transport reached audit")
	}
	for _, mode := range []string{"unknown-command", "other-device"} {
		body, _ := f.input(t, mode)
		if mode == "unknown-command" {
			body = bytes.Replace(body, []byte(f.command.CommandID), []byte(identity.Hash([]byte(mode))), 1)
		} else {
			body = bytes.Replace(body, []byte(f.command.TargetDevice), []byte("other-synthetic-device"), 1)
		}
		signedBody := signed(t, f.key, f.control.Origin+contract.ResultReadPath, token, "", body, f.readNow)
		status, reply, _ := f.call(t, "POST", contract.ResultReadPath, body, signedBody, nil)
		if status != 403 || routeResultHTTPCode(t, reply) != "catalog_denied" {
			t.Fatal("existence/target oracle", status)
		}
	}
	f.unchanged(t)
}
func TestRouteResultHTTPSeparatesAuthenticationMFAAndCurrentGrant(t *testing.T) {
	for _, mode := range []string{"scope", "proof", "mfa", "grant", "expired", "original-regrant", "epoch-unavailable"} {
		t.Run(mode, func(t *testing.T) {
			f := routeResultHTTPServer(t, newRouteResultFixture(t), true, nil)
			raw, proof := f.input(t, mode)
			want, code := 403, "catalog_denied"
			switch mode {
			case "scope":
				f.v.p.Scope = "syn443.other"
				want = 401
				code = "route_result_authentication_required"
			case "proof":
				proof = strings.Repeat("x", 24)
				want = 401
				code = "route_result_authentication_required"
			case "mfa":
				f.v.p.AuthTime = f.readNow.Add(-10 * time.Minute).Unix()
				code = "catalog_reauthentication_required"
			case "grant":
				if _, err := fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1 AND action='support.route-diagnostic.result.read'`, f.readerActor); err != nil {
					t.Fatal(err)
				}
			case "expired":
				if _, err := fixtureOwner.Exec(`UPDATE catalog_acl SET expires=$2 WHERE actor=$1 AND action='support.route-diagnostic.result.read'`, f.readerActor, f.readNow.Unix()); err != nil {
					t.Fatal(err)
				}
			case "original-regrant":
				if _, err := fixtureOwner.Exec(`UPDATE catalog_acl SET expires=expires+1 WHERE action='support.route-diagnostic.request'`); err != nil {
					t.Fatal(err)
				}
			case "epoch-unavailable":
				f.reader.head = func(context.Context) (int64, error) { return 0, enrollment.ErrUnavailable }
				want = 503
				code = "catalog_unavailable"
			}
			status, body, _ := f.call(t, "POST", contract.ResultReadPath, raw, proof, nil)
			if status != want || routeResultHTTPCode(t, body) != code || f.audits(t) != 0 {
				t.Fatal("closed auth disposition", status)
			}
			f.unchanged(t)
		})
	}
}
func TestRouteResultHTTPWithholdsLateCommitAndAuditFailure(t *testing.T) {
	t.Run("audit-rollback", func(t *testing.T) {
		f := routeResultHTTPServer(t, newRouteResultFixture(t), true, nil)
		if _, err := fixtureOwner.Exec(`CREATE FUNCTION route_result_http_audit_failure() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN IF NEW.action='support.route-diagnostic.result.read' THEN RAISE EXCEPTION 'synthetic audit failure';END IF;RETURN NEW;END$$;CREATE TRIGGER route_result_http_audit_failure BEFORE INSERT ON catalog_audit FOR EACH ROW EXECUTE FUNCTION route_result_http_audit_failure()`); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			fixtureOwner.Exec(`DROP TRIGGER IF EXISTS route_result_http_audit_failure ON catalog_audit;DROP FUNCTION IF EXISTS route_result_http_audit_failure()`)
		})
		raw, proof := f.input(t, "HTTP audit rollback")
		status, _, _ := f.call(t, "POST", contract.ResultReadPath, raw, proof, nil)
		if status != 503 || f.audits(t) != 0 {
			t.Fatal("failed audit exposed result", status)
		}
		var n int
		if err := fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_proofs WHERE actor=$1`, f.readerActor).Scan(&n); err != nil || n != 0 {
			t.Fatal("proof not rolled back", err)
		}
		if _, err := fixtureOwner.Exec(`DROP TRIGGER route_result_http_audit_failure ON catalog_audit`); err != nil {
			t.Fatal(err)
		}
		if status, _, _ = f.call(t, "POST", contract.ResultReadPath, raw, proof, nil); status != 200 || f.audits(t) != 1 {
			t.Fatal("exact rollback retry", status)
		}
		f.unchanged(t)
	})
	for _, mode := range []string{"epoch", "reader-regrant", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			f := routeResultHTTPServer(t, newRouteResultFixture(t), true, nil)
			if mode == "deadline" {
				f.readNow = time.Unix(f.readNow.Unix()+1, 0)
				f.fresh()
				if _, err := fixtureOwner.Exec(`UPDATE catalog_acl SET expires=$2 WHERE actor=$1 AND action='support.route-diagnostic.result.read'`, f.readerActor, f.readNow.Unix()+1); err != nil {
					t.Fatal(err)
				}
			}
			var changed atomic.Bool
			f.reader.head = func(ctx context.Context) (int64, error) {
				var n int
				if err := fixtureOwner.QueryRowContext(ctx, `SELECT count(*) FROM catalog_audit WHERE action='support.route-diagnostic.result.read'`).Scan(&n); err != nil {
					return 0, err
				}
				if n == 1 && changed.CompareAndSwap(false, true) {
					if mode == "epoch" {
						f.owner.base.head.Add(1)
					} else if mode == "deadline" {
						if _, err := fixtureOwner.ExecContext(ctx, `SELECT pg_sleep(1.2)`); err != nil {
							return 0, err
						}
					} else {
						if _, err := fixtureOwner.ExecContext(ctx, `UPDATE catalog_acl SET expires=expires+1 WHERE actor=$1 AND action='support.route-diagnostic.result.read'`, f.readerActor); err != nil {
							return 0, err
						}
					}
				}
				return f.owner.base.head.Load(), nil
			}
			raw, proof := f.input(t, "HTTP late "+mode)
			status, body, _ := f.call(t, "POST", contract.ResultReadPath, raw, proof, nil)
			if status != 503 || routeResultHTTPCode(t, body) != "catalog_unavailable" || !changed.Load() || f.audits(t) != 1 {
				t.Fatal("late committed attempt exposed result", status)
			}
			f.unchanged(t)
		})
	}
}
func TestRouteResultHTTPFencesRequestBodyTimeAndClockFloor(t *testing.T) {
	t.Run("floor", func(t *testing.T) {
		f := routeResultHTTPServer(t, newRouteResultFixture(t), true, nil)
		if _, err := fixtureOwner.Exec(`UPDATE catalog_clock SET second=$1 WHERE id=true`, f.readNow.Unix()+1); err != nil {
			t.Fatal(err)
		}
		raw, proof := f.input(t, "future floor")
		status, _, _ := f.call(t, "POST", contract.ResultReadPath, raw, proof, nil)
		if status != 403 || f.audits(t) != 0 {
			t.Fatal("future clock adopted", status)
		}
	})
	t.Run("body-expiry", func(t *testing.T) {
		f := routeResultHTTPServer(t, newRouteResultFixture(t), true, nil)
		f.readNow = time.Unix(f.readNow.Unix()+1, 0)
		f.fresh()
		f.v.p.AuthTime = f.readNow.Unix() - 599
		entered := make(chan struct{})
		var clockCalls atomic.Int32
		f.controlAPI.Clock = func() time.Time {
			if clockCalls.Add(1) == 2 {
				close(entered)
			}
			return f.readNow
		}
		raw, proof := f.input(t, "delayed body")
		pr, pw := io.Pipe()
		defer pr.Close()
		defer pw.Close()
		req, err := http.NewRequestWithContext(t.Context(), "POST", f.server.URL+contract.ResultReadPath, pr)
		if err != nil {
			t.Fatal(err)
		}
		req.ContentLength = int64(len(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "DPoP "+token)
		req.Header.Set("DPoP", proof)
		type outcome struct {
			status int
			err    error
		}
		done := make(chan outcome, 1)
		go func() {
			reply, err := f.server.Client().Do(req)
			if err != nil {
				done <- outcome{err: err}
				return
			}
			defer reply.Body.Close()
			_, err = io.Copy(io.Discard, reply.Body)
			done <- outcome{reply.StatusCode, err}
		}()
		if _, err = pw.Write(raw[:len(raw)/2]); err != nil {
			t.Fatal(err)
		}
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("body checkpoint not reached")
		}
		if _, err = fixtureOwner.ExecContext(t.Context(), `SELECT pg_sleep(1.2)`); err != nil {
			t.Fatal(err)
		}
		if _, err = pw.Write(raw[len(raw)/2:]); err != nil {
			t.Fatal(err)
		}
		pw.Close()
		select {
		case result := <-done:
			if result.err != nil || result.status != 403 || f.audits(t) != 0 {
				t.Fatal("body wait renewed MFA", result.status, result.err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("body fixture did not stop")
		}
	})
}

type routeResultHTTPWriteFence struct {
	http.ResponseWriter
	before func() error
}

func (w *routeResultHTTPWriteFence) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *routeResultHTTPWriteFence) SetWriteDeadline(at time.Time) error {
	if err := w.before(); err != nil {
		return err
	}
	return http.NewResponseController(w.ResponseWriter).SetWriteDeadline(at)
}
func TestRouteResultHTTPAuditsBeforeReleaseUnderFinalGrantLocks(t *testing.T) {
	base := newRouteResultFixture(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var stop sync.Once
	unblock := func() { stop.Do(func() { close(release) }) }
	defer unblock()
	f := routeResultHTTPServer(t, base, true, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(&routeResultHTTPWriteFence{w, func() error {
				var n int
				if err := fixtureOwner.QueryRowContext(r.Context(), `SELECT count(*) FROM catalog_audit WHERE action='support.route-diagnostic.result.read'`).Scan(&n); err != nil || n != 1 {
					return errors.New("audit not durable")
				}
				close(entered)
				select {
				case <-release:
					return nil
				case <-r.Context().Done():
					return r.Context().Err()
				}
			}}, r)
		})
	})
	raw, proof := f.input(t, "locked HTTP release")
	done := make(chan int, 1)
	go func() {
		req, _ := http.NewRequestWithContext(t.Context(), "POST", f.server.URL+contract.ResultReadPath, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "DPoP "+token)
		req.Header.Set("DPoP", proof)
		reply, err := f.server.Client().Do(req)
		if err != nil {
			done <- 0
			return
		}
		defer reply.Body.Close()
		io.Copy(io.Discard, reply.Body)
		done <- reply.StatusCode
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("audited release not reached")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	conn, err := fixtureOwner.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var pid int
	if err = conn.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	revoked := make(chan error, 1)
	go func() {
		_, err := conn.ExecContext(ctx, `DELETE FROM catalog_acl WHERE actor=$1 AND action='support.route-diagnostic.result.read'`, f.readerActor)
		revoked <- err
	}()
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	blocked := false
	for !blocked {
		select {
		case <-timer.C:
			t.Fatal("final authority was not held through serialization")
		case <-ticker.C:
			if err = fixtureOwner.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1 AND wait_event_type='Lock')`, pid).Scan(&blocked); err != nil {
				t.Fatal(err)
			}
		}
	}
	unblock()
	select {
	case status := <-done:
		if status != 200 {
			t.Fatal("bounded release", status)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("HTTP release did not finish")
	}
	if err = <-revoked; err != nil {
		t.Fatal(err)
	}
	// Subsequent read is denied before its release callback can run.
	raw, proof = f.input(t, "after revoke")
	status, _, _ := f.call(t, "POST", contract.ResultReadPath, raw, proof, nil)
	if status != 403 || f.audits(t) != 1 {
		t.Fatal("withdrawn read released", status)
	}
	f.unchanged(t)
}
