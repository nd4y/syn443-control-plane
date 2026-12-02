package catalog

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
)

type routeResultEndpointFixture struct {
	checks      int
	origin, acr string
	failure     error
}

func (f *routeResultEndpointFixture) CheckRouteDiagnosticResultTransport(_ context.Context, origin, acr string) error {
	f.checks++
	f.origin = origin
	f.acr = acr
	return f.failure
}
func (*routeResultEndpointFixture) DeliverRouteDiagnosticResult(context.Context, string, string, []byte, time.Time, RouteDiagnosticResultRelease) error {
	return ErrUnavailable
}
func newRouteResultUnitAPI(t *testing.T) *API {
	t.Helper()
	a, err := NewAPI(&Store{}, rejectVerifier{}, "https://control.example.invalid", "synthetic-mfa", false)
	if err != nil {
		t.Fatal(err)
	}
	return a
}
func TestRouteResultHTTPOptInIsFixedAndHiddenByDefault(t *testing.T) {
	a := newRouteResultUnitAPI(t)
	for _, method := range []string{http.MethodPost, http.MethodGet, http.MethodHead} {
		w := httptest.NewRecorder()
		a.ServeHTTP(w, httptest.NewRequest(method, a.Origin+contract.ResultReadPath, nil))
		if w.Code != 404 || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("default route is not hidden")
		}
	}
	f := &routeResultEndpointFixture{}
	if a.InstallRouteDiagnosticResult(t.Context(), f) == nil {
		t.Fatal("installed after route started")
	}
	a = newRouteResultUnitAPI(t)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, httptest.NewRequest(http.MethodGet, a.Origin+"/ordinary-hidden-path", nil))
	if a.InstallRouteDiagnosticResult(t.Context(), f) == nil {
		t.Fatal("installed after another private route started")
	}
	a = newRouteResultUnitAPI(t)
	if a.InstallRouteDiagnosticResult(t.Context(), nil) == nil {
		t.Fatal("nil opt-in")
	}
	f.failure = ErrDenied
	if a.InstallRouteDiagnosticResult(t.Context(), f) == nil {
		t.Fatal("failed preflight installed")
	}
	f.failure = nil
	if err := a.InstallRouteDiagnosticResult(t.Context(), f); err != nil || f.origin != a.Origin || f.acr != a.AssuranceACR {
		t.Fatal("pinned install", err)
	}
	if a.InstallRouteDiagnosticResult(t.Context(), f) == nil {
		t.Fatal("duplicate install")
	}
	for _, suffix := range []string{"?extra=1", "?", "#fragment"} {
		w := httptest.NewRecorder()
		a.ServeHTTP(w, httptest.NewRequest(http.MethodPost, a.Origin+contract.ResultReadPath+suffix, nil))
		if w.Code != 404 {
			t.Fatal("URL variant", w.Code)
		}
	}
	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete, http.MethodHead} {
		w := httptest.NewRecorder()
		a.ServeHTTP(w, httptest.NewRequest(method, a.Origin+contract.ResultReadPath, nil))
		if w.Code != 404 {
			t.Fatal("method variant", w.Code)
		}
	}
}
func routeResultUnitWire(t *testing.T) ([]byte, contract.ResultReadRequest) {
	t.Helper()
	v := contract.ResultReadRequest{SchemaVersion: 1, Action: contract.Action, TargetDevice: "synthetic-device", CommandID: identity.Hash([]byte("synthetic-command"))}
	payload, _ := json.Marshal(v)
	raw, _ := json.Marshal(Action{Version: 1, Action: contract.ReadResultGrant, RequestID: identity.Hash([]byte("synthetic-read")), Payload: payload})
	raw, err := policy.Canonical(raw)
	if err != nil {
		t.Fatal(err)
	}
	return raw, v
}
func TestRouteResultHTTPClosedEnvelopeAndPurposeDoNotReachGenericDispatch(t *testing.T) {
	raw, want := routeResultUnitWire(t)
	got, err := decodeRouteResultEnvelope(raw)
	if err != nil || got != want {
		t.Fatal("closed canonical input", err)
	}
	for _, bad := range [][]byte{append(bytes.Clone(raw), ' '), []byte("null"), append(bytes.Clone(raw), []byte("{}")...), bytes.Repeat([]byte{' '}, 4097),
		bytes.Replace(raw, []byte(contract.ReadResultGrant), []byte(contract.RequestGrant), 1), bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":2`), 1),
		bytes.Replace(raw, []byte(`"payload":{`), []byte(`"payload":{"url":"https://example.invalid",`), 1),
		bytes.Replace(raw, []byte(`"payload":{`), []byte(`"payload":{"atMs":1,`), 1),
		bytes.Replace(raw, []byte(`"payload":{`), []byte(`"payload":{"targetDevice":"other-device",`), 1)} {
		if _, err := decodeRouteResultEnvelope(bad); err == nil {
			t.Fatal("foreign/noncanonical selector accepted")
		}
	}
}

type routeResultWriterFixture struct {
	*httptest.ResponseRecorder
	deadline time.Time
	fail     bool
}

func (w *routeResultWriterFixture) SetWriteDeadline(v time.Time) error {
	w.deadline = v
	if w.fail {
		return errors.New("synthetic deadline failure")
	}
	return nil
}
func TestRouteResultHTTPReleaseRequiresExactViewAndUnexpiredDeadline(t *testing.T) {
	_, request := routeResultUnitWire(t)
	view := contract.RetainedResultView{SchemaVersion: 1, Action: contract.Action, TargetDevice: request.TargetDevice, CommandID: request.CommandID,
		RouteRef: contract.RouteReference{PolicyRevision: 1, ContentHash: strings.Repeat("a", 64), OutboundTag: "direct", ProfileID: "synthetic", ProfileRevision: 1},
		State:    "completed", Observation: "retained", AcceptedAtMs: 1000, RetainedUntilMs: 1000000, Outcome: "TRUE", Checks: []contract.CheckResult{{Outcome: "TRUE", Code: "ok"}}}
	for _, mode := range []string{"ok", "expired", "no-deadline", "cancelled", "wrong-command", "wrong-device", "live", "private-code", "writer-failure", "unsupported-writer", "duplicate"} {
		t.Run(mode, func(t *testing.T) {
			v := view
			v.Checks = append([]contract.CheckResult(nil), view.Checks...)
			deadline := time.Now().Add(time.Second)
			ctx, cancel := context.WithDeadline(t.Context(), deadline)
			defer cancel()
			w := &routeResultWriterFixture{ResponseRecorder: httptest.NewRecorder()}
			wrote := false
			switch mode {
			case "expired":
				deadline = time.Now().Add(-time.Second)
			case "no-deadline":
				ctx = context.Background()
			case "cancelled":
				cancel()
			case "wrong-command":
				v.CommandID = identity.Hash([]byte("other"))
			case "wrong-device":
				v.TargetDevice = "other-device"
			case "live":
				v.Observation = "live"
			case "private-code":
				v.Checks[0].Code = "private_address"
			case "writer-failure":
				w.fail = true
			case "duplicate":
				wrote = true
			}
			var output http.ResponseWriter = w
			if mode == "unsupported-writer" {
				output = w.ResponseRecorder
			}
			err := writeRouteResult(output, ctx, v, request, deadline, &wrote)
			if mode != "ok" {
				if err == nil || w.Body.Len() != 0 {
					t.Fatal("unbounded release")
				}
				return
			}
			var fields map[string]json.RawMessage
			if err != nil || !wrote || !w.deadline.Equal(deadline) || json.Unmarshal(w.Body.Bytes(), &fields) != nil || len(fields) != 11 || !w.Flushed {
				t.Fatal("bounded exact release", err)
			}
		})
	}
}
