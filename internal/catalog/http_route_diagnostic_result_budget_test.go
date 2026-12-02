package catalog

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
)

func routeResultBudgetView(t *testing.T) (contract.RetainedResultView, contract.ResultReadRequest) {
	t.Helper()
	_, r := routeResultUnitWire(t)
	v := contract.RetainedResultView{SchemaVersion: 1, Action: contract.Action, TargetDevice: r.TargetDevice, CommandID: r.CommandID,
		RouteRef: contract.RouteReference{PolicyRevision: 1, ContentHash: strings.Repeat("a", 64), OutboundTag: "direct", ProfileID: "synthetic", ProfileRevision: 1},
		State:    "completed", Observation: "retained", AcceptedAtMs: time.Now().Add(-time.Minute).UnixMilli(), RetainedUntilMs: time.Now().Add(time.Hour).UnixMilli(), Outcome: "TRUE", Checks: []contract.CheckResult{{Outcome: "TRUE", Code: "ok"}}}
	return v, r
}
func TestRouteResultHTTPBudgetIsVersionedCanonicalAndFinite(t *testing.T) {
	view, request := routeResultBudgetView(t)
	deadline := time.Now().Add(10 * time.Second)
	ctx, cancel := context.WithDeadline(t.Context(), deadline.Add(time.Second))
	defer cancel()
	w := &routeResultWriterFixture{ResponseRecorder: httptest.NewRecorder()}
	wrote := false
	if err := writeRouteResult(w, ctx, view, request, deadline, &wrote); err != nil || !wrote || w.Header().Get(contract.ResultReadBudgetHeader) != "v1:5000" {
		t.Fatal("private budget cap/version changed", err)
	}
	if len(w.Header().Values(contract.ResultReadBudgetHeader)) != 1 || !w.deadline.Equal(deadline) {
		t.Fatal("budget replaced actual authority deadline")
	}
}
func TestRouteResultHTTPBudgetUsesActualWriteDeadlineAndRejectsUnsupportedWriter(t *testing.T) {
	view, request := routeResultBudgetView(t)
	for _, mode := range []string{"expired", "unsupported"} {
		t.Run(mode, func(t *testing.T) {
			w := httptest.NewRecorder()
			deadline := time.Now().Add(time.Second)
			if mode == "expired" {
				deadline = time.Now().Add(-time.Second)
			}
			ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(2*time.Second))
			defer cancel()
			wrote := false
			if err := writeRouteResult(w, ctx, view, request, deadline, &wrote); err == nil || wrote || w.Body.Len() != 0 || w.Header().Get(contract.ResultReadBudgetHeader) != "" {
				t.Fatal("unsupported/expired release exposed budget or bytes")
			}
		})
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		deadline := time.Now().Add(time.Second)
		ctx, cancel := context.WithDeadline(r.Context(), deadline)
		defer cancel()
		wrote := false
		if err := writeRouteResult(w, ctx, view, request, deadline, &wrote); err != nil {
			t.Error("actual ResponseController unsupported", err)
		}
	}))
	defer server.Close()
	res, err := server.Client().Get(server.URL)
	if err != nil {
		t.Fatal("actual deadline wire", err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	values := res.Header.Values(contract.ResultReadBudgetHeader)
	if err != nil || res.StatusCode != 200 || len(data) == 0 || len(values) != 1 {
		t.Fatal("actual bounded response")
	}
	decimal, ok := strings.CutPrefix(values[0], contract.ResultReadBudgetPrefix)
	ms, err := strconv.ParseInt(decimal, 10, 64)
	if !ok || err != nil || ms < 1 || ms > 1000 || strconv.FormatInt(ms, 10) != decimal {
		t.Fatal("noncanonical actual budget")
	}
}
