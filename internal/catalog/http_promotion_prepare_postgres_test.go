//go:build postgres

package catalog

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestSQLPromotionPrepareHttpRetainsExactProofReplayAndFreshReadRouting(t *testing.T) {
	f := adminHTTPFixture(t)
	calls := 0
	f.API.Configurations = func(ctx context.Context, token, proof string, raw []byte, now time.Time) (any, error) {
		calls++
		var envelope Action
		if identity.DecodeConfiguration(raw, &envelope) != nil || envelope.Action != "configuration.promotion.prepare" || envelope.Version != 1 || token != adminToken || proof == "" || now != f.Now || ctx.Err() != nil {
			t.Fatal("existing control proof/route changed")
		}
		return map[string]any{"version": 1}, nil
	}
	raw, _ := json.Marshal(promotionContractAction(t))
	proof := f.proof(t, raw)
	w := httptest.NewRecorder()
	f.API.ServeHTTP(w, f.request(raw, proof))
	if w.Code != 200 || calls != 1 {
		t.Fatal("bounded preparation did not reach configuration service", w.Code)
	}
	w = httptest.NewRecorder()
	f.API.ServeHTTP(w, f.request(raw, proof))
	if w.Code != 403 || calls != 1 {
		t.Fatal("same DPoP proof replay admitted")
	}
	w = httptest.NewRecorder()
	f.API.ServeHTTP(w, f.request(raw, f.proof(t, raw)))
	if w.Code != 200 || calls != 2 {
		t.Fatal("fresh advisory read incorrectly required a write receipt", w.Code)
	}
	bad := promotionContractAction(t)
	bad["payload"].(map[string]any)["field"] = "/graph"
	raw, _ = json.Marshal(bad)
	w = httptest.NewRecorder()
	f.API.ServeHTTP(w, f.request(raw, f.proof(t, raw)))
	if w.Code == 200 || calls != 2 {
		t.Fatal("foreign field reached preparation service")
	}
}
