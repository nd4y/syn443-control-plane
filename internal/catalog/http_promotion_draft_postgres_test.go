//go:build postgres

package catalog

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSQLPromotionDraftCreateHttpRetainsExactGuardProofAndReplayBoundary(t *testing.T) {
	f := adminHTTPFixture(t)
	action := promotionDraftContractAction(t)
	raw, _ := json.Marshal(action)
	calls := 0
	f.API.Configurations = func(ctx context.Context, token, proof string, actual []byte, now time.Time) (any, error) {
		calls++
		if !bytes.Equal(actual, raw) || token != adminToken || proof == "" || now != f.Now || ctx.Err() != nil {
			t.Fatal("exact guarded body or authenticated route changed")
		}
		return map[string]any{"version": 1}, nil
	}
	proof := f.proof(t, raw)
	w := httptest.NewRecorder()
	f.API.ServeHTTP(w, f.request(raw, proof))
	if w.Code != 200 || calls != 1 {
		t.Fatal("guarded draft did not reach existing configuration service", w.Code)
	}
	w = httptest.NewRecorder()
	f.API.ServeHTTP(w, f.request(raw, proof))
	if w.Code != 403 || calls != 1 {
		t.Fatal("same proof replay admitted")
	}
	bad := promotionDraftContractAction(t)
	bad["payload"].(map[string]any)["promotion"].(map[string]any)["field"] = "/graph"
	badRaw, _ := json.Marshal(bad)
	w = httptest.NewRecorder()
	f.API.ServeHTTP(w, f.request(badRaw, f.proof(t, badRaw)))
	if w.Code == 200 || calls != 1 {
		t.Fatal("expanded copy scope reached configuration service")
	}
}
