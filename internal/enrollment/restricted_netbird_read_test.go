package enrollment

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/policy"
)

func TestRestrictedNetBirdReadRequiresIndependentOptIn(t *testing.T) {
	legacy := []string{"netbird.direct", "netbird.vless", "overlay.credentials.v1", policy.CellularDetectionCapability}
	plan := append(append([]string(nil), legacy...), policy.NetBirdRestricted)
	request := func() *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/device/policy", nil)
		r.Header.Set(acceptCellularDetection, "1")
		return r
	}
	if !acceptsPolicyRepresentation(request(), legacy) || acceptsPolicyRepresentation(request(), plan) {
		t.Fatal("legacy reader admitted a new plan")
	}
	r := request()
	r.Header.Set(acceptRestrictedNetBird, "1")
	if !acceptsPolicyRepresentation(r, plan) {
		t.Fatal("both features were accepted")
	}
	r.Header.Del(acceptCellularDetection)
	if acceptsPolicyRepresentation(r, plan) {
		t.Fatal("missing cellular opt-in")
	}
	for _, values := range [][]string{{""}, {"0"}, {"1,1"}, {"1", "1"}, {" 1"}, {"1 "}} {
		r = request()
		for _, v := range values {
			r.Header.Add(acceptRestrictedNetBird, v)
		}
		if acceptsPolicyRepresentation(r, plan) {
			t.Fatal("accepted a malformed or duplicate opt-in")
		}
	}
}
