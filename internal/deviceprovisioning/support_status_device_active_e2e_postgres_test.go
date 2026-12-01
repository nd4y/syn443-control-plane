//go:build postgres

package deviceprovisioning

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

func TestSupportStatusDeviceRuntimeActiveResultRequiresExactPolicyActivation(t *testing.T) {
	f := newStatusRuntimeDeviceFixture(t)
	phone := f.n.f.phone
	command, _, compact := f.issue(t)
	offer := f.post(t, runtimeStatusOfferPath, []byte("{}"), phone)
	var offered struct {
		Command supportstatus.Command `json:"command"`
		Permit  string                `json:"permit"`
	}
	if offer.Code != http.StatusOK || identity.Decode(offer.Body.Bytes(), &offered, true) != nil ||
		offered.Command != command || offered.Permit != compact {
		t.Fatal("restricted device did not receive the actual signed status permit", offer.Code)
	}

	policyURL := f.api.Origin + "/v1/device/policy"
	req := httptest.NewRequest(http.MethodGet, policyURL, nil)
	req.RemoteAddr = "127.0.0.1:14252"
	req.Header.Set("Authorization", "DPoP "+f.session.AccessToken)
	req.Header.Set("DPoP", signedMethod(t, phone, http.MethodGet, policyURL, f.session.AccessToken, f.session.Nonce, nil, f.n.f.now))
	publication := httptest.NewRecorder()
	f.api.ServeHTTP(publication, req)
	if publication.Code != http.StatusOK {
		t.Fatal("restricted device did not read its existing signed publication", publication.Code)
	}
	published, err := policy.VerifyBound(publication.Body.String(), f.api.Roots, command.TargetDevice, command.KeyThumbprint, f.n.f.now)
	if err != nil || published.Operation != "configure" || published.Revision < 1 {
		t.Fatal("device publication did not verify for the exact command binding")
	}

	activeResult := func() (supportstatus.Result, []byte) {
		t.Helper()
		result, err := supportstatus.DecodeResult(runtimeStatusResult(t, command, offered.Permit, f.n.f.now))
		if err != nil {
			t.Fatal("invalid synthetic capture timing")
		}
		result.Snapshot.Phase = "online"
		result.Snapshot.EngineActive = true
		result.Snapshot.PolicyRevision = published.Revision
		raw, err := json.Marshal(result)
		if err != nil {
			t.Fatal("active capture could not be encoded")
		}
		return result, raw
	}
	assertResultState := func(state string, expected int) {
		t.Helper()
		var actualState string
		var stored, accepted int
		err := fixtureOwner.QueryRow(`SELECT c.state,
		 (SELECT count(*) FROM managed_support_status_results r WHERE r.command_id=c.id),
		 (SELECT count(*) FROM catalog_audit a WHERE a.request_id=c.id AND a.action='support.status.result.accept')
		 FROM managed_support_status_commands c WHERE c.id=$1`, command.CommandID).Scan(&actualState, &stored, &accepted)
		if err != nil || actualState != state || stored != expected || accepted != expected {
			t.Fatal("active status changed the durable result or acceptance audit unexpectedly", err)
		}
	}
	_, before := activeResult()
	if reply := f.post(t, runtimeStatusResultPath, before, phone); reply.Code != http.StatusForbidden {
		t.Fatal("published policy without device activation authorized active status", reply.Code)
	}
	assertResultState("requested", 0)

	report := enrollment.ActivationReport{
		Version: 1, PolicyRevision: published.Revision, ActivationGeneration: 1,
		Outcome: "committed", ActivePolicyRevision: published.Revision,
		EnvelopeHash: identity.Hash([]byte("synthetic different policy envelope")),
	}
	postReport := func(want int) {
		t.Helper()
		raw, err := json.Marshal(report)
		if err != nil {
			t.Fatal("activation report could not be encoded")
		}
		if reply := f.post(t, "/v1/device/policy/status", raw, phone); reply.Code != want {
			t.Fatalf("device activation returned HTTP %d, wanted %d", reply.Code, want)
		}
	}
	postReport(http.StatusConflict)
	if reply := f.post(t, runtimeStatusResultPath, before, phone); reply.Code != http.StatusForbidden {
		t.Fatal("activation report for another envelope authorized active status", reply.Code)
	}
	assertResultState("requested", 0)
	report.EnvelopeHash = identity.Hash(publication.Body.Bytes())
	postReport(http.StatusNoContent)

	f.n.f.now = f.n.f.now.Add(time.Second)
	observed, after := activeResult()
	accepted := f.post(t, runtimeStatusResultPath, after, phone)
	hash, err := supportstatus.ResultHash(observed)
	var receipt supportstatus.Receipt
	if accepted.Code != http.StatusOK || err != nil || identity.Decode(accepted.Body.Bytes(), &receipt, true) != nil ||
		receipt.Validate() != nil || receipt.State != "completed" || receipt.CommandID != command.CommandID ||
		receipt.RequestHash != observed.RequestHash || receipt.ResultHash != hash {
		t.Fatal("exact DPoP activation did not authorize the fresh active capture", accepted.Code)
	}
	assertResultState("completed", 1)
}
