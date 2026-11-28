//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
)

func TestConfigurationHTTPDNSConflictPreservesExistingReceipts(t *testing.T) {
	n, control, proposal, publisher := layerPublisherFixture(t)
	ctx := context.Background()
	api, err := catalog.NewAPI(n.api, n.f.v, control.Origin, control.AssuranceACR, false)
	if err != nil {
		t.Fatal(err)
	}
	api.Clock = func() time.Time { return n.f.now }
	api.Configurations = control.ControlAction
	rules := []configuration.DNSRule{
		{ID: "primary", HostMatch: configuration.HostMatch{DomainSuffixes: []string{"a.example.invalid", "b.example.invalid"}},
			QueryTypes: []string{"A", "AAAA"}, Server: "system"},
		{ID: "duplicate", HostMatch: configuration.HostMatch{DomainSuffixes: []string{"b.example.invalid", "a.example.invalid"}},
			QueryTypes: []string{"AAAA", "A"}, Server: "secure"},
	}
	setDNS := func(secondTypes []string) {
		t.Helper()
		for _, layer := range proposal.Bundles[0].Layers {
			for index, change := range layer.Changes {
				if change.Path != "/network" {
					continue
				}
				settings, err := configuration.DecodeNetworkSettings(change.Value)
				if err != nil {
					t.Fatal("fixture network settings", err)
				}
				settings.DNSServers = map[string]configuration.DNSServer{
					"secure": {Transport: "tls", Address: "192.0.2.53", Port: 853, ServerName: "dns.example.invalid"},
				}
				settings.DNSRules = append([]configuration.DNSRule(nil), rules...)
				settings.DNSRules[1].QueryTypes = secondTypes
				raw, err := json.Marshal(settings)
				if err != nil {
					t.Fatal("encode fixture network settings", err)
				}
				layer.Changes[index].Value = raw
				return
			}
		}
		t.Fatal("missing fixture network layer")
	}
	setDNS(rules[1].QueryTypes)
	send := func(raw []byte, token, proof string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, control.Origin+"/v1/control/action", bytes.NewReader(raw))
		request.RemoteAddr = "127.0.0.1:8000"
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "DPoP "+token)
		request.Header.Set("DPoP", proof)
		w := httptest.NewRecorder()
		api.ServeHTTP(w, request)
		return w
	}
	const action = "configuration.preview.request"
	op := identity.Hash([]byte("legacy-DNS-preview"))
	raw, token, proof := configurationCall(t, n, control, action, op, configurationPreviewInput{proposal})
	if got := send(raw, token, proof); got.Code != http.StatusBadRequest {
		t.Fatal("new contradictory scope was not rejected", got.Code)
	}
	var requests, operations int
	if err = fixtureOwner.QueryRow(`SELECT (SELECT count(*) FROM managed_configuration_requests),
		(SELECT count(*) FROM managed_configuration_operations)`).Scan(&requests, &operations); err != nil || requests != 0 || operations != 0 {
		t.Fatal("rejected admission wrote a durable effect", err)
	}
	draft := ConfigurationDraft{ID: proposal.DraftID, Proposal: proposal}
	draftRaw, draftToken, draftProof := configurationCall(t, n, control, "configuration.layers.draft.put",
		identity.Hash([]byte("repairable-DNS-draft")), map[string]any{"draft": draft})
	var saved ConfigurationDraft
	savedReply := send(draftRaw, draftToken, draftProof)
	if savedReply.Code != http.StatusOK || json.Unmarshal(savedReply.Body.Bytes(), &saved) != nil || saved.Revision != 1 {
		t.Fatal("conflicting DNS draft could not be saved for repair", savedReply.Code)
	}

	// Seed the exact signed receipt through the former admission contract.
	// The newly deployed worker exercises its actual independent validation.
	raw, token, proof = configurationCall(t, n, control, action, op, configurationPreviewInput{proposal})
	receipt := invitation.Receipt{Token: token, Proof: proof, URI: control.Origin + "/v1/control/action",
		Body: raw, AcceptedAt: n.f.now.Unix()}
	actor, original, until, err := verifyConfigurationReceipt(ctx, control.Verifier, receipt, control.Origin, control.AssuranceACR, n.f.now)
	if err != nil || actor != n.actor.ID {
		t.Fatal("seed legacy caller proof", err)
	}
	legacy, err := control.queue(ctx, actor, proposal.TargetKind, proposal.TargetID, original, receipt, until, n.f.now, nil)
	if err != nil || legacy.State != "queued" {
		t.Fatal("seed legacy queued receipt", err)
	}
	freshAuth := n.f.v.p.AuthTime
	n.f.v.p.AuthTime = n.f.now.Add(-time.Hour).Unix()
	staleRaw, staleToken, staleProof := configurationCall(t, n, control, action, op, configurationPreviewInput{proposal})
	challenge := send(staleRaw, staleToken, staleProof)
	if challenge.Code != http.StatusForbidden || !bytes.Contains(challenge.Body.Bytes(), []byte(`"code":"catalog_reauthentication_required"`)) {
		t.Fatal("old preview retry lost the scoped MFA challenge", challenge.Code)
	}
	n.f.v.p.AuthTime = freshAuth
	replayRaw, replayToken, replayProof := configurationCall(t, n, control, action, op, configurationPreviewInput{proposal})
	replay := send(replayRaw, replayToken, replayProof)
	var retained ConfigurationRequestView
	if replay.Code != http.StatusOK || json.Unmarshal(replay.Body.Bytes(), &retained) != nil ||
		retained.ID != legacy.ID || retained.State != legacy.State {
		t.Fatal("original job replay discarded the existing receipt", replay.Code)
	}
	if err = publisher.RunOnce(ctx, n.f.now); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("independent worker failed to reject the old contradictory job", err)
	}
	var state string
	if err = fixtureOwner.QueryRow(`SELECT state FROM managed_configuration_requests WHERE id=$1`, legacy.ID).
		Scan(&state); err != nil || state != "rejected" {
		t.Fatal("contradictory legacy job did not reach a terminal rejection", err)
	}
	var previews, heads int
	if err = fixtureOwner.QueryRow(`SELECT (SELECT count(*) FROM managed_configuration_previews),
		(SELECT count(*) FROM managed_configuration_heads)`).Scan(&previews, &heads); err != nil || previews != 0 || heads != 0 {
		t.Fatal("rejected DNS rules created a preview or published a head", err)
	}

	setDNS([]string{"AAAA", "TXT"})
	raw, token, proof = configurationCall(t, n, control, action, identity.Hash([]byte("ordered-DNS-overlap")), configurationPreviewInput{proposal})
	accepted := send(raw, token, proof)
	var allowed ConfigurationRequestView
	if accepted.Code != http.StatusOK || json.Unmarshal(accepted.Body.Bytes(), &allowed) != nil || allowed.State != "queued" {
		t.Fatal("valid ordered overlap did not queue", accepted.Code)
	}
	if err = publisher.RunOnce(ctx, n.f.now); err != nil {
		t.Fatal("valid ordered overlap failed independent compilation", err)
	}
	if err = fixtureOwner.QueryRow(`SELECT state FROM managed_configuration_requests WHERE id=$1`, allowed.ID).
		Scan(&state); err != nil || state != "ready" {
		t.Fatal("valid ordered overlap never reached a ready preview", err)
	}
}
