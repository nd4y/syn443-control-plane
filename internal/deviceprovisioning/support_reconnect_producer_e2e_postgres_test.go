//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportreconnectstore"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

func TestSupportReconnectDeviceSQLRunsRestrictedProducerToDisposition(t *testing.T) {
	t.Run("acknowledged", func(t *testing.T) {
		runReconnectProducerDeviceFlow(t, supportstatus.ReconnectAcknowledged)
	})
	t.Run("dismissed", func(t *testing.T) {
		runReconnectProducerDeviceFlow(t, supportstatus.ReconnectDismissed)
	})
}

// Owner access below only inspects synthetic evidence. CONFIG and POLICY use
// the restricted publisher connection; device calls use the actual DPoP API.
// No permit, approval, result or audit row is inserted by this test.
func runReconnectProducerDeviceFlow(t *testing.T, disposition supportstatus.ReconnectDisposition) {
	t.Helper()
	config := newReconnectConfigFixture(t)
	base := config.f
	body, status := base.n.f.deviceCall(t, base.n.deviceStore, "/v1/invitations/complete", base.n.claim,
		identity.Hash([]byte("synthetic reconnect producer current session")))
	var completion invitation.Completion
	if status != http.StatusOK || json.Unmarshal(body, &completion) != nil || completion.Session.DeviceID != base.n.target.Device {
		t.Fatal("approved synthetic producer session unavailable", status)
	}
	api := base.n.f.invitationAPI(t, base.n.deviceStore)
	if err := api.InstallSupportReconnect(config.head); err != nil {
		t.Fatal(err)
	}
	f := &reconnectRuntimeDeviceFixture{statusRuntimeDeviceFixture: &statusRuntimeDeviceFixture{
		statusRuntimeAdmissionFixture: base, api: api, session: completion.Session}, config: config}
	configKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.config.publisher.Key = configKey
	f.config.publisher.Roots = map[string]*ecdsa.PublicKey{f.config.publisher.KeyID: &configKey.PublicKey}
	issuer, err := NewSupportReconnectPolicyIssuer(f.config.publisher.Store, f.config.head, supportreconnectstore.Issuer{
		ConfigRoots: f.config.publisher.Roots, PolicyKeyID: "fixture-root", PolicyKey: base.n.f.key, PolicyRoots: api.Roots,
	})
	if err != nil {
		t.Fatal(err)
	}
	var role string
	if err := f.config.publisher.Store.DB.QueryRow(`SELECT current_user`).Scan(&role); err != nil || role != "syn443_identity_publisher" {
		t.Fatal("producer does not use the actual restricted publisher role", err)
	}
	view := f.config.request(t)
	now := f.config.afterAdmission(view)
	var raw []byte
	if err := fixtureOwner.QueryRow(`SELECT command FROM managed_support_reconnect_commands WHERE id=$1`, view.CommandID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	f.command, err = supportstatus.DecodeReconnectCommand(raw)
	if err != nil {
		t.Fatal(err)
	}
	f.n.f.now = now
	emptyOffer := func() {
		t.Helper()
		if reply := f.post(t, runtimeReconnectOfferPath, []byte("{}"), f.n.f.phone); reply.Code != http.StatusNoContent || reply.Body.Len() != 0 {
			t.Fatal("absent first permit must yield empty204", reply.Code)
		}
	}
	emptyOffer()
	if issued, err := issuer.RunOnce(t.Context(), now); err != nil || issued {
		t.Fatal("POLICY issued before independent CONFIG approval", err)
	}
	reconnectWorkerCounts(t, view.CommandID, reconnectConfigCounts{proofs: 1, lineage: 1})
	if err := f.config.publisher.runSupportReconnectApproval(t.Context(), now, f.config.head); err != nil {
		t.Fatal("actual restricted CONFIG approval failed", err)
	}
	reconnectWorkerCounts(t, view.CommandID, reconnectConfigCounts{approvals: 1, audits: 1, lineage: 1})
	emptyOffer()
	f.counts(t, "requested", 0, 0, 0, 0)
	issueAt := now.Add(time.Second)
	if issued, err := issuer.RunOnce(t.Context(), issueAt); err != nil || !issued {
		t.Fatal("actual restricted POLICY producer did not persist first permit", err)
	}
	var approved, firstApproval, permit []byte
	var approvalHash, permitHash, requestHash, serviceActor, owner string
	var issuedAt, expiresAt, approvalUntil int64
	if err := fixtureOwner.QueryRow(`SELECT a.approval,p.approval,p.approval_hash,p.permit,p.permit_hash,
 p.issued_at_ms,p.expires_at_ms,a.expires_at_ms,c.request_hash,l.service_actor,current_user
 FROM managed_support_reconnect_commands c JOIN managed_support_reconnect_approvals a ON a.command_id=c.id
 JOIN managed_support_reconnect_permits p ON p.command_id=c.id
 JOIN catalog_audit l ON l.request_id=c.id AND l.target=c.device AND l.actor='' AND l.before_hash=c.id
  AND l.after_hash=p.permit_hash AND l.action='support.reconnect.permit.issue' AND l.outcome='allowed'
 WHERE c.id=$1`, view.CommandID).Scan(&approved, &firstApproval, &approvalHash, &permit, &permitHash,
		&issuedAt, &expiresAt, &approvalUntil, &requestHash, &serviceActor, &owner); err != nil {
		t.Fatal("real producer did not retain approved first bytes and audit", err)
	}
	f.compact = string(permit)
	live := supportstatus.ReconnectBinding{TargetDevice: f.command.TargetDevice, KeyThumbprint: f.command.KeyThumbprint,
		AuthorizationBinding: f.command.AuthorizationBinding, SecurityEpoch: f.command.SecurityEpoch,
		RevocationFloor: f.command.RevocationFloor, UntilMs: approvalUntil}
	f.claims, err = policy.VerifySupportReconnectPermit(f.compact, f.command, live, api.Roots, time.UnixMilli(issuedAt))
	if err != nil || !bytes.Equal(firstApproval, approved) || identity.Hash(approved) != approvalHash ||
		identity.Hash(permit) != permitHash || f.claims.RequestHash != requestHash || f.claims.IssuedAtMs != issuedAt ||
		f.claims.ExpiresAtMs != expiresAt || expiresAt > approvalUntil || approvalUntil > f.command.ExpiresAtMs || serviceActor != owner {
		t.Fatal("producer bytes, signature, first approval, deadline or audit binding mismatch", err)
	}
	f.n.f.now = time.UnixMilli(issuedAt).Add(time.Second)
	if issued, err := issuer.RunOnce(t.Context(), f.n.f.now); err != nil || issued {
		t.Fatal("producer repeated first issuance", err)
	}
	var againPermit []byte
	var againIssued, againExpires int64
	if err := fixtureOwner.QueryRow(`SELECT permit,issued_at_ms,expires_at_ms FROM managed_support_reconnect_permits WHERE command_id=$1`, view.CommandID).
		Scan(&againPermit, &againIssued, &againExpires); err != nil || !bytes.Equal(againPermit, permit) || againIssued != issuedAt || againExpires != expiresAt {
		t.Fatal("producer retry changed first bytes or lifetime", err)
	}
	checkProducer := reconnectPolicyFixture{reconnectConfigFixture: f.config, worker: issuer, view: view, at: issueAt}
	checkProducer.expect(t, 1, 1)
	reply := f.post(t, runtimeReconnectOfferPath, []byte("{}"), f.n.f.phone)
	var offer struct {
		Command supportstatus.ReconnectCommand `json:"command"`
		Permit  string                         `json:"permit"`
	}
	if reply.Code != http.StatusOK || identity.Decode(reply.Body.Bytes(), &offer, true) != nil || offer.Command != f.command || offer.Permit != f.compact {
		t.Fatal("authenticated device did not receive exact produced command and permit", reply.Code)
	}
	rawResult := f.result(t, disposition)
	first := f.post(t, runtimeReconnectResultPath, rawResult, f.n.f.phone)
	receipt, err := supportstatus.DecodeReconnectReceipt(first.Body.Bytes())
	decodedResult, resultErr := supportstatus.DecodeReconnectResult(rawResult)
	resultHash, hashErr := supportstatus.ReconnectResultHash(decodedResult)
	if first.Code != http.StatusOK || err != nil || resultErr != nil || hashErr != nil || receipt.CommandID != f.command.CommandID ||
		receipt.RequestHash != requestHash || receipt.ResultHash != resultHash || receipt.State != string(disposition) ||
		receipt.AcceptedAtMs < issuedAt || receipt.AcceptedAtMs >= expiresAt {
		t.Fatal("real disposition did not return the bound first receipt", first.Code, err)
	}
	f.n.f.now = time.UnixMilli(receipt.AcceptedAtMs).Add(10 * time.Millisecond)
	if retry := f.post(t, runtimeReconnectResultPath, rawResult, f.n.f.phone); retry.Code != http.StatusOK || !bytes.Equal(retry.Body.Bytes(), first.Body.Bytes()) {
		t.Fatal("exact live disposition retry changed produced receipt", retry.Code)
	}
	if changed := f.post(t, runtimeReconnectResultPath, append([]byte(" "), rawResult...), f.n.f.phone); changed.Code != http.StatusConflict {
		t.Fatal("reencoded disposition replaced the first exact body", changed.Code)
	}
	var storedResult, storedReceipt []byte
	var accepted int64
	if err := fixtureOwner.QueryRow(`SELECT result,receipt,accepted_at_ms FROM managed_support_reconnect_results WHERE command_id=$1`, view.CommandID).
		Scan(&storedResult, &storedReceipt, &accepted); err != nil || !bytes.Equal(storedResult, rawResult) ||
		!bytes.Equal(storedReceipt, first.Body.Bytes()) || accepted != receipt.AcceptedAtMs {
		t.Fatal("first raw result, receipt or acceptance time changed", err)
	}
	emptyOffer()
	f.n.f.now = time.UnixMilli(expiresAt)
	if expired := f.post(t, runtimeReconnectResultPath, rawResult, f.n.f.phone); expired.Code != http.StatusForbidden {
		t.Fatal("expired produced permit allowed historical retry", expired.Code)
	}
	f.counts(t, "completed", 1, 1, 1, 1)
	checkProducer.expect(t, 1, 1)
	reconnectWorkerCounts(t, view.CommandID, reconnectConfigCounts{approvals: 1, audits: 1, lineage: 1})
}
