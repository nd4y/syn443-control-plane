//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/netbirdapi"
	"github.com/nd4y/syn443-control-plane/internal/overlay"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

// Only the provider and the SDK's use of a delivered credential are simulated.
// The worker must observe that use and persist ownership before removing the key.
type invitationBrokerProvider struct {
	t                                              *testing.T
	binding                                        overlay.CredentialBinding
	key                                            netbirdapi.SetupKey
	peer                                           netbirdapi.PeerOwnership
	creates, registrations, observations, removals int
}

func (p *invitationBrokerProvider) Resolve(_ context.Context, scope enrollment.BrokerScope) (enrollment.BrokerProvider, func(), error) {
	if scope.Binding != p.binding || scope.Account != "account-a" || scope.ResourceRevision != 1 {
		p.t.Fatal("worker changed the managed device, reference or provider")
	}
	return p, nil, nil
}

func (p *invitationBrokerProvider) Authority() (string, string) {
	return p.binding.Address.ResourceID, "account-a"
}

func (p *invitationBrokerProvider) CreateOneOff(ctx context.Context, tag string, groups []string, dispatch netbirdapi.SetupDispatch) (netbirdapi.SetupKey, error) {
	now, err := dispatch(ctx)
	if err != nil || now.IsZero() {
		return netbirdapi.SetupKey{}, enrollment.ErrConflict
	}
	p.creates++
	if p.creates != 1 || !slices.Equal(groups, []string{"group-a"}) {
		p.t.Fatal("another operation created a setup key or changed the approved groups")
	}
	sum := sha256.Sum256([]byte("synthetic invitation provider " + tag))
	p.key = netbirdapi.SetupKey{ID: "key-a", Name: "syn443-" + tag, Groups: groups, Type: "one-off",
		UsageLimit: 1, Valid: true, Expires: now.Add(24 * time.Hour),
		Secret: fmt.Sprintf("%x-%x-%x-%x-%x", sum[:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])}
	return p.key, nil
}

func (p *invitationBrokerProvider) register(credential overlay.Credential, now time.Time) {
	if p.key.Secret == "" || p.key.Secret != credential.Value || !p.key.Valid || p.key.UsedTimes != 0 {
		p.t.Fatal("invalid or reused setup key")
	}
	p.registrations++
	p.key.UsedTimes++
	p.key.Valid = false
	p.key.Secret = ""
	resource, account := p.Authority()
	p.peer = netbirdapi.PeerOwnership{ResourceID: resource, AccountID: account, PeerID: "peer-a", SetupKeyID: p.key.ID,
		OperationName: p.key.Name, EventID: "event-a", RegisteredAt: now, CreatedAt: now}
}

func (p *invitationBrokerProvider) InspectOwned(_ context.Context, tag, id string) (netbirdapi.SetupKey, error) {
	if id != p.key.ID || "syn443-"+tag != p.key.Name || p.removals != 0 {
		p.t.Fatal("wrong setup key")
	}
	key := p.key
	key.Secret = ""
	return key, nil
}

func (p *invitationBrokerProvider) DisableOwnedWithObservation(ctx context.Context, tag, id string, observe func(netbirdapi.SetupKey) error) (netbirdapi.SetupKey, error) {
	key, err := p.InspectOwned(ctx, tag, id)
	if err != nil {
		return key, err
	}
	if err = observe(key); err != nil {
		return netbirdapi.SetupKey{}, err
	}
	p.key.Valid, p.key.Revoked = false, true
	return p.InspectOwned(ctx, tag, id)
}

func (p *invitationBrokerProvider) FindOwnedPeer(_ context.Context, tag, id string, start, end time.Time) (netbirdapi.PeerOwnership, error) {
	p.observations++
	if p.peer.SetupKeyID != id || p.peer.OperationName != "syn443-"+tag || p.peer.RegisteredAt.Before(start) || !p.peer.RegisteredAt.Before(end) {
		p.t.Fatal("missing or unrelated peer registration")
	}
	return p.peer, nil
}

func (p *invitationBrokerProvider) RevokeOwned(ctx context.Context, tag, id string) error {
	if _, err := p.InspectOwned(ctx, tag, id); err != nil {
		return err
	}
	if !p.key.Revoked || p.observations != 1 {
		p.t.Fatal("key removal before peer ownership")
	}
	p.removals++
	return nil
}

func (p *invitationBrokerProvider) FindOperation(context.Context, string) ([]netbirdapi.SetupKey, error) {
	p.t.Fatal("unexpected provider reconciliation")
	return nil, nil
}
func (p *invitationBrokerProvider) RevokeVerifiedPeer(context.Context, netbirdapi.PeerOwnership) error {
	p.t.Fatal("invitation recovery removed the registered peer")
	return nil
}

func TestSQLInvitationLostRepliesReserveOneNetBirdKeyAndPeer(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	bridge, grant, store := f.bridge(t)
	api := f.invitationAPI(t, store)
	api.OverlayServiceID = "service-a"
	store.OverlayBrokerPending = true
	const management = "https://overlay.example.invalid"
	template := enrollment.ManagedOverlayReference{OverlayID: "home", ResourceID: "overlay-resource", NetworkID: "tenant",
		IdentityEpoch: 1, SetupReference: identity.Hash([]byte("template reference")), SetupVersion: 1}
	engine, err := json.Marshal(map[string]any{"outbounds": []any{map[string]any{
		"type": "netbird", "tag": "home", "management_url": management, "managed": template}},
		"route": map[string]any{"final": "home"}})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(engine)
	grant.Template.EngineConfigB64 = base64.RawURLEncoding.EncodeToString(engine)
	grant.Template.ContentHash = hex.EncodeToString(sum[:])
	grant.Template.RequiredCapabilities = append(grant.Template.RequiredCapabilities, "overlay.credentials.v1")
	grant.PolicyTiming = &enrollment.PolicyTiming{RefreshAfterSeconds: 30, OfflineLeaseSeconds: 3600}
	grant.OverlayGroups = map[string][]string{template.ResourceID: {"group-a"}}
	if err = enrollment.Authorize(ctx, fixtureOwner, grant, f.now); err != nil {
		t.Fatal(err)
	}
	bridge.Grants[f.owner], f.grant = grant, grant.Hash()
	brokers, err := enrollment.NewBrokerPolicies(bridge.Identity, api.OverlayServiceID, []enrollment.BrokerPolicyResource{{
		ResourceID: template.ResourceID, Revision: 1, AccountID: "account-a", ManagementOrigin: management,
		NetworkID: template.NetworkID, Groups: grant.OverlayGroups[template.ResourceID]}})
	if err != nil {
		t.Fatal(err)
	}
	publisher := &enrollment.Publisher{Store: bridge.Identity, Verifier: f.v, Grants: bridge.Grants, Key: f.key,
		KeyID: "fixture-root", Origin: api.Origin, InvitationApproval: bridge, Brokers: brokers}
	worker, err := enrollment.NewStore(fixtureOverlayWorker, bytes.Repeat([]byte{62}, 32))
	if err != nil {
		t.Fatal(err)
	}

	origin, raw := f.decodeClaim(t, f.issue(t))
	var claim invitation.Claim
	if origin != api.Origin || identity.Decode(raw, &claim, true) != nil {
		t.Fatal("invalid fixture invitation")
	}
	claim.Capabilities = grant.Template.RequiredCapabilities
	raw, err = json.Marshal(claim)
	if err != nil {
		t.Fatal(err)
	}
	retryClaim := func() invitation.ClaimState {
		t.Helper()
		body := f.retryAfterDroppedInvitationReply(t, api, "/v1/invitations/claim", "", raw)
		var state invitation.ClaimState
		if identity.Decode(body, &state, true) != nil {
			t.Fatal("invalid claim reply")
		}
		return state
	}
	state := retryClaim()
	if state.State != "pending_approval" || state.Version != 2 {
		t.Fatal("claim retry did not retain the original reservation")
	}
	invitationAuthoritySnapshot(t, 0, 0)
	f.approve(t, state)
	publish := func() {
		t.Helper()
		if err := bridge.Prepare(ctx, f.now); err != nil {
			t.Fatal(err)
		}
		if err := publisher.RunOnce(ctx, f.now); err != nil {
			t.Fatal(err)
		}
	}
	publish()
	invitationAuthoritySnapshot(t, 1, 0)
	finish, err := json.Marshal(invitation.DeviceRequest{ID: state.ID, RequestID: identity.Hash([]byte("complete invitation"))})
	if err != nil {
		t.Fatal(err)
	}
	retryComplete := func() []byte {
		return f.retryAfterDroppedInvitationReply(t, api, "/v1/invitations/complete", state.Nonce, finish)
	}
	body := retryComplete()
	var completed invitation.Completion
	if json.Unmarshal(body, &completed) != nil {
		t.Fatal("invalid completion reply")
	}
	session := completed.Session
	thumb, err := claim.Key.Thumbprint()
	if err != nil {
		t.Fatal(err)
	}
	bound, err := store.Lookup(ctx, session.AccessToken, false)
	if err != nil || !bound.Active || bound.Device != session.DeviceID || bound.Jkt != thumb || bound.Owner != f.owner {
		t.Fatal("completion changed the key or device", err)
	}
	invitationAuthoritySnapshot(t, 1, 1)
	call := func(method, path string, payload []byte, want int) []byte {
		t.Helper()
		url := api.Origin + path
		r := httptest.NewRequest(method, url, bytes.NewReader(payload))
		r.RemoteAddr = "127.0.0.1:12345"
		if len(payload) > 0 {
			r.Header.Set("Content-Type", "application/json")
		}
		r.Header.Set("Authorization", "DPoP "+session.AccessToken)
		r.Header.Set("DPoP", signedMethod(t, f.phone, method, url, session.AccessToken, session.Nonce, payload, f.now))
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatal("unexpected device API status", path, w.Code)
		}
		return w.Body.Bytes()
	}
	readPolicy := func(revision int64) overlay.CredentialBinding {
		t.Helper()
		signed := call(http.MethodGet, "/v1/device/policy", nil, http.StatusOK)
		p, err := policy.VerifyBound(string(signed), api.Roots, session.DeviceID, thumb, f.now)
		if err != nil || p.Revision != revision {
			t.Fatal("wrong bound policy revision", revision, err)
		}
		encoded, err := base64.RawURLEncoding.Strict().DecodeString(p.EngineConfigB64)
		var cfg struct {
			Outbounds []struct {
				Managed enrollment.ManagedOverlayReference
			}
		}
		if err != nil || json.Unmarshal(encoded, &cfg) != nil || len(cfg.Outbounds) != 1 {
			t.Fatal("missing managed outbound")
		}
		ref := cfg.Outbounds[0].Managed
		expected := template
		expected.SetupReference = ref.SetupReference
		if ref != expected || ref.SetupReference == "" || ref.SetupReference == template.SetupReference {
			t.Fatal("missing broker reference")
		}
		return overlay.CredentialBinding{KeyThumbprint: thumb, Reference: ref.SetupReference, Version: ref.SetupVersion,
			SecurityEpoch: p.SecurityEpoch, OfflineUntilMs: p.OfflineUntilMs, Address: overlay.Address{
				ServiceID: api.OverlayServiceID, OwnerTag: completed.OwnerTag, DeviceID: session.DeviceID, OverlayID: ref.OverlayID,
				Provider: "netbird", ResourceID: ref.ResourceID, NetworkID: ref.NetworkID, IdentityEpoch: ref.IdentityEpoch, ManagementURL: management}}
	}
	binding := readPolicy(1)
	ns, err := overlay.Namespace(binding.Address)
	if err != nil {
		t.Fatal(err)
	}
	provider := &invitationBrokerProvider{t: t, binding: binding}
	runWorker := func() {
		t.Helper()
		if err := worker.RunOverlayBrokerOnce(ctx, provider, f.now); err != nil {
			t.Fatal(err)
		}
		if err := brokers.DeliverReady(ctx, publisher, api.Roots, f.now); err != nil {
			t.Fatal(err)
		}
		f.now = f.now.Add(8 * time.Second)
	}
	req, err := json.Marshal(enrollment.OverlayRequest{OperationID: identity.Hash([]byte("one provisioning operation")),
		Namespace: ns, Reference: binding.Reference, Version: binding.Version})
	if err != nil {
		t.Fatal(err)
	}
	const fetch = "/v1/device/overlay/fetch"
	call(http.MethodPost, fetch, req, http.StatusAccepted)
	runWorker()
	first := call(http.MethodPost, fetch, req, http.StatusOK)
	if !bytes.Equal(first, call(http.MethodPost, fetch, req, http.StatusOK)) {
		t.Fatal("retried credential delivery changed the envelope")
	}
	var reply enrollment.OverlayReply
	if identity.Decode(first, &reply, true) != nil || reply.Consumed {
		t.Fatal("invalid credential delivery")
	}
	credential, err := overlay.VerifyCredential(reply.Envelope, api.Roots, binding, f.now)
	if err != nil {
		t.Fatal("unverified invitation credential", err)
	}
	provider.register(credential, f.now)
	for range 2 {
		ack := call(http.MethodPost, "/v1/device/overlay/consume", req, http.StatusOK)
		var consumed enrollment.OverlayReply
		if identity.Decode(ack, &consumed, true) != nil || !consumed.Consumed || consumed.Envelope != "" {
			t.Fatal("consumption returned a credential")
		}
	}
	runWorker() // Persist the provider's proof of registration.
	runWorker() // Remove the spent setup key, keeping the peer.

	before := invitationAuthoritySnapshot(t, 1, 1)
	again := retryClaim()
	if again.State != "completed" || again.ID != state.ID || again.DeviceID != session.DeviceID ||
		again.OwnerTag != completed.OwnerTag || !bytes.Equal(retryComplete(), body) || invitationAuthoritySnapshot(t, 1, 1) != before {
		t.Fatal("late invitation recovery replaced an existing binding or session")
	}
	f.now = f.now.Add(10 * time.Second) // Force a real policy renewal, not a no-op scheduler pass.
	publish()
	after := readPolicy(2)
	if after.OfflineUntilMs <= binding.OfflineUntilMs {
		t.Fatal("policy did not renew")
	}
	after.OfflineUntilMs = binding.OfflineUntilMs
	if after != binding {
		t.Fatal("renewal changed the established NetBird reference")
	}
	runWorker()
	call(http.MethodPost, fetch, req, http.StatusConflict)
	invitationAuthoritySnapshot(t, 1, 1)
	if provider.creates != 1 || provider.registrations != 1 || provider.observations != 1 || provider.removals != 1 {
		t.Fatal("unexpected key creation, registration, proof or cleanup count")
	}
	var single bool
	err = fixtureOwner.QueryRowContext(ctx, `SELECT
 (SELECT count(*) FROM identity_overlay_broker)=1 AND
 (SELECT count(*) FROM identity_overlay_reference_heads)=1 AND
 (SELECT count(*) FROM identity_overlay_grants)=1 AND
 (SELECT count(*) FROM identity_overlay_deliveries)=1 AND EXISTS (
 SELECT 1 FROM identity_overlay_broker b
 JOIN identity_overlay_reference_heads h USING (device,owner,jkt,namespace,reference,version)
 JOIN identity_overlay_grants g USING (device,owner,jkt,namespace,reference,version)
 JOIN identity_overlay_deliveries d USING (device,reference,version)
 WHERE device=$1 AND jkt=$2 AND namespace=$3 AND reference=$4 AND version=1
 AND NOT h.retired AND NOT h.obsolete AND NOT b.retire AND b.state='established'
 AND b.provider_used=1 AND b.peer_evidence IS NOT NULL AND b.secret IS NULL
 AND d.consumed_ms IS NOT NULL AND g.envelope IS NULL)`, session.DeviceID, thumb, ns, binding.Reference).Scan(&single)
	if err != nil || !single {
		t.Fatal("expected one consumed credential and one established peer", err)
	}
}
