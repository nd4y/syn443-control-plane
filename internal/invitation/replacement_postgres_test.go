//go:build postgres

package invitation

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/bootstrap"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

// deviceprovisioning imports invitation. Keep this package's test adapter
// narrow: the real publisher calls the real signer checks before and at commit.
type replacementApproval struct {
	f *fixture
	p Publication
}

func (a replacementApproval) Verify(ctx context.Context, in enrollment.ApprovalInput, now time.Time) (enrollment.ApprovalFence, error) {
	p, err := a.f.signer.Ready(ctx, in.InvitationID, a.f.verification(), now)
	if err != nil || p.Device != in.Device || p.Owner != in.Owner || p.Thumbprint != in.Thumbprint ||
		p.GrantHash != in.GrantHash || !bytes.Equal(p.Enrollment, in.Request) {
		return nil, ErrDenied
	}
	a.p = p
	return a, nil
}

func (a replacementApproval) Lock(ctx context.Context, tx *sql.Tx, now time.Time) error {
	return a.f.signer.LockPublication(ctx, tx, a.p, now)
}

func replacementServices(t *testing.T, f *fixture) (*enrollment.API, *enrollment.Publisher) {
	t.Helper()
	// One seat makes a leaked reservation fail the next real claim.
	engine := []byte(`{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}`)
	sum := sha256.Sum256(engine)
	g := enrollment.Grant{Issuer: f.v.p.Issuer, Subject: "synthetic-user", DeviceLimit: 1, Until: f.now.Unix() + 7200,
		Template: policy.Payload{SchemaVersion: 1, Operation: "configure", Revision: 1, Audience: "syn443-device",
			RequiredCapabilities: []string{"engine-config.v1", "tun.lease.v1", "policy.keybound.v2"}, AlgorithmRevision: "m1-local-v1",
			EngineConfigB64: base64.RawURLEncoding.EncodeToString(engine), ContentHash: hex.EncodeToString(sum[:]),
			Activation: policy.Gate{TimeoutSeconds: 30, Checks: []policy.Check{{ID: "internet", Type: "https_204", Target: "https://health.example.org/generate_204", Required: true}}}}}
	if err := enrollment.Authorize(t.Context(), fixtureOwner, g, f.now); err != nil {
		t.Fatal(err)
	}
	f.grant = g.Hash()

	// The stock fixture keeps only public bootstrap material. Give the
	// disposable publisher its own signing key listed in both signed links.
	descriptor, _, err := bootstrap.VerifyDescriptor(f.admin.Descriptor, f.root, bootstrap.Floor{}, f.now)
	if err != nil {
		t.Fatal(err)
	}
	offline, online := pairTestKey(t), pairTestKey(t)
	f.root.SPKI, err = bootstrap.Public(&offline.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	f.admin.Anchor = f.root
	descriptor.Roots["online-a"], err = bootstrap.Public(&online.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	f.admin.Descriptor, err = bootstrap.SignDescriptor(descriptor, f.root, offline, f.now)
	if err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{62}, 32)
	worker, err := enrollment.NewStore(fixtureSigner, key)
	if err != nil {
		t.Fatal(err)
	}
	device, err := enrollment.NewStore(fixtureDevice, key)
	if err != nil {
		t.Fatal(err)
	}
	api, err := enrollment.NewAPI(device, f.v, descriptor.APIOrigin, map[string]*ecdsa.PublicKey{"online-a": &online.PublicKey}, false)
	if err != nil {
		t.Fatal(err)
	}
	api.Clock = func() time.Time { return f.now }
	api.Invitations = &DeviceService{Store: f.device, Identity: device, Origin: api.Origin, ServiceID: descriptor.ServiceID}
	return api, &enrollment.Publisher{Store: worker, Verifier: f.v, Grants: map[string]enrollment.Grant{f.owner: g},
		KeyID: "online-a", Key: online, Origin: api.Origin, InvitationApproval: replacementApproval{f: f}}
}

func replacementBind(t *testing.T, f *fixture, signer *enrollment.Store, claim ClaimState) string {
	t.Helper()
	ctx := t.Context()
	p, err := f.signer.Ready(ctx, claim.ID, f.verification(), f.now)
	if err != nil || p.Thumbprint != pairTestThumbprint(t, f.phone) || p.Owner != f.owner || p.Device != "" {
		t.Fatal("replacement did not reach verified publication", err)
	}
	tx, err := fixtureSigner.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err = f.signer.LockPublication(ctx, tx, p, f.now); err != nil {
		t.Fatal(err)
	}
	device := pairTestRequestID(t)
	receipt, err := json.Marshal(enrollment.Receipt{Kind: "invite-v1", InvitationID: p.ID, AcceptedAt: f.now.Unix()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO identity_devices(id,owner,jkt,request_body,receipt) VALUES($1,$2,$3,$4,$5)`,
		device, p.Owner, p.Thumbprint, p.Enrollment, signer.Seal(receipt, "receipt/v1/"+device)); err != nil {
		t.Fatal(err)
	}
	if err = f.signer.BindDevice(ctx, tx, p, device, f.now); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return device
}

func replacementCounts(t *testing.T, f *fixture, seats, devices, sessions int) {
	t.Helper()
	tx, err := fixtureDevice.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	n, err := f.device.Reservations(t.Context(), tx, f.owner, f.now)
	if err != nil || n != seats {
		t.Fatal("wrong reservation count", n, err)
	}
	var d, s, c int
	if err = tx.QueryRowContext(t.Context(), `SELECT (SELECT count(*) FROM identity_devices),
		(SELECT count(*) FROM identity_sessions),(SELECT count(*) FROM identity_requests WHERE kind='invite')`).Scan(&d, &s, &c); err != nil || d != devices || s != sessions || c != sessions {
		t.Fatal("unexpected devices, sessions or cached replies", d, s, c, err)
	}
}

// The existing signed helper signs POST bodies. Policy retrieval uses GET
// with a fresh DPoP bound to the returned access token and session nonce.
func replacementPolicy(t *testing.T, api *enrollment.API, session enrollment.Session, key *ecdsa.PrivateKey, want int) string {
	t.Helper()
	const path = "/v1/device/policy"
	header, err := json.Marshal(map[string]any{"alg": "ES256", "typ": "dpop+jwt", "jwk": identity.PublicJWK(&key.PublicKey)})
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(identity.ProofClaims{Jti: pairTestRequestID(t), Htm: "GET", Htu: api.Origin + path, Iat: api.Clock().Unix(), Nonce: session.Nonce, Ath: identity.Hash([]byte(session.AccessToken))})
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding
	input := enc.EncodeToString(header) + "." + enc.EncodeToString(body)
	sum := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, api.Origin+path, nil)
	req.Header.Set("Authorization", "DPoP "+session.AccessToken)
	req.Header.Set("DPoP", input+"."+enc.EncodeToString(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)))
	reply := httptest.NewRecorder()
	api.ServeHTTP(reply, req)
	if reply.Code != want || (want == http.StatusOK && reply.Header().Get("Content-Type") != "application/jose") ||
		(want == http.StatusForbidden && !bytes.Equal(bytes.TrimSpace(reply.Body.Bytes()), []byte(`{"code":"access_denied"}`))) {
		t.Fatal("unexpected publication response", reply.Code)
	}
	return reply.Body.String()
}

func TestSQLCompromisedInvitationRevokedBeforeIndependentReplacement(t *testing.T) {
	f := newFixture(t)
	api, publisher := replacementServices(t, f)
	competing := pairTestKey(t)
	oldKey, newKey := pairTestThumbprint(t, competing), pairTestThumbprint(t, f.phone)
	requestID := pairTestRequestID(t)
	post := func(action string, key *ecdsa.PrivateKey, nonce string, payload any, want int) []byte {
		t.Helper()
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		uri := api.Origin + "/v1/invitations/" + action
		r := httptest.NewRequest(http.MethodPost, uri, bytes.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("DPoP", signed(t, key, uri, "", nonce, raw, f.now))
		reply := httptest.NewRecorder()
		api.ServeHTTP(reply, r)
		if reply.Code != want || reply.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("unexpected invitation response", action, reply.Code, want)
		}
		if want != http.StatusOK {
			codes := map[int]string{http.StatusForbidden: "access_denied", http.StatusConflict: "idempotency_conflict", http.StatusAccepted: "provisioning_pending"}
			var fields map[string]string
			if json.Unmarshal(reply.Body.Bytes(), &fields) != nil || len(fields) != 1 || fields["code"] != codes[want] {
				t.Fatal("denial or pending response disclosed extra data", action)
			}
		}
		return reply.Body.Bytes()
	}
	claim := func(issued Issued, key *ecdsa.PrivateKey) (Claim, ClaimState) {
		t.Helper()
		link, err := bootstrap.AuthenticateLink(issued.Link, f.root, bootstrap.Floor{}, f.now)
		if err != nil {
			t.Fatal(err)
		}
		request := Claim{RequestID: pairTestRequestID(t), Code: link.Code, Key: identity.PublicJWK(&key.PublicKey), Capabilities: []string{"engine-config.v1", "tun.lease.v1", "policy.keybound.v2"}}
		raw := post("claim", key, "", request, http.StatusOK)
		var state ClaimState
		if identity.Decode(raw, &state, true) != nil || state.ID != issued.ID || state.State != "pending_approval" || state.DeviceID != "" || len(state.PairCode) != 6 || len(state.Nonce) != 43 {
			t.Fatal("claim escaped the pending-only contract")
		}
		return request, state
	}

	// The competing key gets there first. The intended handset proves its
	// own valid key against the very same link, but cannot replace the claim.
	first := f.issue(t)
	captured, old := claim(first, competing)
	other := captured
	other.RequestID, other.Key = pairTestRequestID(t), identity.PublicJWK(&f.phone.PublicKey)
	post("claim", f.phone, "", other, http.StatusConflict)
	oldFinish := DeviceRequest{ID: old.ID, RequestID: requestID}
	post("complete", competing, old.Nonce, oldFinish, http.StatusAccepted)
	replacementCounts(t, f, 1, 0, 0)
	view, err := f.adminCall(t, "invite.get", Mutation{ID: old.ID})
	requireInvitationWithoutPairCode(t, view, err, old.ID, "pending_approval", old.Version)
	if view.(View).Thumbprint != oldKey || oldKey == newKey {
		t.Fatal("competing key was not preserved")
	}
	view, err = f.adminCall(t, "invite.revoke", Mutation{ID: old.ID, Version: old.Version})
	requireInvitationWithoutPairCode(t, view, err, old.ID, "revoked", old.Version+1)
	replacementCounts(t, f, 0, 0, 0)
	post("claim", competing, "", captured, http.StatusForbidden)
	post("claim", f.phone, "", other, http.StatusForbidden)
	post("complete", competing, old.Nonce, oldFinish, http.StatusForbidden)
	if _, err = f.signer.Ready(t.Context(), old.ID, f.verification(), f.now); !errors.Is(err, ErrDenied) {
		t.Fatal("revoked claim reached the signer", err)
	}

	second := f.issue(t)
	replacement, current := claim(second, f.phone)
	if first.ID == second.ID || captured.Code == replacement.Code || current.Nonce == old.Nonce || current.OwnerTag != old.OwnerTag {
		t.Fatal("replacement reused old authority or changed account")
	}
	replacementCounts(t, f, 1, 0, 0)
	other = replacement
	other.RequestID, other.Key = pairTestRequestID(t), captured.Key
	post("claim", competing, "", other, http.StatusConflict)
	post("claim", competing, "", replacement, http.StatusForbidden)
	var recovered ClaimState
	if identity.Decode(post("claim", f.phone, "", replacement, http.StatusOK), &recovered, true) != nil || recovered != current {
		t.Fatal("replacement claim retry returned another claimant's state")
	}
	finish := DeviceRequest{ID: current.ID, RequestID: requestID}
	var revoked ClaimState
	if identity.Decode(post("status", competing, old.Nonce, oldFinish, http.StatusOK), &revoked, true) != nil ||
		revoked.ID != old.ID || revoked.State != "revoked" || revoked.Nonce != old.Nonce || revoked.DeviceID != "" {
		t.Fatal("original claimant lost the revoked state or saw replacement data")
	}
	post("status", competing, current.Nonce, finish, http.StatusForbidden)
	post("status", f.phone, old.Nonce, oldFinish, http.StatusForbidden)
	post("status", f.phone, old.Nonce, finish, http.StatusForbidden)
	post("complete", f.phone, current.Nonce, finish, http.StatusAccepted)
	previous := Approval{ID: old.ID, Version: old.Version, Thumbprint: oldKey, PairCode: old.PairCode}
	if _, err = f.adminCall(t, "invite.approve", previous); !errors.Is(err, ErrDenied) {
		t.Fatal("late original confirmation accepted", err)
	}
	previous.ID = current.ID
	if _, err = f.adminCall(t, "invite.approve", previous); !errors.Is(err, ErrConflict) {
		t.Fatal("foreign thumbprint approved replacement", err)
	}
	previous.Thumbprint = newKey
	// Six digits can collide. The identity and key checks above are mandatory
	// even on a collision. Exercise the wrong-code branch deterministically.
	if previous.PairCode == current.PairCode {
		previous.PairCode = wrongPairTestCode(current.PairCode)
	}
	if _, err = f.adminCall(t, "invite.approve", previous); !errors.Is(err, ErrConflict) {
		t.Fatal("wrong confirmation accepted", err)
	}
	requirePairAttemptCount(t, current.ID, 1)
	if _, err = f.signer.Ready(t.Context(), current.ID, f.verification(), f.now); !errors.Is(err, ErrDenied) {
		t.Fatal("missing explicit replacement consent", err)
	}

	approval := Approval{ID: current.ID, Version: current.Version, Thumbprint: newKey, PairCode: current.PairCode}
	view, err = f.adminCall(t, "invite.approve", approval)
	requireInvitationWithoutPairCode(t, view, err, current.ID, "provisioning", current.Version+1)
	tickets, err := f.signer.Pending(t.Context(), f.now)
	if err != nil || len(tickets) != 1 || tickets[0].ID != current.ID {
		t.Fatal("expected only the new publication ticket", err)
	}
	device := replacementBind(t, f, publisher.Store, current)
	replacementCounts(t, f, 0, 1, 0)
	post("complete", f.phone, current.Nonce, finish, http.StatusAccepted)
	if err = publisher.RunOnce(t.Context(), f.now); err != nil {
		t.Fatal(err)
	}
	replacementCounts(t, f, 0, 1, 0)
	post("complete", competing, current.Nonce, finish, http.StatusForbidden)
	post("complete", f.phone, old.Nonce, finish, http.StatusForbidden)
	body := post("complete", f.phone, current.Nonce, finish, http.StatusOK)
	var accepted Completion
	if identity.Decode(body, &accepted, true) != nil || accepted.OwnerTag != current.OwnerTag || accepted.Session.DeviceID != device ||
		accepted.Session.AccessToken == "" || accepted.Session.RefreshToken == "" {
		t.Fatal("replacement did not receive a bound session")
	}
	// Replay the same operation with fresh proofs. The captured key cannot
	// open the new cached response even with its exact body and nonce.
	post("complete", competing, old.Nonce, oldFinish, http.StatusForbidden)
	post("complete", competing, current.Nonce, finish, http.StatusForbidden)
	post("complete", f.phone, old.Nonce, oldFinish, http.StatusForbidden)
	post("abandon", competing, current.Nonce, finish, http.StatusForbidden)
	post("complete", f.phone, current.Nonce, DeviceRequest{ID: current.ID, RequestID: pairTestRequestID(t)}, http.StatusConflict)
	if !bytes.Equal(body, post("complete", f.phone, current.Nonce, finish, http.StatusOK)) {
		t.Fatal("lost reply minted different credentials")
	}
	replacementCounts(t, f, 0, 1, 1)
	replacementPolicy(t, api, accepted.Session, competing, http.StatusForbidden)
	bundle := replacementPolicy(t, api, accepted.Session, f.phone, http.StatusOK)
	if p, err := policy.VerifyBound(bundle, api.Roots, device, newKey, f.now); err != nil || p.Revision != 1 {
		t.Fatal("replacement policy failed recipient verification", err)
	}
	if _, err = policy.VerifyBound(bundle, api.Roots, device, oldKey, f.now); err == nil {
		t.Fatal("policy accepted the compromised key")
	}

	checkReplacementRecords(t, f, captured, replacement, old, current, accepted.Session, bundle)
}

func checkReplacementRecords(t *testing.T, f *fixture, first, second Claim, old, current ClaimState, session enrollment.Session, bundle string) {
	t.Helper()
	actor := identity.Hash([]byte(f.v.p.Issuer + "\x00" + f.v.p.Subject))
	oldThumb, err := first.Key.Thumbprint()
	if err != nil {
		t.Fatal(err)
	}
	newThumb := pairTestThumbprint(t, f.phone)
	var correct bool
	var reply []byte
	err = fixtureOwner.QueryRowContext(t.Context(), `SELECT o.revoked AND o.retired AND o.device IS NULL AND o.final_session IS NULL
		AND o.approval_receipt IS NULL AND o.claim_jkt=$3 AND n.claim_jkt=$4 AND NOT n.revoked
		AND n.actor=$5 AND o.actor=$5 AND n.approval_actor=$5 AND n.owner=o.owner AND n.owner=$6
		AND d.owner=n.owner AND d.jkt=n.claim_jkt AND d.approved AND d.active AND s.active AND s.device=d.id
		AND r.body_hash=n.final_hash AND r.generation=s.generation, r.response
	FROM managed_invitations o CROSS JOIN managed_invitations n
	JOIN identity_devices d ON d.id=n.device JOIN identity_sessions s ON s.id=n.final_session
	JOIN identity_requests r ON r.session=s.id AND r.kind='invite' AND r.owner=n.owner AND r.jkt=n.claim_jkt AND r.request_id=n.final_request
	WHERE o.id=$1 AND n.id=$2 AND d.id=$7`, old.ID, current.ID, oldThumb, newThumb, actor, f.owner, session.DeviceID).Scan(&correct, &reply)
	if err != nil || !correct {
		t.Fatal("replacement authority, session or replay binding drifted", err)
	}

	// Check the retained invitation evidence, replay metadata and any audit
	// entries. Nonce and phone code are private protocol state in their own
	// columns. Neither belongs in the operation metadata or protected blobs.
	secrets := []string{first.Code, second.Code, token, old.Nonce, current.Nonce, session.AccessToken, session.RefreshToken, session.Nonce, bundle,
		`"` + old.PairCode + `"`, `"` + current.PairCode + `"`}
	check := func(data []byte) {
		t.Helper()
		for _, secret := range secrets {
			if bytes.Contains(data, []byte(secret)) {
				t.Fatal("protected value appeared in replacement records")
			}
		}
	}
	check(reply)
	rows, err := fixtureOwner.QueryContext(t.Context(), `SELECT issue_receipt,issue_reply,claim_payload,claim_receipt,approval_receipt,
		(to_jsonb(i)-'pair_code'-'claim_nonce')::text FROM managed_invitations i WHERE id IN ($1,$2)
		UNION ALL SELECT NULL,NULL,NULL,NULL,NULL,to_jsonb(x)::text FROM managed_invitation_replays x
		UNION ALL SELECT NULL,NULL,NULL,NULL,NULL,to_jsonb(a)::text FROM catalog_audit a
			WHERE a.actor=$3 OR a.target IN ($1,$2,$4)`, old.ID, current.ID, actor, session.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var invitations int
	for rows.Next() {
		var issue, link, payload, proof, approval, metadata []byte
		if err := rows.Scan(&issue, &link, &payload, &proof, &approval, &metadata); err != nil {
			t.Fatal(err)
		}
		if len(issue) > 0 {
			invitations++
		}
		for _, field := range [][]byte{issue, link, payload, proof, approval, metadata} {
			check(field)
		}
	}
	if err := rows.Err(); err != nil || invitations != 2 {
		t.Fatal("incomplete replacement evidence", err)
	}
}
