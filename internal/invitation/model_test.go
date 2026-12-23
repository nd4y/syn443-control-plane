package invitation

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestClaimBoundsAndProtectedDataDomains(t *testing.T) {
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	id, _ := random()
	code, _ := random()
	base := Claim{RequestID: id, Code: code, Key: identity.PublicJWK(&key.PublicKey), Capabilities: []string{"engine-config.v1", "tun.lease.v1", "policy.keybound.v2"}}
	if base.validate() != nil {
		t.Fatal("valid claim")
	}
	full := base
	full.Capabilities = append(append([]string(nil), base.Capabilities...), "route.xhttp.xmux.v1", "network.cellular-detection.v1")
	for i := 0; len(full.Capabilities) < identity.MaxDeviceCapabilities; i++ {
		full.Capabilities = append(full.Capabilities, fmt.Sprintf("synthetic.feature-%d.v1", i))
	}
	if e := full.validate(); e != nil {
		t.Fatalf("valid %d-capability claim: %v", len(full.Capabilities), e)
	}
	full.Capabilities = append(full.Capabilities, "overflow.feature.v1")
	if full.validate() == nil {
		t.Fatal("overflow claim accepted")
	}
	for _, change := range []func(*Claim){func(c *Claim) { c.Code = "short" }, func(c *Claim) { c.RequestID = "short" }, func(c *Claim) { c.Key.X = "invalid" }, func(c *Claim) {
		c.Capabilities = []string{"engine-config.v1", "engine-config.v1", "policy.keybound.v2"}
	}, func(c *Claim) { c.Capabilities = []string{"one", "two", "three"} }} {
		bad := base
		change(&bad)
		if bad.validate() == nil {
			t.Fatal("invalid claim")
		}
	}
	// No actual connection is used by the cryptographic envelope unit tests.
	store, e := NewStore(&sql.DB{}, bytes.Repeat([]byte{37}, 32))
	if e != nil {
		t.Fatal(e)
	}
	plain := []byte("synthetic-private-claim-payload")
	sealed, e := store.seal(plain, "claim/a")
	if e != nil || bytes.Contains(sealed, plain) {
		t.Fatal("private claim envelope", e)
	}
	opened, e := store.open(sealed, "claim/a")
	if e != nil || !bytes.Equal(opened, plain) {
		t.Fatal(e)
	}
	for _, bad := range [][]byte{nil, sealed[:8], append(append([]byte(nil), sealed[:len(sealed)-1]...), sealed[len(sealed)-1]^1)} {
		if _, e = store.open(bad, "claim/a"); e == nil {
			t.Fatal("corrupt envelope accepted")
		}
	}
	if _, e = store.open(sealed, "claim/b"); e == nil {
		t.Fatal("cross-invitation ciphertext reused")
	}
	if _, e = store.seal(make([]byte, 262145), "claim/a"); e == nil {
		t.Fatal("unbounded private payload")
	}
	if _, e = NewStore(nil, make([]byte, 32)); e == nil {
		t.Fatal("nil durable store")
	}
	if _, e = NewStore(&sql.DB{}, make([]byte, 31)); e == nil {
		t.Fatal("invalid envelope key")
	}
	for _, value := range []any{store, base, Receipt{Token: "synthetic-secret"}, Issued{Link: "syn443://synthetic-secret"}, ClaimState{Nonce: "synthetic-secret"}, View{Thumbprint: "synthetic-secret"}} {
		rendered := fmt.Sprintf("%v %#v", value, value)
		if strings.Contains(rendered, "synthetic-secret") || strings.Contains(rendered, base.Code) {
			t.Fatal("secret formatter")
		}
	}
	raw, e := base.EnrollmentRequest()
	if e != nil {
		t.Fatal(e)
	}
	var request map[string]any
	json.Unmarshal(raw, &request)
	if len(request) != 3 || request["code"] != nil {
		t.Fatal("code exported to public device request")
	}
	for i := 0; i < 32; i++ {
		value, e := pair()
		if e != nil || len(value) != 6 || strings.IndexFunc(value, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
			t.Fatal("pairing comparison code", e)
		}
	}
}

func TestInvitationFormattingRedactsPrivateFieldsWithoutChangingWire(t *testing.T) {
	const approvalJSON = `{"id":"invitation-a","version":2,"thumbprint":"synthetic-device","pairCode":"048531"}`
	const envelopeJSON = `{"version":1,"action":"invite.approve","requestId":"synthetic-request","payload":` + approvalJSON + `}`
	const keyJSON = `{"proof":"synthetic-proof","uri":"https://api.example.invalid/v1/invitations/claim","acceptedAt":1800000000}`
	approval := Approval{ID: "invitation-a", Version: 2, Thumbprint: "synthetic-device", PairCode: "048531"}
	envelope := Envelope{Version: 1, Action: "invite.approve", RequestID: "synthetic-request", Payload: json.RawMessage(approvalJSON)}
	key := KeyReceipt{Proof: "synthetic-proof", URI: "https://api.example.invalid/v1/invitations/claim", AcceptedAt: 1800000000}
	receipt := Receipt{Token: "synthetic-token", Proof: key.Proof, Body: []byte(envelopeJSON)}
	claim := Claim{Code: "synthetic-invitation-code"}
	issued := Issued{Link: "syn443://enroll/v1?code=" + claim.Code}
	state := ClaimState{PairCode: approval.PairCode, Nonce: "synthetic-nonce"}
	row := record{PairCode: state.PairCode, Nonce: state.Nonce, ApprovalReceipt: receipt.Body}
	completed := Completion{}
	completed.Session.AccessToken, completed.Session.RefreshToken = "synthetic-access", "synthetic-refresh"
	publication := Publication{Enrollment: []byte("synthetic-enrollment")}
	config := Config{EncryptionKey: "synthetic-key"}

	check := func(label string, value, pointer any, wire string) {
		t.Helper()
		want := label + "([redacted])"
		for _, input := range []any{value, pointer} {
			for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
				if fmt.Sprintf(format, input) != want {
					t.Fatalf("unsafe invitation formatting for %T with %s", input, format)
				}
			}
			if wire != "" {
				if raw, err := json.Marshal(input); err != nil || string(raw) != wire {
					t.Fatalf("changed invitation wire bytes for %T", input)
				}
			}
		}
	}
	req := IssueRequest{Owner: "synthetic-owner", GrantHash: "synthetic-grant"}
	check("InvitationIssueRequest", req, &req, "")
	store := Store{}
	check("InvitationStore", store, &store, "")
	check("InvitationApproval", approval, &approval, approvalJSON)
	check("InvitationEnvelope", envelope, &envelope, envelopeJSON)
	check("InvitationKeyReceipt", key, &key, keyJSON)
	check("InvitationAuthorityReceipt", receipt, &receipt, "")
	check("InvitationClaim", claim, &claim, "")
	check("IssuedInvitation", issued, &issued, "")
	check("InvitationClaimState", state, &state, "")
	check("InvitationView", row, &row, "")
	check("InvitationCompletion", completed, &completed, "")
	check("VerifiedInvitationPublication", publication, &publication, "")
	check("InvitationRuntimeConfig", config, &config, "")
}
