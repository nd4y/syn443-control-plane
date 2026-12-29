//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
)

func TestSQLInvitationConsoleActionsRequireValidReadVersionAndCurrentAuthority(t *testing.T) {
	f := newFixture(t)
	_, _, deviceStore := f.bridge(t)
	phone := f.invitationAPI(t, deviceStore)
	store, err := catalog.NewStore(fixtureControl, bytes.Repeat([]byte{49}, 32))
	if err != nil {
		t.Fatal(err)
	}
	api, err := catalog.NewAPI(store, f.v, f.admin.ControlOrigin, f.admin.AssuranceACR, false)
	if err != nil {
		t.Fatal(err)
	}
	api.Clock = func() time.Time { return f.now }
	api.Invitations = InvitationCatalogDispatch(f.admin)

	// Keep the operator eligible for catalog admission even when a particular
	// mutation is forbidden. Only the invitation service can decide that grant.
	actor := identity.Hash([]byte(f.v.p.Issuer + "\x00" + f.v.p.Subject))
	result, err := fixtureOwner.ExecContext(t.Context(), `UPDATE catalog_acl
	 SET action='invitations.read',target_kind='user',target_id=$2
	 WHERE actor=$1 AND action='*' AND target_kind='*' AND target_id='*'`, actor, f.owner)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		t.Fatal("expected one initial fixture grant")
	}

	uri := f.admin.ControlOrigin + "/v1/control/action"
	sequence := 0
	call := func(action string, payload any, want int, code string) []byte {
		t.Helper()
		sequence++
		raw, err := json.Marshal(map[string]any{
			"version": 1, "action": action, "requestId": fmt.Sprintf("00000000-0000-4000-8000-%012d", sequence), "payload": payload,
		})
		if err != nil {
			t.Fatal("cannot encode invitation action")
		}
		req := httptest.NewRequest(http.MethodPost, uri, bytes.NewReader(raw))
		req.RemoteAddr = "127.0.0.1:8000"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "DPoP "+token)
		req.Header.Set("DPoP", signed(t, f.key, uri, token, "", raw, f.now))
		w := httptest.NewRecorder()
		api.ServeHTTP(w, req)
		if w.Code != want || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: unexpected response, HTTP %d, wanted %d", action, w.Code, want)
		}
		if code != "" {
			var failure map[string]string
			if identity.Decode(w.Body.Bytes(), &failure, true) != nil || len(failure) != 1 || failure["code"] != code {
				t.Fatalf("%s: expected only %s", action, code)
			}
		}
		return w.Body.Bytes()
	}
	authorize := func(action, grant string, payload any) {
		t.Helper()
		call(action, payload, http.StatusForbidden, "catalog_denied")
		f.v.p.AuthTime = f.now.Unix() - 600
		call(action, payload, http.StatusForbidden, "catalog_denied")
		if _, err := fixtureOwner.ExecContext(t.Context(), `INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires)
		 VALUES($1,$2,'user',$3,$4)`, actor, grant, f.owner, f.now.Unix()+3600); err != nil {
			t.Fatal(err)
		}
		call(action, payload, http.StatusForbidden, "catalog_reauthentication_required")
		f.v.p.AuthTime = f.now.Unix()
	}

	expires := f.now.Unix() + 600
	issue := map[string]any{"owner": f.owner, "grantHash": f.grant, "expires": expires, "serviceId": "service-a", "bootstrapRevision": 1}
	authorize("invite.issue", "invitations.issue", issue)
	var issuedCount int
	if err := fixtureOwner.QueryRowContext(t.Context(), `SELECT count(*) FROM managed_invitations WHERE owner=$1`, f.owner).Scan(&issuedCount); err != nil || issuedCount != 0 {
		t.Fatal("denied issue created an invitation")
	}
	var issued invitation.Issued
	raw := call("invite.issue", issue, http.StatusOK, "")
	if identity.Decode(raw, &issued, true) != nil || issued.Version != 1 || issued.Expires != expires || len(issued.ID) != 43 {
		t.Fatal("invalid invitation issue receipt")
	}
	read := map[string]any{"id": issued.ID, "version": 1}
	want := invitation.View{ID: issued.ID, Owner: f.owner, Version: 1, Expires: expires, State: "issued"}
	checkView := func(action string, payload any) {
		t.Helper()
		body := call(action, payload, http.StatusOK, "")
		var view invitation.View
		if identity.Decode(body, &view, true) != nil || view != want {
			t.Fatalf("%s: expected a closed %s view at version %d", action, want.State, want.Version)
		}
	}
	call("invite.get", map[string]any{"id": issued.ID, "version": 0}, http.StatusBadRequest, "catalog_invalid")
	checkView("invite.get", read)

	// Only the phone sees the pairing code. Prove the claim using the signed link.
	origin, claim := f.decodeClaim(t, issued)
	claimURI := origin + "/v1/invitations/claim"
	req := httptest.NewRequest(http.MethodPost, claimURI, bytes.NewReader(claim))
	req.RemoteAddr = "127.0.0.1:8001"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("DPoP", signed(t, f.phone, claimURI, "", "", claim, f.now))
	w := httptest.NewRecorder()
	phone.ServeHTTP(w, req)
	var state invitation.ClaimState
	if w.Code != http.StatusOK || identity.Decode(w.Body.Bytes(), &state, true) != nil || state.ID != issued.ID ||
		state.State != "pending_approval" || state.Version != 2 || len(state.PairCode) != 6 {
		t.Fatal("phone claim did not reserve the issued invitation")
	}
	thumb, err := identity.PublicJWK(&f.phone.PublicKey).Thumbprint()
	if err != nil {
		t.Fatal(err)
	}
	want.State, want.Version, want.Thumbprint = state.State, state.Version, thumb
	// A fixed positive read version must follow the live version even without fresh MFA.
	f.v.p.AuthTime = f.now.Unix() - 600
	checkView("invite.get", read)
	f.v.p.AuthTime = f.now.Unix()
	approval := map[string]any{"id": issued.ID, "version": want.Version, "thumbprint": thumb, "pairCode": state.PairCode}
	authorize("invite.approve", "invitations.approve", approval)
	approval["version"] = issued.Version
	call("invite.approve", approval, http.StatusConflict, "catalog_revision_conflict")
	checkView("invite.get", read)
	var failures int
	if err := fixtureOwner.QueryRowContext(t.Context(), `SELECT cardinality(pair_failure_requests) FROM managed_invitations WHERE id=$1`, issued.ID).Scan(&failures); err != nil || failures != 0 {
		t.Fatal("denied or stale approval consumed a pairing attempt")
	}
	approval["version"] = want.Version
	want.State, want.Version = "provisioning", 3
	checkView("invite.approve", approval)
	checkView("invite.get", read)

	revoke := map[string]any{"id": issued.ID, "version": want.Version}
	authorize("invite.revoke", "invitations.revoke", revoke)
	call("invite.revoke", map[string]any{"id": issued.ID, "version": state.Version}, http.StatusConflict, "catalog_revision_conflict")
	checkView("invite.get", read)
	want.State, want.Version = "revoked", 4
	checkView("invite.revoke", revoke)
	checkView("invite.get", read)
}
