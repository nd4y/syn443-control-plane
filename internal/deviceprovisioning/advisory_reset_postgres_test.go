//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestAdvisoryResetRequiresOnlineExactAuthorityAndSpendsNonceOnce(t *testing.T) {
	n, control, _, _ := layerPublisherFixture(t)
	api, err := catalog.NewAPI(n.api, n.f.v, control.Origin, control.AssuranceACR, false)
	if err != nil {
		t.Fatal(err)
	}
	api.Clock = func() time.Time { return n.f.now }
	const action = "route.health.advisory-reset.authorize"
	const ledger = "system:route-health-advisory-reset:v1"
	device, jkt := n.target.Device, n.target.Thumbprint
	nonce := identity.Hash([]byte("synthetic advisory request"))
	contextDigest := identity.Hash([]byte("synthetic opaque context"))
	payload := func(device, jkt, digest string) map[string]string {
		return map[string]string{"id": device, "jkt": jkt, "contextDigest": digest}
	}
	signedRequest := func(nonce string, payload map[string]string) (*http.Request, string) {
		t.Helper()
		raw, token, proof := configurationCall(t, n, control, action, nonce, payload)
		req := httptest.NewRequest(http.MethodPost, control.Origin+"/v1/control/action", bytes.NewReader(raw))
		req.RemoteAddr = "127.0.0.1:8000"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "DPoP "+token)
		req.Header.Set("DPoP", proof)
		return req, identity.Hash(raw)
	}
	serve := func(req *http.Request) *httptest.ResponseRecorder {
		recorder := httptest.NewRecorder()
		api.ServeHTTP(recorder, req)
		return recorder
	}
	call := func(nonce string, payload map[string]string, wanted int) *httptest.ResponseRecorder {
		t.Helper()
		req, _ := signedRequest(nonce, payload)
		recorder := serve(req)
		if recorder.Code != wanted {
			t.Fatalf("unexpected authorization status: got %d wanted %d", recorder.Code, wanted)
		}
		return recorder
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := fixtureOwner.Exec(query, args...); err != nil {
			t.Fatal("write isolated ACL or ledger fixture", err)
		}
	}
	contents := payload(device, jkt, contextDigest)
	call(nonce, contents, http.StatusForbidden)
	expires := n.f.now.Add(12 * time.Second).Unix()
	exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES($1,$2,'device','*',$3)
	  ON CONFLICT DO NOTHING`, n.actor.ID, action, expires)
	call(nonce, contents, http.StatusForbidden)
	requireWindowGrant(t, n, action, device, time.Unix(expires, 0))
	call(nonce, payload("synthetic-foreign-device", jkt, contextDigest), http.StatusForbidden)
	call(nonce, payload(device, identity.Hash([]byte("synthetic foreign key")), contextDigest), http.StatusForbidden)
	call("synthetic-not-a-canonical-digest", contents, http.StatusBadRequest)
	extra := payload(device, jkt, contextDigest)
	extra["scope"] = "synthetic scope"
	call(nonce, extra, http.StatusBadRequest)
	methods := n.f.v.p.Methods
	n.f.v.p.Methods = nil
	if r := call(nonce, contents, http.StatusForbidden); !bytes.Contains(r.Body.Bytes(), []byte("catalog_reauthentication_required")) {
		t.Fatal("exact device grant did not request fresh MFA")
	}
	n.f.v.p.Methods = methods
	exec(`UPDATE identity_devices SET publication_grant_hash=$2 WHERE id=$1`, device, "synthetic stale grant")
	call(nonce, contents, http.StatusForbidden)
	exec(`UPDATE identity_devices SET publication_grant_hash=$2 WHERE id=$1`, device, n.target.GrantHash)
	first, bodyHash := signedRequest(nonce, contents)
	second, _ := signedRequest(nonce, contents)
	changed, _ := signedRequest(nonce, payload(device, jkt, identity.Hash([]byte("changed context"))))
	changed.Header.Set("DPoP", first.Header.Get("DPoP"))
	if r := serve(changed); r.Code != http.StatusForbidden {
		t.Fatal("different bytes kept the original DPoP authorization", r.Code)
	}
	exec(`INSERT INTO catalog_operations(actor,request_id,action,target,body_hash,response,expires) VALUES
	  ($1,'expired-own',$2,'fixture-device','fixture-hash',decode('00','hex'),$4),
	  ($1,'expired-unrelated','source.list','fixture-source','fixture-hash',decode('00','hex'),$4),
	  ($3,'expired-real-actor',$2,'fixture-device','fixture-hash',decode('00','hex'),$4)`, ledger, action, n.actor.ID, n.f.now.Unix())
	completion := make(chan *httptest.ResponseRecorder, 2)
	go func() { completion <- serve(first) }()
	go func() { completion <- serve(second) }()
	var statuses []int
	for range 2 {
		r := <-completion
		statuses = append(statuses, r.Code)
		if r.Code != http.StatusOK {
			continue
		}
		var receipt struct {
			Device        string `json:"device"`
			Jkt           string `json:"jkt"`
			ContextDigest string `json:"contextDigest"`
			Nonce         string `json:"nonce"`
			BodyHash      string `json:"bodyHash"`
			IssuedAtMs    int64  `json:"issuedAtMs"`
			ExpiresAtMs   int64  `json:"expiresAtMs"`
		}
		if identity.Decode(r.Body.Bytes(), &receipt, true) != nil || receipt.Device != device || receipt.Jkt != jkt ||
			receipt.ContextDigest != contextDigest || receipt.Nonce != nonce || receipt.BodyHash != bodyHash ||
			receipt.IssuedAtMs < n.f.now.UnixMilli() || receipt.ExpiresAtMs != expires*1000 ||
			receipt.ExpiresAtMs <= receipt.IssuedAtMs || receipt.ExpiresAtMs-receipt.IssuedAtMs > 30000 {
			t.Fatal("authorization did not bind the exact body and clipped deadline")
		}
	}
	slices.Sort(statuses)
	if !slices.Equal(statuses, []int{http.StatusOK, http.StatusConflict}) {
		t.Fatal("concurrent duplicate did not issue exactly one authorization", statuses)
	}
	call(nonce, contents, http.StatusConflict)
	call(nonce, payload(device, jkt, identity.Hash([]byte("synthetic another context"))), http.StatusConflict)
	subject := n.f.v.p.Subject
	n.f.v.p.Subject = "second-synthetic-authorized-actor"
	other := identity.Hash([]byte(n.f.v.p.Issuer + "\x00" + n.f.v.p.Subject))
	exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES($1,$2,'device',$3,$4)`,
		other, action, device, expires)
	call(nonce, contents, http.StatusConflict)
	n.f.v.p.Subject = subject

	wantReservation := identity.Hash([]byte(ledger + "\x00" + nonce))
	var spent, unrelated, audits int
	err = fixtureOwner.QueryRow(`SELECT
	  (SELECT count(*) FROM catalog_operations WHERE actor=$1 AND action=$2 AND request_id=$3 AND body_hash=$4),
	  (SELECT count(*) FROM catalog_operations WHERE request_id IN ('expired-unrelated','expired-real-actor')),
	  (SELECT count(*) FROM catalog_audit WHERE actor=$5 AND action=$2 AND target=$6 AND outcome='authorized' AND request_id=$3
	    AND before_hash='' AND after_hash='')`, ledger, action, wantReservation, bodyHash, n.actor.ID, device).
		Scan(&spent, &unrelated, &audits)
	if err != nil || spent != 1 || unrelated != 2 || audits != 1 {
		t.Fatal("authorization did not preserve the exact operation and audit boundary", err)
	}
	var expiredOwn int
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_operations WHERE actor=$1 AND request_id='expired-own'`, ledger).
		Scan(&expiredOwn); err != nil || expiredOwn != 0 {
		t.Fatal("expired reservation was not pruned", err)
	}
	exec(`INSERT INTO catalog_operations(actor,request_id,action,target,body_hash,response,expires)
	  SELECT $1,'fixture-capacity-'||n,$2,'fixture-device','fixture-hash',decode('00','hex'),$3 FROM generate_series(1,255) n`,
		ledger, action, n.f.now.Add(time.Hour).Unix())
	call(identity.Hash([]byte("new protected request")), contents, http.StatusTooManyRequests)
	exec(`UPDATE identity_devices SET active=false WHERE id=$1`, device)
	call(identity.Hash([]byte("revoked device request")), contents, http.StatusForbidden)
}
