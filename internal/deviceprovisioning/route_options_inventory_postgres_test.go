//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic"
)

// A view cannot call an operator, create a command or ask an engine to probe.
type routeOptionsQuietOperator struct{ t *testing.T }

func (f routeOptionsQuietOperator) Epoch(context.Context) (int64, error) {
	f.t.Error("inventory called operator epoch")
	return 0, enrollment.ErrDenied
}
func (f routeOptionsQuietOperator) Request(context.Context, *sql.Tx, RouteDiagnosticOperatorScope, []byte) (RouteDiagnosticOperatorView, error) {
	f.t.Error("inventory admitted a command")
	return RouteDiagnosticOperatorView{}, enrollment.ErrDenied
}
func (f routeOptionsQuietOperator) Revalidate(context.Context, *sql.Tx, RouteDiagnosticOperatorScope, time.Time) error {
	f.t.Error("inventory changed operator authority")
	return enrollment.ErrDenied
}

type routeOptionsInventoryFixture struct {
	n        networkFixture
	c        *ConfigurationControl
	payload  policy.Payload
	envelope []byte
	session  enrollment.Session
	count    int
}

func newRouteOptionsInventoryFixture(t *testing.T) *routeOptionsInventoryFixture {
	t.Helper()
	n := newCheckPlanNetworkFixture(t)
	if err := n.publisher.RunOnce(t.Context(), n.f.now); err != nil {
		t.Fatal(err)
	}
	revision, cipher := retainedCheckPlanPublication(t, n)
	envelope, err := n.publisher.Store.Open(cipher, "publication/v1/"+n.target.Device+"/"+fmt.Sprint(revision))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := policy.VerifyBound(string(envelope), map[string]*ecdsa.PublicKey{"fixture-root": &n.f.key.PublicKey}, n.target.Device, n.target.Thumbprint, n.f.now)
	if err != nil || revision != 2 {
		t.Fatal("actual issued check profile", err)
	}
	store, err := enrollment.NewStore(fixtureControl, bytes.Repeat([]byte{91}, 32))
	if err != nil {
		t.Fatal(err)
	}
	c := &ConfigurationControl{Store: store, Verifier: n.f.v, Origin: "https://control.example.invalid", AssuranceACR: "urn:syn443:loa:2", SupportRouteDiagnostic: routeOptionsQuietOperator{t}}
	if _, err = fixtureOwner.ExecContext(t.Context(), `INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES($1,'support.route-diagnostic.request','device',$2,$3)`, n.actor.ID, n.target.Device, n.f.now.Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	body, code := n.f.deviceCall(t, n.deviceStore, "/v1/invitations/complete", n.claim, identity.Hash([]byte("synthetic route options device completion")))
	var completed invitation.Completion
	if code != http.StatusOK || json.Unmarshal(body, &completed) != nil || completed.Session.DeviceID != n.target.Device {
		t.Fatal("original device completion", code)
	}
	return &routeOptionsInventoryFixture{n: n, c: c, payload: payload, envelope: envelope, session: completed.Session}
}
func (f *routeOptionsInventoryFixture) read(t *testing.T, extra map[string]any) (ConfigurationInventory, error) {
	t.Helper()
	f.count++
	in := map[string]any{"id": f.n.target.Device}
	for k, v := range extra {
		in[k] = v
	}
	raw, token, proof := configurationCall(t, f.n, f.c, "configuration.inventory.get", identity.Hash([]byte(fmt.Sprintf("synthetic route options read %d", f.count))), in)
	value, err := f.c.Dispatch(t.Context(), token, proof, raw, f.n.f.now)
	if err != nil {
		return ConfigurationInventory{}, err
	}
	return value.(ConfigurationInventory), nil
}
func (f *routeOptionsInventoryFixture) report(t *testing.T, outcome string) {
	t.Helper()
	active := f.payload.Revision
	if outcome == "rolled_back" {
		active--
	}
	report := enrollment.ActivationReport{Version: 1, PolicyRevision: f.payload.Revision, EnvelopeHash: identity.Hash(f.envelope), ActivationGeneration: 1, Outcome: outcome, ActivePolicyRevision: active}
	body, _ := json.Marshal(report)
	api := f.n.f.invitationAPI(t, f.n.deviceStore)
	target := api.Origin + "/v1/device/policy/status"
	req := httptest.NewRequest(http.MethodPost, target, bytes.NewReader(body))
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "DPoP "+f.session.AccessToken)
	req.Header.Set("DPoP", signedMethod(t, f.n.f.phone, http.MethodPost, target, f.session.AccessToken, f.session.Nonce, body, f.n.f.now))
	response := httptest.NewRecorder()
	api.ServeHTTP(response, req)
	if response.Code != http.StatusNoContent {
		t.Fatal("actual device activation report", response.Code)
	}
}

func TestAssignedRouteOptionsInventoryUsesActualPublisherAndAuthenticatedActivation(t *testing.T) {
	f := newRouteOptionsInventoryFixture(t)
	var raw []byte
	if err := fixtureOwner.QueryRowContext(t.Context(), `SELECT publication_view->'routeDiagnosticOptions' FROM identity_devices WHERE id=$1`, f.n.target.Device).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	s, err := supportdiagnostic.DecodeRouteOptionsSnapshot(raw, f.n.target.Device, f.n.target.Thumbprint, f.payload.Revision, f.n.f.now)
	if err != nil || len(s.Options) != 1 || s.Options[0].CheckCount != 4 || s.ContentHash != f.payload.ContentHash {
		t.Fatal("publisher-owned projection", err)
	}
	view, err := f.read(t, map[string]any{"includeRouteDiagnosticOptions": true})
	if err != nil || view.RouteDiagnosticOptions == nil || view.RouteDiagnosticOptions.State != "unavailable" {
		t.Fatal("unreported issuance became selectable", err)
	}
	f.report(t, "committed")
	view, err = f.read(t, map[string]any{"includeRouteDiagnosticOptions": true})
	if err != nil || view.RouteDiagnosticOptions == nil || view.RouteDiagnosticOptions.State != "available" || !view.RouteDiagnosticOptions.Complete ||
		len(view.RouteDiagnosticOptions.Options) != 1 || view.RouteDiagnosticOptions.Options[0] != s.Options[0] || view.RouteDiagnosticOptions.ValidUntilMs > f.payload.OfflineUntilMs ||
		view.RouteDiagnosticOptions.Options[0].RouteRef.ContentHash == view.Hash {
		t.Fatal("actual current profile projection", err)
	}
	projected, _ := json.Marshal(view.RouteDiagnosticOptions)
	for _, private := range []string{"proxy.example.invalid", "country.example.invalid", "192.0.2.9", "leaves", "password"} {
		if bytes.Contains(projected, []byte(private)) {
			t.Fatal("route inventory exposed probe or credential")
		}
	}
	ordinary, err := f.read(t, nil)
	if err != nil || ordinary.RouteDiagnosticOptions != nil {
		t.Fatal("ordinary inventory shape changed", err)
	}
	wire, _ := json.Marshal(ordinary)
	if bytes.Contains(wire, []byte("routeDiagnosticOptions")) {
		t.Fatal("new metadata escaped opt-in")
	}
	_, after := retainedCheckPlanPublication(t, f.n)
	plain, err := f.n.publisher.Store.Open(after, "publication/v1/"+f.n.target.Device+"/"+fmt.Sprint(f.payload.Revision))
	if err != nil || !bytes.Equal(plain, f.envelope) {
		t.Fatal("inventory rewrote ordinary publication", err)
	}
}

func TestAssignedRouteOptionsInventoryRequiresExactRequestAndInventoryGrants(t *testing.T) {
	f := newRouteOptionsInventoryFixture(t)
	f.report(t, "committed")
	if _, err := fixtureOwner.ExecContext(t.Context(), `DELETE FROM catalog_acl WHERE actor=$1 AND action='support.route-diagnostic.request'`, f.n.actor.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.read(t, map[string]any{"includeRouteDiagnosticOptions": true}); err == nil {
		t.Fatal("wildcard inventory grant substituted for exact request grant")
	}
	if _, err := f.read(t, nil); err != nil {
		t.Fatal("ordinary wildcard inventory was removed", err)
	}
	if _, err := fixtureOwner.ExecContext(t.Context(), `DELETE FROM catalog_acl WHERE actor=$1`, f.n.actor.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := fixtureOwner.ExecContext(t.Context(), `INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES($1,'support.route-diagnostic.request','device',$2,$3)`, f.n.actor.ID, f.n.target.Device, f.n.f.now.Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.read(t, map[string]any{"includeRouteDiagnosticOptions": true}); err == nil {
		t.Fatal("request grant substituted for inventory read")
	}
	if _, err := fixtureOwner.ExecContext(t.Context(), `INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES($1,'configuration.drafts.read','device',$2,$3)`, f.n.actor.ID, f.n.target.Device, f.n.f.now.Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	if view, err := f.read(t, map[string]any{"includeRouteDiagnosticOptions": true}); err != nil || view.RouteDiagnosticOptions == nil || view.RouteDiagnosticOptions.State != "available" {
		t.Fatal("exact independent grants did not permit view", err)
	}
	if _, err := f.read(t, map[string]any{"id": "foreign-synthetic-device", "includeRouteDiagnosticOptions": true}); err == nil {
		t.Fatal("foreign recipient read")
	}
	for _, value := range []any{false, nil, "true", 1} {
		if _, err := f.read(t, map[string]any{"includeRouteDiagnosticOptions": value}); err == nil {
			t.Fatal("nontrue optional field accepted")
		}
	}
	f.c.SupportRouteDiagnostic = nil
	if _, err := f.read(t, map[string]any{"includeRouteDiagnosticOptions": true}); err == nil {
		t.Fatal("disabled module returned options")
	}
}

func TestAssignedRouteOptionsInventoryHidesRollbackStaleAndExpiredSnapshots(t *testing.T) {
	for _, mode := range []string{"rollback", "degraded", "new-issuance", "expired", "grant-changed", "foreign-role"} {
		t.Run(mode, func(t *testing.T) {
			f := newRouteOptionsInventoryFixture(t)
			outcome := "committed"
			if mode == "rollback" {
				outcome = "rolled_back"
			}
			if mode == "degraded" {
				outcome = "degraded"
			}
			f.report(t, outcome)
			switch mode {
			case "new-issuance":
				if _, err := fixtureOwner.ExecContext(t.Context(), `UPDATE identity_devices SET refresh_after=0,retry_after=0 WHERE id=$1`, f.n.target.Device); err != nil {
					t.Fatal(err)
				}
				if err := f.n.publisher.RunOnce(t.Context(), f.n.f.now.Add(time.Second)); err != nil {
					t.Fatal(err)
				}
				f.n.f.now = f.n.f.now.Add(time.Second)
			case "expired":
				f.n.f.now = time.UnixMilli(f.payload.OfflineUntilMs)
			case "grant-changed":
				if _, err := fixtureOwner.ExecContext(t.Context(), `UPDATE identity_accounts SET grant_hash=$2 WHERE owner=$1`, f.n.target.Owner, identity.Hash([]byte("synthetic replacement grant"))); err != nil {
					t.Fatal(err)
				}
			case "foreign-role":
				var err error
				f.c.Store, err = enrollment.NewStore(fixtureOwner, bytes.Repeat([]byte{91}, 32))
				if err != nil {
					t.Fatal(err)
				}
			}
			view, err := f.read(t, map[string]any{"includeRouteDiagnosticOptions": true})
			if mode == "degraded" {
				if err != nil || view.RouteDiagnosticOptions == nil || view.RouteDiagnosticOptions.State != "available" {
					t.Fatal("eligible degraded publication hidden", err)
				}
			} else if mode == "expired" || mode == "foreign-role" {
				if err == nil {
					t.Fatal("expired or foreign authorization accepted")
				}
			} else if err != nil || view.RouteDiagnosticOptions == nil || view.RouteDiagnosticOptions.State != "unavailable" || len(view.RouteDiagnosticOptions.Options) != 0 {
				t.Fatal("stale profile was not explicitly unavailable", err)
			}
		})
	}
}
