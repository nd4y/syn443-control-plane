//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

func layerPublisherFixture(t *testing.T) (networkFixture, *ConfigurationControl, LayerProposal, *ConfigurationPublisher) {
	t.Helper()
	return layerPublisherForNetwork(t, newNetworkFixture(t))
}

func layerPublisherForNetwork(t *testing.T, n networkFixture) (networkFixture, *ConfigurationControl, LayerProposal, *ConfigurationPublisher) {
	t.Helper()
	n, c, p, s := configurationWorkForNetwork(t, n)
	if e := n.publisher.RunOnce(context.Background(), n.f.now); e != nil {
		t.Fatal(e)
	}
	return n, c, p, &ConfigurationPublisher{Store: s.Store, Sources: n.authority.Sources, Verifier: c.Verifier, Origin: c.Origin, AssuranceACR: c.AssuranceACR, Key: n.f.key, KeyID: "fixture-root", Roots: map[string]*ecdsa.PublicKey{"fixture-root": &n.f.key.PublicKey}}
}

func prepareLayerPreview(t *testing.T, n networkFixture, c *ConfigurationControl, p LayerProposal, publisher *ConfigurationPublisher, operation string) ConfigurationPreviewResult {
	t.Helper()
	q := queueConfigurationWork(t, n, c, p, operation)
	if e := publisher.RunOnce(context.Background(), n.f.now); e != nil {
		t.Fatal(e)
	}
	var state string
	var raw []byte
	if e := fixtureOwner.QueryRow(`SELECT state,result FROM managed_configuration_requests WHERE id=$1`, q.ID).Scan(&state, &raw); e != nil || state != "ready" {
		t.Fatal("preview result", e)
	}
	var r ConfigurationPreviewResult
	if identity.DecodeConfiguration(raw, &r) != nil || r.PreviewID != q.ID {
		t.Fatal("preview output")
	}
	if _, e := configuration.VerifyPreview(context.Background(), r.Ticket, publisher.Roots, c.Origin, n.actor.ID, n.f.now.Add(time.Second)); e != nil {
		t.Fatal("independent signature", e)
	}
	return r
}

func requireStoredPublicationReview(t *testing.T, store *enrollment.Store, id string) *publicationReview {
	t.Helper()
	var encrypted []byte
	if err := fixtureOwner.QueryRow(`SELECT review FROM managed_configuration_previews WHERE id=$1`, id).Scan(&encrypted); err != nil {
		t.Fatal("read stored publication review", err)
	}
	var review publicationReview
	raw, err := store.Open(encrypted, publicationReviewAAD(id))
	if err != nil || identity.DecodeConfiguration(raw, &review) != nil || json.Valid(encrypted) {
		t.Fatal("missing stored publication review")
	}
	return &review
}

func TestConfigurationPreviewReviewSupportsPreviousSchema(t *testing.T) {
	n, c, proposal, publisher := layerPublisherFixture(t)
	if _, err := fixtureOwner.Exec(`ALTER TABLE managed_configuration_previews DROP COLUMN review`); err != nil {
		t.Fatal("prepare preceding disposable schema", err)
	}
	restored := false
	restore := func() {
		if !restored {
			if _, err := fixtureOwner.Exec(ConfigurationSchema); err != nil {
				t.Fatal("restore latest disposable schema", err)
			}
			restored = true
		}
	}
	t.Cleanup(restore)

	old := prepareLayerPreview(t, n, c, proposal, publisher, "previous schema preview")
	raw, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	readWeb := func() {
		t.Helper()
		ctx := context.Background()
		tx, err := c.Store.DB.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		view := ConfigurationRequestView{ID: old.PreviewID, State: "ready", Result: raw}
		review, err := c.webReview(ctx, tx, n.actor.ID, view, proposal.TargetKind, proposal.TargetID, func() time.Time { return n.f.now })
		if err != nil || len(review) != 0 {
			t.Fatal("legacy preview should stay readable without the optional review", err)
		}
	}
	readWeb()
	restore()
	readWeb()

	fresh := prepareLayerPreview(t, n, c, proposal, publisher, "current schema preview")
	if review := requireStoredPublicationReview(t, publisher.Store, fresh.PreviewID); len(review.Assignments) != 1 {
		t.Fatal("adding the review column did not enable new opt-in previews")
	}
}

func queueLayerPublish(t *testing.T, n networkFixture, c *ConfigurationControl, r ConfigurationPreviewResult, operation string) ConfigurationRequestView {
	t.Helper()
	raw, token, proof := configurationCall(t, n, c, "configuration.publish", identity.Hash([]byte(operation)), configurationPublishInput{r.PreviewID, r.Ticket})
	v, e := c.Dispatch(context.Background(), token, proof, raw, n.f.now)
	if e != nil {
		t.Fatal(e)
	}
	return v.(ConfigurationRequestView)
}

func TestConfigurationPublisherProducesAndAtomicallyPublishesActualCompiledLayers(t *testing.T) {
	n, c, p, publisher := layerPublisherFixture(t)
	r := prepareLayerPreview(t, n, c, p, publisher, "real preview")
	for _, table := range []string{"managed_configuration_heads", "managed_configuration_layer_versions", "managed_configuration_assignments"} {
		var count int
		if e := fixtureOwner.QueryRow(`SELECT count(*) FROM ` + table).Scan(&count); e != nil || count != 0 {
			t.Fatal("preview secretly published", table, e)
		}
	}
	q := queueLayerPublish(t, n, c, r, "real publish")
	if e := publisher.RunOnce(context.Background(), n.f.now.Add(time.Second)); e != nil {
		t.Fatal(e)
	}
	var state string
	var raw []byte
	if e := fixtureOwner.QueryRow(`SELECT state,result FROM managed_configuration_requests WHERE id=$1`, q.ID).Scan(&state, &raw); e != nil || state != "published" {
		t.Fatal("publication receipt", e)
	}
	if strings.Contains(string(raw), "applied") || strings.Contains(string(raw), "active") {
		t.Fatal("desired publication invented device ACK")
	}
	var result struct {
		Heads []ConfigurationPublishedHead `json:"heads"`
	}
	if json.Unmarshal(raw, &result) != nil || len(result.Heads) != 1 || result.Heads[0].Device != n.target.Device || result.Heads[0].Revision != 1 || result.Heads[0].Hash != r.Preview.DraftHash {
		t.Fatal("heads")
	}
	var globals, assignments int
	if e := fixtureOwner.QueryRow(`SELECT count(*) FROM managed_configuration_layer_versions`).Scan(&globals); e != nil || globals != 1 {
		t.Fatal("global version", e)
	}
	if e := fixtureOwner.QueryRow(`SELECT count(*) FROM managed_configuration_assignments WHERE device=$1 AND configuration_revision=1`, n.target.Device).Scan(&assignments); e != nil || assignments != 1 {
		t.Fatal("actual assignments", e)
	}
	reader := &SQLNetworkLayers{Store: publisher.Store, ControlOrigin: c.Origin, Roots: publisher.Roots}
	// Long-lived approval works after the short preview/MFA interval, with live
	// source/account/assignment fences; no API-ready boolean is consulted.
	a := &NetworkAuthority{Sources: publisher.Sources, Layers: reader}
	target := n.target
	target.CurrentRevision = 1
	prepared, e := a.Prepare(context.Background(), target, n.f.now.Add(10*time.Minute))
	if e != nil || !strings.Contains(string(prepared.EngineConfig), "proxy.example.invalid") {
		t.Fatal("independent approved reader composition", e)
	}
	tx, e := fixtureSigner.Begin()
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	if e = prepared.Fence.Lock(context.Background(), tx, n.f.now.Add(10*time.Minute)); e != nil {
		t.Fatal("final publication fence", e)
	}
	if e = tx.Rollback(); e != nil {
		t.Fatal(e)
	}
	// Lost acknowledgement: exact operation returns its durable receipt and
	// does not mint a second configuration revision or another global body.
	again := queueLayerPublish(t, n, c, r, "real publish")
	if again.ID != q.ID || again.State != "published" || string(again.Result) != string(raw) {
		t.Fatal("lost ACK not idempotent")
	}
	if e = publisher.RunOnce(context.Background(), n.f.now.Add(2*time.Second)); e != nil {
		t.Fatal("idle", e)
	}
	if strings.Contains(fmt.Sprintf("%v %#v %v %#v", publisher, publisher, r, r), n.target.Device) {
		t.Fatal("diagnostic leaked configuration scope")
	}
}

func TestConfigurationPublisherCrossRealmAdminPreservesDeviceIdentity(t *testing.T) {
	n, c, proposal, publisher := layerPublisherFixture(t)
	ctx := context.Background()
	var originalOwner, originalKey, originalIssuer, originalGrant string
	var originalRequest []byte
	if e := fixtureOwner.QueryRow(`SELECT d.owner,d.jkt,d.request_body,a.issuer,a.grant_hash FROM identity_devices d JOIN identity_accounts a ON a.owner=d.owner WHERE d.id=$1`, n.target.Device).Scan(&originalOwner, &originalKey, &originalRequest, &originalIssuer, &originalGrant); e != nil {
		t.Fatal(e)
	}
	oidc := newConfigurationAdminOIDCFixture(t)
	runtime := runtimeConfiguration(t)
	runtime.Issuer, runtime.ControlOrigin = oidc.adminIssuer, c.Origin
	public, e := x509.MarshalPKIXPublicKey(&n.f.key.PublicKey)
	if e != nil {
		t.Fatal(e)
	}
	runtime.Roots = map[string]string{"fixture-root": base64.StdEncoding.EncodeToString(public)}
	admins, e := runtime.AdminVerifier(ctx, oidc.server.Client().Transport)
	if e != nil {
		t.Fatal(e)
	}
	if originalIssuer == runtime.Issuer || originalOwner != enrollment.Owner(originalIssuer, "synthetic-user") || originalOwner == enrollment.Owner(runtime.Issuer, "synthetic-user") {
		t.Fatal("fixture did not retain a separately bound device realm")
	}
	// Seed the existing SQL fixture's exact admin actor in its independent realm.
	// No account, device, source ownership, key or grant is changed by this setup.
	actor := enrollment.Owner(runtime.Issuer, n.f.v.p.Subject)
	if actor == n.actor.ID {
		t.Fatal("independent realms aliased their administrative actor")
	}
	if _, e = fixtureOwner.Exec(`UPDATE catalog_acl SET actor=$1 WHERE actor=$2`, actor, n.actor.ID); e != nil {
		t.Fatal(e)
	}
	n.actor.ID = actor
	c.Verifier, publisher.Verifier = admins, admins
	publisher.Roots, e = runtime.PublicRoots()
	if e != nil {
		t.Fatal(e)
	}
	thumb, e := identity.PublicJWK(&n.f.key.PublicKey).Thumbprint()
	if e != nil {
		t.Fatal(e)
	}
	access := oidc.token(t, runtime.Issuer, runtime.ClientIDs[0], n.f.v.p.Subject, thumb, n.f.now)
	// The publisher advances its supplied epoch by actual monotonic work time.
	// Requests and subsequent readback must use that same advancing test clock,
	// rather than verify a freshly issued ticket at its earlier call-start time.
	clockStarted := time.Now()
	current := func() time.Time { return n.f.now.Add(time.Since(clockStarted)) }
	dispatch := func(action, operation string, payload any) ConfigurationRequestView {
		t.Helper()
		body, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(invitation.Envelope{Version: 1, Action: action, RequestID: identity.Hash([]byte(operation)), Payload: body})
		if err != nil {
			t.Fatal(err)
		}
		at := current()
		proof := signed(t, n.f.key, c.Origin+"/v1/control/action", access, "", raw, at)
		result, err := c.Dispatch(ctx, access, proof, raw, at)
		if err != nil {
			t.Fatal("actual cross-realm administrative action denied", err)
		}
		return result.(ConfigurationRequestView)
	}
	queued := dispatch("configuration.preview.request", "cross-realm preview", configurationPreviewInput{proposal})
	if e = publisher.RunOnce(ctx, current()); e != nil {
		t.Fatal(e)
	}
	var state string
	var raw []byte
	if e = fixtureOwner.QueryRow(`SELECT state,result FROM managed_configuration_requests WHERE id=$1`, queued.ID).Scan(&state, &raw); e != nil || state != "ready" {
		t.Fatal("independent admin preview did not complete", e)
	}
	var preview ConfigurationPreviewResult
	if identity.DecodeConfiguration(raw, &preview) != nil || preview.Preview.Actor != actor || len(preview.Preview.Recipients) != 1 || preview.Preview.Recipients[0].Owner != originalOwner || preview.Preview.Recipients[0].Thumbprint != originalKey || preview.Preview.Recipients[0].GrantHash != originalGrant {
		t.Fatal("admin identity substituted device recipient authority")
	}
	if _, e = configuration.VerifyPreview(ctx, preview.Ticket, publisher.Roots, c.Origin, actor, time.UnixMilli(preview.Preview.IssuedAtMs-1)); !errors.Is(e, configuration.ErrInvalid) {
		t.Fatal("preview was accepted before its signed issuance time")
	}
	if _, e = configuration.VerifyPreview(ctx, preview.Ticket, publisher.Roots, c.Origin, actor, current()); e != nil {
		t.Fatal("actual cross-realm preview signature rejected", e)
	}
	queued = dispatch("configuration.publish", "cross-realm publish", configurationPublishInput{preview.PreviewID, preview.Ticket})
	if e = publisher.RunOnce(ctx, current()); e != nil {
		t.Fatal(e)
	}
	if e = fixtureOwner.QueryRow(`SELECT state FROM managed_configuration_requests WHERE id=$1`, queued.ID).Scan(&state); e != nil || state != "published" {
		t.Fatal("actual cross-realm configuration was not published", e)
	}
	// Renew through the ordinary device publisher and approved-artifact reader,
	// after the short admin token has expired. Device grant authority stays put.
	n.publisher.Configurations = &NetworkAuthority{Sources: publisher.Sources, Layers: &SQLNetworkLayers{Store: publisher.Store, ControlOrigin: c.Origin, Roots: publisher.Roots}}
	renewedAt := n.f.now.Add(10 * time.Minute)
	if e = n.publisher.RunOnce(ctx, renewedAt); e != nil {
		t.Fatal(e)
	}
	var owner, key, issuer, grant string
	var request, ciphertext []byte
	var revision, sourceRevision int64
	if e = fixtureOwner.QueryRow(`SELECT d.owner,d.jkt,d.request_body,a.issuer,a.grant_hash,d.revision,d.publication,d.publication_source_revision FROM identity_devices d JOIN identity_accounts a ON a.owner=d.owner WHERE d.id=$1`, n.target.Device).Scan(&owner, &key, &request, &issuer, &grant, &revision, &ciphertext, &sourceRevision); e != nil {
		t.Fatal(e)
	}
	if owner != originalOwner || key != originalKey || issuer != originalIssuer || grant != originalGrant || !bytes.Equal(request, originalRequest) || revision != 2 || sourceRevision != 1 {
		t.Fatal("administrative publication changed device enrollment or bypassed its approved head")
	}
	plain, e := n.publisher.Store.Open(ciphertext, "publication/v1/"+n.target.Device+"/"+fmt.Sprint(revision))
	if e != nil {
		t.Fatal(e)
	}
	verified, e := policy.VerifyBound(string(plain), publisher.Roots, n.target.Device, originalKey, renewedAt)
	if e != nil || verified.Revision != 2 || verified.TargetDevice != n.target.Device || verified.KeyThumbprint != originalKey {
		t.Fatal("ordinary device publisher did not issue a key-bound policy", e)
	}
	engine, e := base64.RawURLEncoding.DecodeString(verified.EngineConfigB64)
	if e != nil || !strings.Contains(string(engine), "proxy.example.invalid") {
		t.Fatal("published device policy substituted the approved source graph")
	}
}

func TestConfigurationPublisherRejectsChangedDependenciesACLAndImpact(t *testing.T) {
	for _, kind := range []string{"source", "acl", "account", "device", "impact", "expired", "wrong-key"} {
		t.Run(kind, func(t *testing.T) {
			n, c, p, publisher := layerPublisherFixture(t)
			if kind == "impact" {
				p.TargetKind = "user"
				p.TargetID = n.target.Owner
			}
			r := prepareLayerPreview(t, n, c, p, publisher, "preview before "+kind)
			q := queueLayerPublish(t, n, c, r, "publish after "+kind)
			exec := func(query string, args ...any) {
				t.Helper()
				if _, e := fixtureOwner.Exec(query, args...); e != nil {
					t.Fatal(e)
				}
			}
			switch kind {
			case "source":
				changed := n.source
				changed.Name = "Changed source metadata"
				changed.State, changed.AccessState, changed.ActiveSnapshot, changed.CandidateSnapshot = "", "", "", ""
				changed.LastSync, changed.NextSync, changed.LastResourceRevision = 0, 0, 0
				if _, e := n.api.PutSource(context.Background(), n.actor, changed, catalog.SecretPatch{Operation: "keep"}, "change-source", n.f.now); e != nil {
					t.Fatal(e)
				}
			case "acl":
				exec(`DELETE FROM catalog_acl WHERE actor=$1`, n.actor.ID)
			case "account":
				exec(`UPDATE identity_accounts SET enabled=false WHERE owner=$1`, n.target.Owner)
			case "device":
				exec(`UPDATE identity_devices SET active=false WHERE id=$1`, n.target.Device)
			case "impact":
				seedConfigurationDevice(t, storedLayersFixture{n: n}, "new-device", true)
			case "wrong-key":
				publisher.Roots = map[string]*ecdsa.PublicKey{}
			}
			at := n.f.now.Add(time.Second)
			if kind == "expired" {
				at = n.f.now.Add(181 * time.Second)
			}
			if e := publisher.RunOnce(context.Background(), at); e == nil && kind != "expired" {
				t.Fatal("changed authority accepted", kind)
			}
			var count int
			if e := fixtureOwner.QueryRow(`SELECT count(*) FROM managed_configuration_heads`).Scan(&count); e != nil || count != 0 {
				t.Fatal("partial head", e)
			}
			if e := fixtureOwner.QueryRow(`SELECT count(*) FROM managed_configuration_layer_versions`).Scan(&count); e != nil || count != 0 {
				t.Fatal("partial global version", e)
			}
			var state string
			if e := fixtureOwner.QueryRow(`SELECT state FROM managed_configuration_requests WHERE id=$1`, q.ID).Scan(&state); e != nil || state != "rejected" && state != "expired" {
				t.Fatal("failure not bounded", state, e)
			}
		})
	}
}

func TestConfigurationProducerShortDeadlineRollsBackActualSQLAndQueue(t *testing.T) {
	n, c, p, s := configurationWorkFixture(t)
	q := queueConfigurationWork(t, n, c, p, "short producer deadline")
	w, e := s.claim(context.Background(), n.f.now)
	if e != nil {
		t.Fatal(e)
	}
	called := false
	e = s.commitGuarded(context.Background(), w, n.f.now, n.f.now.Add(25*time.Millisecond).UnixMilli(), func(ctx context.Context, tx *sql.Tx, _ time.Time, _ invitation.Envelope) (json.RawMessage, error) {
		called = true
		if _, e := tx.ExecContext(ctx, `UPDATE identity_devices SET refresh_after=37 WHERE id=$1`, n.target.Device); e != nil {
			return nil, e
		}
		time.Sleep(35 * time.Millisecond)
		return json.RawMessage(`{"fixtureOnly":true}`), nil
	})
	if e == nil {
		t.Fatal("producer expiration accepted")
	}
	var state string
	var marker int64
	if e = fixtureOwner.QueryRow(`SELECT state FROM managed_configuration_requests WHERE id=$1`, q.ID).Scan(&state); e != nil || state != "running" {
		t.Fatal("late receipt", e)
	}
	if e = fixtureOwner.QueryRow(`SELECT refresh_after FROM identity_devices WHERE id=$1`, n.target.Device).Scan(&marker); e != nil || marker == 37 {
		t.Fatal("expired SQL did not roll back", e)
	}
	_ = called // A slow CI runner may expire before admission; both are safe.
	if e = s.reject(context.Background(), w, n.f.now, "private free text"); !errors.Is(e, enrollment.ErrDenied) {
		t.Fatal("unbounded error code accepted", e)
	}
}

func TestConfigurationPublisherSharedUpdateAndAssignmentReplacement(t *testing.T) {
	n, c, p, publisher := layerPublisherFixture(t)
	r := prepareLayerPreview(t, n, c, p, publisher, "initial shared preview")
	queueLayerPublish(t, n, c, r, "initial shared publish")
	if e := publisher.RunOnce(context.Background(), n.f.now.Add(time.Second)); e != nil {
		t.Fatal(e)
	}
	n.f.now = n.f.now.Add(2 * time.Second)
	p.Bundles[0].BaseRevision = 1
	p.Bundles[0].BaseHash = r.Preview.DraftHash
	// Unchanged template rows are reused, not illegally UPDATEd in place.
	p.Bundles[0].Layers = append(p.Bundles[0].Layers, configuration.Layer{Kind: "device", ID: n.target.Device, Revision: 1, Changes: []configuration.Change{{Path: "/network/dnsStrategy", Operation: "set", Value: json.RawMessage(`"ipv4_only"`)}}})
	r = prepareLayerPreview(t, n, c, p, publisher, "device override preview")
	review := requireStoredPublicationReview(t, publisher.Store, r.PreviewID)
	if len(review.Layers) != 1 || review.Layers[0].Kind != "device" ||
		review.Layers[0].BeforeRevision != 0 || review.Layers[0].AfterRevision != 1 ||
		len(review.Layers[0].Fields) != 1 ||
		review.Layers[0].Fields[0] != (publicationFieldReview{Section: "network/dnsStrategy", Before: "absent", After: "ipv4_only"}) {
		t.Fatal("first override preview included unchanged inherited layers or omitted its diff")
	}
	if len(review.Assignments) != 1 ||
		review.Assignments[0] != (publicationAssignmentReview{Device: n.target.Device, Before: 1, After: 2, Added: 1}) {
		t.Fatal("first override preview did not report its new assignment")
	}
	queueLayerPublish(t, n, c, r, "device override publish")
	if e := publisher.RunOnce(context.Background(), n.f.now.Add(time.Second)); e != nil {
		t.Fatal(e)
	}
	n.f.now = n.f.now.Add(2 * time.Second)
	p.Bundles[0].BaseRevision = 2
	p.Bundles[0].BaseHash = r.Preview.DraftHash
	p.TargetKind = "template"
	p.TargetID = p.Bundles[0].Layers[0].ID
	p.Bundles[0].Layers[0].Revision = 2
	p.Bundles[0].Layers[0].Permissions = []configuration.Permission{{Path: "/graph", Mode: "locked"}}
	r = prepareLayerPreview(t, n, c, p, publisher, "template next preview")
	review = requireStoredPublicationReview(t, publisher.Store, r.PreviewID)
	if len(review.Layers) != 1 || review.Layers[0].Kind != "template" ||
		review.Layers[0].BeforeRevision != 1 || review.Layers[0].AfterRevision != 2 ||
		len(review.Layers[0].Fields) != 1 ||
		review.Layers[0].Fields[0] != (publicationFieldReview{Section: "graph", Permission: true, Before: "absent", After: "locked"}) {
		t.Fatal("template preview did not compare against the persisted layer revision")
	}
	if len(review.Assignments) != 1 ||
		review.Assignments[0] != (publicationAssignmentReview{Device: n.target.Device, Before: 2, After: 2, Changed: 1}) {
		t.Fatal("template preview did not report its assigned revision change")
	}
	queueLayerPublish(t, n, c, r, "template next publish")
	if e := publisher.RunOnce(context.Background(), n.f.now.Add(time.Second)); e != nil {
		t.Fatal(e)
	}
	var revision, globalRevision int64
	var count int
	if e := fixtureOwner.QueryRow(`SELECT revision FROM managed_configuration_heads WHERE device=$1`, n.target.Device).Scan(&revision); e != nil || revision != 3 {
		t.Fatal("configuration head CAS", e)
	}
	if e := fixtureOwner.QueryRow(`SELECT revision FROM managed_configuration_layer_heads WHERE kind='template' AND id=$1`, p.TargetID).Scan(&globalRevision); e != nil || globalRevision != 2 {
		t.Fatal("shared head CAS", e)
	}
	if e := fixtureOwner.QueryRow(`SELECT count(*) FROM managed_configuration_assignments WHERE device=$1 AND configuration_revision=3`, n.target.Device).Scan(&count); e != nil || count != 2 {
		t.Fatal("assignment replacement", e)
	}
	if e := fixtureOwner.QueryRow(`SELECT count(*) FROM managed_configuration_layer_versions`).Scan(&count); e != nil || count != 3 {
		t.Fatal("immutable global history", e)
	}
}

func TestConfigurationPublisherRestoresPriorDeviceTemplateWithoutEditingSharedHeads(t *testing.T) {
	n, control, original, publisher := layerPublisherFixture(t)
	ctx := context.Background()
	const sourceDevice = "synthetic-template-source"
	seedConfigurationDevice(t, storedLayersFixture{n: n}, sourceDevice, true)
	originalLayer := original.Bundles[0].Layers[0]
	alternateLayer := originalLayer
	alternateLayer.ID = "synthetic-alternate-template"
	alternateLayer.Changes = append([]configuration.Change(nil), originalLayer.Changes...)
	for index, change := range alternateLayer.Changes {
		if change.Path != "/network" {
			continue
		}
		var settings configuration.NetworkSettings
		if err := json.Unmarshal(change.Value, &settings); err != nil || settings.DNSStrategy != "prefer_ipv4" {
			t.Fatal("base network fixture", err)
		}
		settings.DNSStrategy = "ipv4_only"
		var err error
		alternateLayer.Changes[index].Value, err = json.Marshal(settings)
		if err != nil {
			t.Fatal(err)
		}
	}

	proposal := func(device string, base ConfigurationRevision, layer configuration.Layer) LayerProposal {
		draft := original
		draft.TargetID = device
		draft.Bundles = []LayerBundle{{Device: device, BaseRevision: base.Revision, BaseHash: base.Hash, Layers: []configuration.Layer{layer}}}
		return draft
	}
	publish := func(operation string, draft LayerProposal) ConfigurationRevision {
		t.Helper()
		review := prepareLayerPreview(t, n, control, draft, publisher, operation+" preview")
		if len(review.Preview.Recipients) != 1 || review.Preview.Recipients[0].Device != draft.TargetID {
			t.Fatal("publication preview included another recipient")
		}
		request := queueLayerPublish(t, n, control, review, operation+" publish")
		if err := publisher.RunOnce(ctx, n.f.now.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		var state string
		if err := fixtureOwner.QueryRow(`SELECT state FROM managed_configuration_requests WHERE id=$1`, request.ID).Scan(&state); err != nil || state != "published" {
			t.Fatal("desired publication did not complete", err)
		}
		n.f.now = n.f.now.Add(2 * time.Second)
		return ConfigurationRevision{Revision: draft.Bundles[0].BaseRevision + 1, Hash: review.Preview.DraftHash}
	}
	check := func(device string, want ConfigurationRevision, layer configuration.Layer) {
		t.Helper()
		var got ConfigurationRevision
		var id string
		var layerRevision int64
		err := fixtureOwner.QueryRow(`SELECT h.revision,h.body_hash,a.id,a.revision
		 FROM managed_configuration_heads h JOIN managed_configuration_assignments a
		 ON a.device=h.device AND a.configuration_revision=h.revision
		 WHERE h.device=$1 AND a.kind='template'`, device).Scan(&got.Revision, &got.Hash, &id, &layerRevision)
		if err != nil || got != want || id != layer.ID || layerRevision != layer.Revision {
			t.Fatal("unexpected target template assignment", err)
		}
		inventory, err := control.inventory(ctx, n.actor.ID, device, false, n.f.now.Add(time.Minute).Unix(), n.f.now)
		if err != nil || inventory.Revision != want.Revision {
			t.Fatal("read exact desired revision", err)
		}
		dnsStrategy := "prefer_ipv4"
		if layer.ID == alternateLayer.ID {
			dnsStrategy = "ipv4_only"
		}
		if _, plan, err := configuration.MergeNetworkPlan(ctx, inventory.Layers); err != nil || plan.Network.DNSStrategy != dnsStrategy {
			t.Fatal("effective settings did not follow the assigned template", err)
		}
	}

	first := publish("first target assignment", original)
	source := publish("source template assignment", proposal(sourceDevice, ConfigurationRevision{}, alternateLayer))
	updated := publish("replace target template", proposal(n.target.Device, first, alternateLayer))
	check(n.target.Device, updated, alternateLayer)
	check(sourceDevice, source, alternateLayer)

	prior, err := control.inventoryAt(ctx, n.actor.ID, n.target.Device, first.Revision, first.Hash, false, publicationOmitted, n.f.now.Add(time.Minute).Unix(), n.f.now)
	if err != nil || len(prior.Layers) != 1 || prior.Layers[0].ID != originalLayer.ID || prior.CurrentRevision != updated.Revision {
		t.Fatal("missing exact authorized prior settings", err)
	}
	restored := publish("restore prior target template", proposal(n.target.Device, updated, prior.Layers[0]))
	check(n.target.Device, restored, originalLayer)
	check(sourceDevice, source, alternateLayer)

	review := prepareLayerPreview(t, n, control, proposal(n.target.Device, restored, alternateLayer), publisher, "preview before revocation")
	if _, err := fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1`, n.actor.ID); err != nil {
		t.Fatal(err)
	}
	raw, token, proof := configurationCall(t, n, control, "configuration.publish", identity.Hash([]byte("revoked mobile publication")), configurationPublishInput{review.PreviewID, review.Ticket})
	if _, err := control.Dispatch(ctx, token, proof, raw, n.f.now); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("publication accepted after role withdrawal", err)
	}
	var targetRevision, sourceRevision int64
	if err := fixtureOwner.QueryRow(`SELECT revision FROM managed_configuration_heads WHERE device=$1`, n.target.Device).Scan(&targetRevision); err != nil || targetRevision != restored.Revision {
		t.Fatal("revoked request changed the target", err)
	}
	if err := fixtureOwner.QueryRow(`SELECT revision FROM managed_configuration_heads WHERE device=$1`, sourceDevice).Scan(&sourceRevision); err != nil || sourceRevision != source.Revision {
		t.Fatal("revoked request changed the template source", err)
	}
	var globalVersions int
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM managed_configuration_layer_versions`).Scan(&globalVersions); err != nil || globalVersions != 2 {
		t.Fatal("restoration changed a shared template head", err)
	}
}

func TestConfigurationPublisherRollsBackEveryRecipientOnLateSQLFailure(t *testing.T) {
	n, c, p, publisher := layerPublisherFixture(t)
	seedConfigurationDevice(t, storedLayersFixture{n: n}, "second-device", true)
	p.TargetKind = "user"
	p.TargetID = n.target.Owner
	p.Bundles = append(p.Bundles, LayerBundle{Device: "second-device", Layers: p.Bundles[0].Layers})
	if p.Bundles[0].Device > p.Bundles[1].Device {
		p.Bundles[0], p.Bundles[1] = p.Bundles[1], p.Bundles[0]
	}
	r := prepareLayerPreview(t, n, c, p, publisher, "two recipient preview")
	if len(r.Preview.Recipients) != 2 {
		t.Fatal("missing actual recipient")
	}
	q := queueLayerPublish(t, n, c, r, "two recipient publication")
	// Fail the final device refresh AFTER all heads/assignments were attempted.
	// It exercises actual database rollback, not a marker callback substitute.
	if _, e := fixtureOwner.Exec(`CREATE FUNCTION configuration_fixture_refresh_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.id='second-device' THEN RAISE EXCEPTION 'synthetic late failure'; END IF; RETURN NEW; END $$; CREATE TRIGGER configuration_fixture_refresh_failure BEFORE UPDATE ON identity_devices FOR EACH ROW EXECUTE FUNCTION configuration_fixture_refresh_failure()`); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if _, e := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS configuration_fixture_refresh_failure ON identity_devices; DROP FUNCTION IF EXISTS configuration_fixture_refresh_failure()`); e != nil {
			t.Error(e)
		}
	})
	if e := publisher.RunOnce(context.Background(), n.f.now.Add(time.Second)); !errors.Is(e, enrollment.ErrUnavailable) {
		t.Fatal("expected late SQL failure", e)
	}
	for _, table := range []string{"managed_configuration_versions", "managed_configuration_heads", "managed_configuration_layer_versions", "managed_configuration_layer_heads", "managed_configuration_assignments", "managed_configuration_profile_refs", "managed_configuration_layer_profile_refs"} {
		var count int
		if e := fixtureOwner.QueryRow(`SELECT count(*) FROM ` + table).Scan(&count); e != nil || count != 0 {
			t.Fatal("partial multi-recipient effect", table, e)
		}
	}
	var state string
	if e := fixtureOwner.QueryRow(`SELECT state FROM managed_configuration_requests WHERE id=$1`, q.ID).Scan(&state); e != nil || state != "running" {
		t.Fatal("failed transaction committed success", e)
	}
	if _, e := fixtureOwner.Exec(`DROP TRIGGER configuration_fixture_refresh_failure ON identity_devices`); e != nil {
		t.Fatal(e)
	}
	// Reclaim after the original lease expires. Same operation/ticket then
	// publishes once; a transient SQL error does not require another approval.
	if e := publisher.RunOnce(context.Background(), n.f.now.Add(22*time.Second)); e != nil {
		t.Fatal("bounded retry", e)
	}
	var count int
	if e := fixtureOwner.QueryRow(`SELECT count(*) FROM managed_configuration_heads`).Scan(&count); e != nil || count != 2 {
		t.Fatal("all recipients not committed", e)
	}
}

func TestConfigurationPublisherRollsBackFailureAtEveryPersistentBoundary(t *testing.T) {
	for _, table := range []string{"managed_configuration_layer_versions", "managed_configuration_layer_heads", "managed_configuration_versions", "managed_configuration_heads", "managed_configuration_assignments", "managed_configuration_profile_refs", "managed_configuration_layer_profile_refs"} {
		t.Run(table, func(t *testing.T) {
			n, c, p, publisher := layerPublisherFixture(t)
			r := prepareLayerPreview(t, n, c, p, publisher, "preview persistent boundary")
			queueLayerPublish(t, n, c, r, "publish persistent boundary")
			if _, e := fixtureOwner.Exec(`CREATE FUNCTION configuration_fixture_boundary_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic persistent boundary failure'; END $$; CREATE TRIGGER configuration_fixture_boundary_failure BEFORE INSERT ON ` + table + ` FOR EACH ROW EXECUTE FUNCTION configuration_fixture_boundary_failure()`); e != nil {
				t.Fatal(e)
			}
			t.Cleanup(func() {
				if _, e := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS configuration_fixture_boundary_failure ON ` + table + `; DROP FUNCTION IF EXISTS configuration_fixture_boundary_failure()`); e != nil {
					t.Error(e)
				}
			})
			if e := publisher.RunOnce(context.Background(), n.f.now.Add(time.Second)); !errors.Is(e, enrollment.ErrUnavailable) {
				t.Fatal("persistent boundary unexpectedly committed", e)
			}
			for _, name := range []string{"managed_configuration_versions", "managed_configuration_heads", "managed_configuration_layer_versions", "managed_configuration_layer_heads", "managed_configuration_assignments", "managed_configuration_profile_refs", "managed_configuration_layer_profile_refs"} {
				var count int
				if e := fixtureOwner.QueryRow(`SELECT count(*) FROM ` + name).Scan(&count); e != nil || count != 0 {
					t.Fatal("partial persistent boundary", name, e)
				}
			}
		})
	}
}

func TestConfigurationPublisherRequiresActualCapabilitiesAndSafeRuntime(t *testing.T) {
	n, c, p, publisher := layerPublisherFixture(t)
	for _, bad := range []*ConfigurationPublisher{nil, {}, {Store: publisher.Store, Sources: publisher.Sources, Verifier: publisher.Verifier}} {
		if e := bad.RunOnce(context.Background(), n.f.now); !errors.Is(e, enrollment.ErrDenied) {
			t.Fatal("unsafe publisher admitted", e)
		}
	}
	if e := publisher.RunOnce(nil, n.f.now); !errors.Is(e, enrollment.ErrDenied) {
		t.Fatal("nil context")
	}
	layers := proposedNetworkLayers{}
	if _, e := layers.PrepareLayers(context.Background(), n.target, n.f.now); !errors.Is(e, enrollment.ErrDenied) {
		t.Fatal("missing independent snapshot")
	}
	snapshot, e := prepareConfigurationLayers(context.Background(), publisher.Store, n.actor.ID, "configuration.preview", p, n.f.now)
	if e != nil {
		t.Fatal(e)
	}
	layers.snapshot = snapshot
	foreign := n.target
	foreign.Device = "foreign-device"
	if _, e = layers.PrepareLayers(context.Background(), foreign, n.f.now); !errors.Is(e, enrollment.ErrDenied) {
		t.Fatal("substituted actual recipient")
	}
	// An explicitly owner-seeded approved device with insufficient advertised
	// capabilities cannot borrow the initiator's capabilities or compile result.
	limited := n
	limited.target.Capabilities = []string{"policy.keybound.v2"}
	seedConfigurationDevice(t, storedLayersFixture{n: limited}, "limited-device", true)
	p.TargetID = "limited-device"
	p.Bundles[0].Device = "limited-device"
	q := queueConfigurationWork(t, n, c, p, "limited recipient preview")
	if e = publisher.RunOnce(context.Background(), n.f.now); !errors.Is(e, enrollment.ErrDenied) {
		t.Fatal("missing device capability", e)
	}
	var state string
	if e = fixtureOwner.QueryRow(`SELECT state FROM managed_configuration_requests WHERE id=$1`, q.ID).Scan(&state); e != nil || state != "rejected" {
		t.Fatal("capability denial not terminal", e)
	}
	head := ConfigurationPublishedHead{n.target.Device, 1, "hash"}
	if strings.Contains(fmt.Sprintf("%v %#v", head, head), n.target.Device) {
		t.Fatal("head diagnostic leaked recipient")
	}
}

func TestConfigurationPublisherKeepsDeviceAndLocalLayerNamespacesDistinct(t *testing.T) {
	n, c, p, publisher := layerPublisherFixture(t)
	p.Bundles[0].Layers[0].Permissions = []configuration.Permission{{Path: "/network", Mode: "free"}}
	device := configuration.Layer{ID: n.target.Device, Kind: "device", Revision: 1, Permissions: []configuration.Permission{{Path: "/network/dnsStrategy", Mode: "choice", Choices: []json.RawMessage{[]byte(`"prefer_ipv4"`), []byte(`"ipv4_only"`)}}}}
	local := configuration.Layer{ID: n.target.Device, Kind: "local", Revision: 1, Changes: []configuration.Change{{Path: "/network/dnsStrategy", Operation: "set", Value: json.RawMessage(`"ipv4_only"`)}}}
	p.Bundles[0].Layers = append(p.Bundles[0].Layers, device, local)
	r := prepareLayerPreview(t, n, c, p, publisher, "scoped layer identity preview")
	queueLayerPublish(t, n, c, r, "scoped layer identity publication")
	if e := publisher.RunOnce(context.Background(), n.f.now.Add(time.Second)); e != nil {
		t.Fatal(e)
	}
	v, e := inventoryCall(t, n, c, n.target.Device, "scoped layer identity view")
	if e != nil || len(v.Layers) != 3 || v.Effective.Fields["/network/dnsStrategy"].Kind != "local" {
		t.Fatal("scoped provenance", e)
	}
	var count int
	if e = fixtureOwner.QueryRow(`SELECT count(*) FROM managed_configuration_assignments WHERE device=$1 AND id=$1 AND kind IN('device','local')`, n.target.Device).Scan(&count); e != nil || count != 2 {
		t.Fatal("separate scoped assignment references", e)
	}
}
