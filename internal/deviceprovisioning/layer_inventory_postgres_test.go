//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func inventoryCall(t *testing.T, n networkFixture, c *ConfigurationControl, id, operation string) (ConfigurationInventory, error) {
	t.Helper()
	raw, token, proof := configurationCall(t, n, c, "configuration.inventory.get", identity.Hash([]byte(operation)), map[string]string{"id": id})
	v, e := c.Dispatch(context.Background(), token, proof, raw, n.f.now)
	if e != nil {
		return ConfigurationInventory{}, e
	}
	return v.(ConfigurationInventory), nil
}

func TestConfigurationInventoryShowsTheTemplatePolicyWithoutManagedLayers(t *testing.T) {
	n, c, _ := configurationControlFixture(t)
	n.publisher.Configurations = nil
	if err := n.publisher.RunOnce(context.Background(), n.f.now); err != nil {
		t.Fatal(err)
	}
	initial, e := inventoryCall(t, n, c, n.target.Device, "template issued policy inventory")
	if e != nil || initial.State != "unassigned" || initial.Effective != nil || initial.PublicationSource != "unlinked" {
		t.Fatal("template issuance was mistaken for a managed configuration", e)
	}
	if initial.IssuedSettings == nil || initial.IssuedSettings.Revision != 1 ||
		initial.IssuedSettings.RouteFinal != "direct" || len(initial.IssuedSettings.Outbounds) != 1 {
		t.Fatal("legacy publisher did not preserve its visible settings independently of desired layers")
	}
	if _, e = fixtureControl.Exec("UPDATE identity_devices SET publication_view=NULL WHERE id=$1", n.target.Device); e == nil {
		t.Fatal("control API gained publication view write authority")
	}
	if _, e = fixtureSigner.Exec("UPDATE identity_devices SET publication_view=NULL WHERE id=$1", n.target.Device); e == nil {
		t.Fatal("publisher gained authority to rewrite the view of an existing issuance")
	}
}

func TestConfigurationInventoryShowsOnlySelectedDeviceAndFieldProvenance(t *testing.T) {
	n, c, p, publisher := layerPublisherFixture(t)
	initial, e := inventoryCall(t, n, c, n.target.Device, "initial inventory")
	if e != nil || initial.State != "unassigned" || initial.Revision != 0 || initial.Hash != "" || len(initial.Layers) != 0 || initial.Effective != nil || initial.PolicyRevision != 1 {
		t.Fatal("unassigned desired layers confused with existing policy", e)
	}
	seedConfigurationDevice(t, storedLayersFixture{n: n}, "private-other-device", true)
	p.TargetKind = "user"
	p.TargetID = n.target.Owner
	other := LayerBundle{Device: "private-other-device", Layers: append([]configuration.Layer(nil), p.Bundles[0].Layers...)}
	other.Layers = append(other.Layers, configuration.Layer{ID: other.Device, Kind: "device", Revision: 1, Changes: []configuration.Change{{Path: "/network/dnsStrategy", Operation: "set", Value: json.RawMessage(`"ipv6_only"`)}}})
	p.Bundles = append(p.Bundles, other)
	sort.Slice(p.Bundles, func(i, j int) bool { return p.Bundles[i].Device < p.Bundles[j].Device })
	r := prepareLayerPreview(t, n, c, p, publisher, "inventory shared preview")
	queueLayerPublish(t, n, c, r, "inventory shared publication")
	if e = publisher.RunOnce(context.Background(), n.f.now.Add(time.Second)); e != nil {
		t.Fatal(e)
	}
	v, e := inventoryCall(t, n, c, n.target.Device, "assigned inventory")
	if e != nil || v.State != "assigned" || v.Revision != 1 || v.Hash != r.Preview.DraftHash || v.Owner != n.target.Owner || v.Mode != "wifi" || len(v.Layers) != 1 || v.Effective == nil {
		t.Fatal("selected desired view", e)
	}
	raw, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(string(raw), other.Device) || strings.Contains(string(raw), "ipv6_only") || strings.Contains(string(raw), "proxy.example.invalid") {
		t.Fatal("foreign bundle or native credential material leaked")
	}
	if v.Effective.Fields["/network/dnsStrategy"].Kind != "template" {
		t.Fatal("field inheritance missing")
	}
	if strings.Contains(fmt.Sprintf("%v %#v", v, v), n.target.Device) {
		t.Fatal("inventory diagnostic leaked device")
	}
	if _, e = inventoryCall(t, n, c, "absent-device", "absent inventory"); !errors.Is(e, enrollment.ErrDenied) {
		t.Fatal("unassigned does not mean nonexistent device", e)
	}
}

func TestConfigurationInventorySeparatesCurrentAndHistoricalDeviceReports(t *testing.T) {
	n, c, _, _ := layerPublisherFixture(t)
	view, e := inventoryCall(t, n, c, n.target.Device, "activation inventory pending")
	if e != nil || view.Activation == nil || view.Activation.State != "awaiting_report" || view.PolicyRevision != 1 {
		t.Fatal("issued policy appeared activated without a report", e)
	}
	if _, e = fixtureOwner.Exec(`UPDATE identity_devices SET offline_until=$2,publication_grant_hash=$3 WHERE id=$1`, n.target.Device, n.f.now.Add(time.Hour).Unix(), n.target.GrantHash); e != nil {
		t.Fatal(e)
	}
	hash := identity.Hash([]byte("synthetic activation envelope"))
	if _, e = fixtureOwner.Exec(`INSERT INTO identity_policy_activation VALUES($1,1,$2,1,'committed',1,$3)`, n.target.Device, hash, n.f.now.UnixMilli()); e != nil {
		t.Fatal(e)
	}
	view, e = inventoryCall(t, n, c, n.target.Device, "current activation inventory")
	if e != nil || view.Activation == nil || view.Activation.State != "reported" || view.Activation.Outcome != "committed" || view.Activation.ActivePolicyRevision != 1 || view.Revision != 0 {
		t.Fatal("report was conflated with desired configuration", e)
	}
	raw, e := json.Marshal(view)
	if e != nil || strings.Contains(string(raw), hash) {
		t.Fatal("control response exposed envelope digest", e)
	}
	if _, e = fixtureOwner.Exec(`UPDATE identity_devices SET revision=2 WHERE id=$1`, n.target.Device); e != nil {
		t.Fatal(e)
	}
	view, e = inventoryCall(t, n, c, n.target.Device, "historical activation inventory")
	if e != nil || view.Activation == nil || view.Activation.State != "historical" || view.Activation.PolicyRevision != 1 || view.PolicyRevision != 2 {
		t.Fatal("old observation was relabelled for a newer issuance", e)
	}
	if _, e = fixtureControl.Exec(`UPDATE identity_policy_activation SET outcome='degraded'`); e == nil {
		t.Fatal("control reader gained activation mutation authority")
	}
}

func TestDeviceCardNegotiatesExpiryOnlyForACurrentReceipt(t *testing.T) {
	n, c, _, _ := layerPublisherFixture(t)
	read := func(payload map[string]any, label string) (ConfigurationInventory, error) {
		raw, token, proof := configurationCall(t, n, c, "configuration.inventory.get", identity.Hash([]byte(label)), payload)
		result, err := c.Dispatch(context.Background(), token, proof, raw, n.f.now)
		if err != nil {
			return ConfigurationInventory{}, err
		}
		return result.(ConfigurationInventory), nil
	}
	id := n.target.Device
	current := map[string]any{"id": id, "includeReportExpiry": true}
	until := n.f.now.Add(time.Minute).Unix()
	if _, err := fixtureOwner.Exec(`UPDATE identity_devices SET offline_until=$2,publication_grant_hash=$3 WHERE id=$1`, id, until, n.target.GrantHash); err != nil {
		t.Fatal(err)
	}
	pending, err := read(current, "awaiting card receipt")
	if err != nil || pending.Activation == nil || pending.Activation.State != "awaiting_report" || pending.ReportTiming != nil {
		t.Fatal("unexpected pending card timing", err)
	}
	if _, err := fixtureOwner.Exec(`INSERT INTO identity_policy_activation VALUES($1,1,$2,1,'committed',1,$3)`, id, identity.Hash([]byte("card receipt")), n.f.now.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	legacy, err := read(map[string]any{"id": id}, "legacy card receipt")
	if err != nil || legacy.Activation.State != "reported" || legacy.ReportTiming != nil {
		t.Fatal("legacy wire shape changed", err)
	}
	view, err := read(current, "timed card receipt")
	if err != nil || view.Activation.State != "reported" || view.ReportTiming == nil ||
		view.ReportTiming.ValidUntilMs != until*1000 || view.ReportTiming.ObservedAtMs < n.f.now.UnixMilli() ||
		view.ReportTiming.ObservedAtMs >= view.ReportTiming.ValidUntilMs {
		t.Fatal("wrong policy receipt deadline", err)
	}
	for i, invalid := range []any{false, nil, "true"} {
		if _, err := read(map[string]any{"id": id, "includeReportExpiry": invalid}, fmt.Sprintf("invalid timing request %d", i)); err == nil {
			t.Fatal("invalid opt-in accepted")
		}
	}
	if _, err := fixtureOwner.Exec(`UPDATE identity_devices SET offline_until=$2 WHERE id=$1`, id, n.f.now.Unix()); err != nil {
		t.Fatal(err)
	}
	expired, err := read(current, "expired card receipt")
	if err != nil || expired.Activation.State != "historical" || expired.ReportTiming != nil {
		t.Fatal("expired lease still has current receipt timing", err)
	}
}

func TestConfigurationInventoryBindsIssuedPolicyToExactApprovedRevision(t *testing.T) {
	n, c, proposal, publisher := layerPublisherFixture(t)
	ctx := context.Background()
	publishDesired := func(label string) ConfigurationPreviewResult {
		t.Helper()
		preview := prepareLayerPreview(t, n, c, proposal, publisher, label+" preview")
		queueLayerPublish(t, n, c, preview, label+" publish")
		if e := publisher.RunOnce(ctx, n.f.now.Add(time.Second)); e != nil {
			t.Fatal(e)
		}
		n.f.now = n.f.now.Add(2 * time.Second)
		return preview
	}
	expect := func(label, source string, desired, issued int64) {
		t.Helper()
		view, e := inventoryCall(t, n, c, n.target.Device, label)
		if e != nil || view.Revision != desired || view.PolicyRevision != issued || view.PublicationSource != source {
			t.Fatalf("%s: wrong desired or issued configuration relation: %v", label, e)
		}
	}
	first := publishDesired("first desired origin")
	expect("legacy issuance", "unlinked", 1, 1)
	n.publisher.Configurations = &NetworkAuthority{Sources: publisher.Sources,
		Layers: &SQLNetworkLayers{Store: publisher.Store, ControlOrigin: c.Origin, Roots: publisher.Roots}}
	if e := n.publisher.RunOnce(ctx, n.f.now); e != nil {
		t.Fatal(e)
	}
	expect("first managed issuance", "matches_desired", 1, 2)
	if _, e := fixtureControl.Exec(`UPDATE identity_devices SET publication_source_hash=$2 WHERE id=$1`, n.target.Device, strings.Repeat("a", 64)); e == nil {
		t.Fatal("control API gained publication source write authority")
	}
	if _, e := fixtureSigner.Exec(`UPDATE identity_devices SET publication_source_hash=$2 WHERE id=$1`, n.target.Device, strings.Repeat("b", 64)); e == nil {
		t.Fatal("publisher could rewrite the source of an existing envelope")
	}
	if _, e := fixtureSigner.Exec(`UPDATE identity_devices SET publication=$2 WHERE id=$1`, n.target.Device, []byte("synthetic changed envelope")); e == nil {
		t.Fatal("publisher could replace an envelope without advancing its bound revision")
	}
	proposal.Bundles[0].BaseRevision = 1
	proposal.Bundles[0].BaseHash = first.Preview.DraftHash
	proposal.Bundles[0].Layers = append(proposal.Bundles[0].Layers, configuration.Layer{
		Kind: "device", ID: n.target.Device, Revision: 1,
		Changes: []configuration.Change{{Path: "/network/dnsStrategy", Operation: "set", Value: json.RawMessage(`"ipv4_only"`)}},
	})
	publishDesired("second desired origin")
	expect("new desired awaiting issuance", "different_revision", 2, 2)
	if e := n.publisher.RunOnce(ctx, n.f.now); e != nil {
		t.Fatal(e)
	}
	expect("second managed issuance", "matches_desired", 2, 3)
	// An older publisher only updates the envelope and its policy revision.
	if _, e := fixtureSigner.Exec(`UPDATE identity_devices SET revision=revision+1,publication=$2 WHERE id=$1`, n.target.Device, []byte("synthetic legacy envelope")); e != nil {
		t.Fatal(e)
	}
	expect("later untracked issuance", "unlinked", 2, 4)
	view, e := inventoryCall(t, n, c, n.target.Device, "stale issued settings")
	if e != nil || view.IssuedSettings != nil {
		t.Fatal("old publisher revision reused a stale view", e)
	}
}

func TestConfigurationInventoryRequiresLiveDeviceParentACLAndCipherIntegrity(t *testing.T) {
	for _, kind := range []string{"parent-read", "account", "device", "cipher", "cancelled", "expired-session"} {
		t.Run(kind, func(t *testing.T) {
			n, c, p, publisher := layerPublisherFixture(t)
			r := prepareLayerPreview(t, n, c, p, publisher, "guarded inventory preview")
			queueLayerPublish(t, n, c, r, "guarded inventory publication")
			if e := publisher.RunOnce(context.Background(), n.f.now.Add(time.Second)); e != nil {
				t.Fatal(e)
			}
			exec := func(query string, args ...any) {
				t.Helper()
				if _, e := fixtureOwner.Exec(query, args...); e != nil {
					t.Fatal(e)
				}
			}
			ctx := context.Background()
			at := n.f.now
			until := at.Unix() + 180
			switch kind {
			case "parent-read":
				exec(`DELETE FROM catalog_acl WHERE actor=$1`, n.actor.ID)
				exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES($1,'configuration.drafts.read','device',$2,$3)`, n.actor.ID, n.target.Device, at.Unix()+3600)
			case "account":
				exec(`UPDATE identity_accounts SET enabled=false WHERE owner=$1`, n.target.Owner)
			case "device":
				exec(`UPDATE identity_devices SET active=false WHERE id=$1`, n.target.Device)
			case "cipher":
				bad, e := enrollment.NewStore(fixtureControl, bytes.Repeat([]byte{92}, 32))
				if e != nil {
					t.Fatal(e)
				}
				c.Store = bad
			case "cancelled":
				cancelCtx, cancel := context.WithCancel(ctx)
				cancel()
				ctx = cancelCtx
			case "expired-session":
				until = at.Unix()
			}
			if _, e := c.inventory(ctx, n.actor.ID, n.target.Device, false, until, at); e == nil {
				t.Fatal("unsafe desired view admitted", kind)
			}
			for _, column := range []string{"active", "approved", "request_body", "receipt", "owner", "jkt"} {
				var write bool
				if e := fixtureControl.QueryRow(`SELECT has_column_privilege(current_user,'identity_devices',$1,'UPDATE')`, column).Scan(&write); e != nil || write {
					t.Fatal("row lock guard conferred identity mutation", column, e)
				}
			}
		})
	}
}

func TestConfigurationHistoryBindsImmutableBaseWhileRecheckingLiveAuthority(t *testing.T) {
	n, c, p, publisher := layerPublisherFixture(t)
	first := prepareLayerPreview(t, n, c, p, publisher, "history initial preview")
	queueLayerPublish(t, n, c, first, "history initial publish")
	if e := publisher.RunOnce(context.Background(), n.f.now.Add(time.Second)); e != nil {
		t.Fatal(e)
	}
	n.f.now = n.f.now.Add(2 * time.Second)
	p.DraftRevision++
	p.Bundles[0].BaseRevision = 1
	p.Bundles[0].BaseHash = first.Preview.DraftHash
	p.Bundles[0].Layers = append(p.Bundles[0].Layers, configuration.Layer{Kind: "device", ID: n.target.Device, Revision: 1, Changes: []configuration.Change{{Path: "/network/dnsStrategy", Operation: "set", Value: json.RawMessage(`"ipv4_only"`)}}})
	second := prepareLayerPreview(t, n, c, p, publisher, "history second preview")
	const comment = "Synthetic change: <b>literal</b>"
	submit := func(text string) (ConfigurationRequestView, error) {
		t.Helper()
		input := map[string]string{"previewId": second.PreviewID, "ticket": second.Ticket, "comment": text}
		body, token, proof := configurationCall(t, n, c, "configuration.publish", identity.Hash([]byte("history second publish")), input)
		v, err := c.Dispatch(t.Context(), token, proof, body, n.f.now)
		if err != nil {
			return ConfigurationRequestView{}, err
		}
		return v.(ConfigurationRequestView), nil
	}
	queued, err := submit(comment)
	if err != nil || queued.State != "queued" {
		t.Fatal("commented publication not queued", err)
	}
	if e := publisher.RunOnce(context.Background(), n.f.now.Add(time.Second)); e != nil {
		t.Fatal(e)
	}
	call := func(revision int64, hash string, options ...map[string]any) (ConfigurationInventory, error) {
		t.Helper()
		payload := map[string]any{"id": n.target.Device, "revision": revision, "hash": hash}
		for _, option := range options {
			for key, value := range option {
				payload[key] = value
			}
		}
		raw, token, proof := configurationCall(t, n, c, "configuration.history.get", identity.Hash([]byte(fmt.Sprintf("history %d %s %v", revision, hash, options))), payload)
		v, e := c.Dispatch(context.Background(), token, proof, raw, n.f.now)
		if e != nil {
			return ConfigurationInventory{}, e
		}
		return v.(ConfigurationInventory), nil
	}
	t.Run("explicit predecessor follows the verified bundle only", func(t *testing.T) {
		head, err := call(2, second.Preview.DraftHash, map[string]any{"includePrevious": true})
		if err != nil || head.Previous == nil || head.Previous.Revision != 1 || head.Previous.Hash != first.Preview.DraftHash {
			t.Fatal("wrong predecessor", err)
		}
		prior, err := call(head.Previous.Revision, head.Previous.Hash, map[string]any{"includePrevious": true})
		if err != nil || prior.Previous != nil || prior.Device != n.target.Device {
			t.Fatal("incorrect first revision", err)
		}
		legacy, err := call(2, second.Preview.DraftHash)
		if err != nil || legacy.Previous != nil || legacy.Publication != nil {
			t.Fatal("unsolicited history reference", err)
		}
		for _, name := range []string{"includePrevious", "includePublication"} {
			for _, invalid := range []any{false, nil, "true", 1} {
				if _, err = call(2, second.Preview.DraftHash, map[string]any{name: invalid}); !errors.Is(err, enrollment.ErrDenied) {
					t.Fatal("unexpected history option", name, invalid, err)
				}
			}
		}
		for _, invalid := range []any{false, nil, "true", 1} {
			if _, err = call(2, second.Preview.DraftHash, map[string]any{"includePublication": true, "includePublicationComment": invalid}); !errors.Is(err, enrollment.ErrDenied) {
				t.Fatal("unexpected comment history option", invalid, err)
			}
		}
		if _, err = call(2, second.Preview.DraftHash, map[string]any{"includePublicationComment": true}); !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("comment read bypassed publication facts opt-in", err)
		}
	})
	t.Run("publication retry preserves the encrypted comment bound to an immutable revision", func(t *testing.T) {
		retried, err := submit(comment)
		if err != nil || retried.ID != queued.ID || retried.State != "published" {
			t.Fatal("exact publication retry did not return its original result", err)
		}
		if _, err := submit("Different comment"); !errors.Is(err, enrollment.ErrConflict) {
			t.Fatal("reused request ID accepted a changed comment", err)
		}
		var earlier, protected []byte
		if err := fixtureOwner.QueryRow(`SELECT publication_comment FROM managed_configuration_versions WHERE device=$1 AND revision=1`, n.target.Device).Scan(&earlier); err != nil || earlier != nil {
			t.Fatal("original no-comment revision changed", err)
		}
		if err := fixtureOwner.QueryRow(`SELECT publication_comment FROM managed_configuration_versions WHERE device=$1 AND revision=2`, n.target.Device).Scan(&protected); err != nil ||
			len(protected) <= len(comment) || bytes.Contains(protected, []byte(comment)) {
			t.Fatal("comment absent or readable in database field", err)
		}
		if _, err := c.Store.Open(protected, publicationCommentAAD(n.target.Device, 1, first.Preview.DraftHash)); err == nil {
			t.Fatal("encrypted comment could be moved to an older revision")
		}
		if _, err := fixtureOwner.Exec(`UPDATE managed_configuration_versions SET publication_comment=NULL WHERE device=$1 AND revision=2`, n.target.Device); err == nil {
			t.Fatal("immutable comment could be removed")
		}
	})
	t.Run("legacy publication metadata remains a closed two-field response on a commented revision", func(t *testing.T) {
		view, err := call(2, second.Preview.DraftHash, map[string]any{"includePublication": true})
		if err != nil || view.Publication == nil || view.Publication.AuthorRef != n.actor.ID || view.Publication.PublishedAtMs <= 0 {
			t.Fatal("legacy publication facts were lost", err)
		}
		raw, err := json.Marshal(view.Publication)
		var fields map[string]json.RawMessage
		if err != nil || json.Unmarshal(raw, &fields) != nil || len(fields) != 2 || fields["authorRef"] == nil || fields["publishedAtMs"] == nil {
			t.Fatal("legacy publication facts exposed new fields", err)
		}
	})
	t.Run("opted-in publication facts come from both immutable versions", func(t *testing.T) {
		var previousTime int64
		for index, hash := range []string{first.Preview.DraftHash, second.Preview.DraftHash} {
			revision := int64(index + 1)
			view, err := call(revision, hash, map[string]any{"includePublication": true, "includePublicationComment": true})
			var recorded int64
			if e := fixtureOwner.QueryRow(`SELECT approved_at_ms FROM managed_configuration_versions WHERE device=$1 AND revision=$2`, n.target.Device, revision).Scan(&recorded); e != nil {
				t.Fatal(e)
			}
			wantComment := ""
			if revision == 2 {
				wantComment = comment
			}
			if err != nil || view.Publication == nil || view.Publication.AuthorRef != n.actor.ID ||
				view.Publication.Comment != wantComment || view.Publication.PublishedAtMs != recorded || recorded <= previousTime {
				t.Fatal("publication facts do not match immutable record", revision, err)
			}
			previousTime = recorded
		}
	})
	old, e := call(1, first.Preview.DraftHash)
	if e != nil || !old.Historical || old.Revision != 1 || old.CurrentRevision != 2 || old.Hash != first.Preview.DraftHash || len(old.Layers) != 1 || old.Effective == nil {
		t.Fatal("immutable historical base", e)
	}
	current, e := inventoryCall(t, n, c, n.target.Device, "history current desired")
	if e != nil || current.Historical || current.Revision != 2 || current.CurrentRevision != 2 || len(current.Layers) != 2 || current.Publication != nil {
		t.Fatal("current view confused with historical base", e)
	}
	for _, test := range []struct {
		revision int64
		hash     string
	}{{0, first.Preview.DraftHash}, {1, second.Preview.DraftHash}, {3, first.Preview.DraftHash}, {1, "invalid"}} {
		if _, e = call(test.revision, test.hash); !errors.Is(e, enrollment.ErrDenied) {
			t.Fatal("unbound historical revision", e)
		}
	}
	if _, e = fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1`, n.actor.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = call(1, first.Preview.DraftHash); !errors.Is(e, enrollment.ErrDenied) {
		t.Fatal("historical rights survived live withdrawal", e)
	}
	if _, e = call(2, second.Preview.DraftHash, map[string]any{"includePrevious": true, "includePublication": true, "includePublicationComment": true}); !errors.Is(e, enrollment.ErrDenied) {
		t.Fatal("publication details survived withdrawal", e)
	}
	if _, e = fixtureOwner.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires)
		VALUES ($1,'configuration.drafts.read','device',$2,$3)`, n.actor.ID, n.target.Device, n.f.now.Add(time.Hour).Unix()); e != nil {
		t.Fatal(e)
	}
	if _, e = call(2, second.Preview.DraftHash, map[string]any{"includePublication": true, "includePublicationComment": true}); !errors.Is(e, enrollment.ErrDenied) {
		t.Fatal("device-only authorization exposed a comment for inaccessible layers", e)
	}
}
