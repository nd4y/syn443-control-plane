//go:build postgres

package deviceprovisioning

import (
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestConfigurationPromotionNeedsExactReviewedDeviceAndKeepsManagedAuthority(t *testing.T) {
	ctx := t.Context()
	n, c, proposal, publisher := layerPublisherFixture(t)
	preview := prepareLayerPreview(t, n, c, proposal, publisher, "migration single-device preview")
	queueLayerPublish(t, n, c, preview, "migration single-device publish")
	if err := publisher.RunOnce(ctx, n.f.now.Add(time.Second)); err != nil {
		t.Fatal("approved desired head", err)
	}
	p := ConfigurationPromotion{Device: n.target.Device, Owner: n.target.Owner, Key: n.target.Thumbprint,
		Grant: n.target.GrantHash, HeadRevision: 1, HeadHash: preview.Preview.DraftHash}
	check := func(required bool, revision, source int64) {
		t.Helper()
		var gotRequired bool
		var gotRevision, gotSource int64
		var owner, key string
		if err := fixtureOwner.QueryRow(`SELECT managed_configuration_required,revision,publication_source_revision,owner,jkt
 FROM identity_devices WHERE id=$1`, p.Device).Scan(&gotRequired, &gotRevision, &gotSource, &owner, &key); err != nil ||
			gotRequired != required || gotRevision != revision || gotSource != source || owner != p.Owner || key != p.Key {
			t.Fatal("unexpected managed authority or device binding", err, gotRequired, gotRevision, gotSource)
		}
	}
	check(false, 1, 0)
	for _, db := range []*sql.DB{fixtureControl, fixtureDevice, fixtureSigner, fixtureSourceWorker} {
		if err := PromoteDeviceConfiguration(ctx, db, p); !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("runtime role promoted a device", err)
		}
	}
	foreign := identity.Hash([]byte("different synthetic binding"))
	for _, mutate := range []func(*ConfigurationPromotion){
		func(v *ConfigurationPromotion) { v.Device = foreign },
		func(v *ConfigurationPromotion) { v.Owner = foreign },
		func(v *ConfigurationPromotion) { v.Key = foreign },
		func(v *ConfigurationPromotion) { v.Grant = foreign },
		func(v *ConfigurationPromotion) { v.HeadRevision++ },
		func(v *ConfigurationPromotion) { v.HeadHash = configurationHash([]byte("different head")) },
	} {
		changed := p
		mutate(&changed)
		if err := PromoteDeviceConfiguration(ctx, fixtureOwner, changed); !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("a substituted promotion binding was accepted", err)
		}
	}
	n.publisher.Configurations = &NetworkAuthority{Sources: publisher.Sources,
		Layers: &SQLNetworkLayers{Store: publisher.Store, ControlOrigin: c.Origin, Roots: publisher.Roots}}
	n.publisher.DeviceCanary = true
	if err := n.publisher.RunOnce(ctx, n.f.now.Add(2*time.Second)); err != nil {
		t.Fatal("staging blocked the ordinary renewal", err)
	}
	check(false, 2, 0)
	if err := PromoteDeviceConfiguration(ctx, fixtureOwner, p); err != nil {
		t.Fatal("owner could not promote the exact reviewed device", err)
	}
	check(true, 2, 0)
	if err := n.publisher.RunOnce(ctx, n.f.now.Add(3*time.Second)); err != nil {
		t.Fatal("promoted policy was not issued", err)
	}
	check(true, 3, 1)
	if err := PromoteDeviceConfiguration(ctx, fixtureOwner, p); err != nil {
		t.Fatal("exact promotion retry failed", err)
	}
	if err := n.publisher.RunOnce(ctx, n.f.now.Add(4*time.Second)); err != nil {
		t.Fatal(err)
	}
	check(true, 3, 1)
	if _, err := fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1`, n.actor.ID); err != nil {
		t.Fatal("revoke disposable configuration approval", err)
	}
	if _, err := fixtureOwner.Exec(`UPDATE identity_devices SET refresh_after=0 WHERE id=$1`, p.Device); err != nil {
		t.Fatal("make renewal due", err)
	}
	if err := PromoteDeviceConfiguration(ctx, fixtureOwner, p); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("revoked approval was allowed to promote", err)
	}
	if err := n.publisher.RunOnce(ctx, n.f.now.Add(5*time.Second)); err != nil {
		t.Fatal(err)
	}
	check(true, 3, 1)
}
