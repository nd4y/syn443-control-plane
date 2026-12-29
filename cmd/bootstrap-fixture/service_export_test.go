package main

import (
	"bytes"
	"encoding/base64"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/bootstrap"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestServiceExportFixtureMatchesSignedInstallationProfile(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var out bytes.Buffer
	if serviceExport(&out, now) != nil || bytes.Count(out.Bytes(), []byte{'\n'}) != 1 {
		t.Fatal("expected a single service export document")
	}
	var input struct {
		SchemaVersion int              `json:"schemaVersion"`
		Profile       string           `json:"profile"`
		Anchor        bootstrap.Anchor `json:"anchor"`
		ServiceID     string           `json:"serviceId"`
		Floor         bootstrap.Floor  `json:"floor"`
		Purpose       string           `json:"purpose"`
	}
	if identity.Decode(out.Bytes(), &input, true) != nil || input.SchemaVersion != 1 ||
		input.Purpose != "administrator" || input.ServiceID != "fixture-admin-service" ||
		input.Anchor.Validate() != nil || input.Anchor.LastTransition != "" || len(input.Profile) > 12_000 {
		t.Fatal("invalid administrator export envelope")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(input.Profile)
	var profile struct {
		SchemaVersion int              `json:"schemaVersion"`
		Anchor        bootstrap.Anchor `json:"anchor"`
		Service       string           `json:"service"`
	}
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != input.Profile ||
		identity.Decode(raw, &profile, true) != nil || profile.SchemaVersion != 1 || profile.Anchor != input.Anchor {
		t.Fatal("expected a canonical base64url v1 installation profile")
	}
	d, floor, err := bootstrap.VerifyDescriptor(profile.Service, input.Anchor, bootstrap.Floor{}, now)
	if err != nil || floor != input.Floor || floor.Revision != 1 || d.ServiceID != input.ServiceID ||
		d.IssuedAt != now.Unix() || d.NotBefore != now.Unix() || d.Expires != now.Add(15*time.Minute).Unix() ||
		d.Issuer != "https://device-id.example.invalid/realms/device" || d.APIOrigin != "https://device-api.example.invalid" ||
		d.ClientID != "syn443-android" || d.ControlPanelOrigin != "https://console.example.invalid" ||
		len(d.Roots) != 1 || d.AdminBootstrap == nil {
		t.Fatal("unexpected signed service or installation floor")
	}
	admin := bootstrap.AdminBootstrap{
		Issuer:       "https://admin-id.example.invalid/realms/control",
		APIOrigin:    "https://admin-api.example.invalid",
		ClientID:     bootstrap.AdminClientID,
		Audience:     bootstrap.AdminAudience,
		AssuranceACR: bootstrap.AdminAssuranceACR,
	}
	if *d.AdminBootstrap != admin {
		t.Fatal("missing separate administrative discovery")
	}
	if _, err := bootstrap.VerifyDeviceBootstrapAuthority(profile.Service, input.Anchor, input.Floor, time.Unix(d.Expires-1, 0)); err != nil {
		t.Fatal("profile unavailable during its last valid second")
	}
	for _, outside := range []int64{d.NotBefore - 1, d.Expires} {
		if _, _, err := bootstrap.VerifyDescriptor(profile.Service, input.Anchor, input.Floor, time.Unix(outside, 0)); err == nil {
			t.Fatal("profile accepted outside its validity interval")
		}
	}
	other := input
	out.Reset()
	if serviceExport(&out, now) != nil || identity.Decode(out.Bytes(), &other, true) != nil ||
		other.Anchor.SPKI == input.Anchor.SPKI || other.Floor == input.Floor {
		t.Fatal("a second invocation must create independent trust material")
	}
	if _, _, err := bootstrap.VerifyDescriptor(profile.Service, other.Anchor, bootstrap.Floor{}, now); err == nil {
		t.Fatal("accepted the profile under a different installation root")
	}
	if _, _, err := bootstrap.VerifyDescriptor(profile.Service, input.Anchor, other.Floor, now); err == nil {
		t.Fatal("accepted a different signed publication at the same revision")
	}
}
