package enrollment

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestPermanentPinRequiresConfirmedReplacement(t *testing.T) {
	c := Config{Issuer: "https://identity.example.invalid/realms/current"}
	p := PreviousDevice{Issuer: "https://identity.example.invalid/realms/former", Subject: "member", DeviceID: identity.Hash([]byte("device")), Thumbprint: identity.Hash([]byte("key")), PrimaryIssuer: c.Issuer, PrimarySubject: "new", Until: PermanentDeviceUntil, Permanent: true}
	c.PreviousDevice = &p
	if err := c.ValidatePreviousDevice(); err != nil {
		t.Fatal(err)
	}
	for i, change := range []func(*PreviousDevice){
		func(x *PreviousDevice) { x.Permanent = false },
		func(x *PreviousDevice) { x.PrimaryIssuer = ""; x.PrimarySubject = "" },
		func(x *PreviousDevice) { x.PrimarySubject = "" },
		func(x *PreviousDevice) { x.PrimaryIssuer = x.Issuer },
		func(x *PreviousDevice) { x.DeviceID = "" },
		func(x *PreviousDevice) { x.Thumbprint = "" },
		func(x *PreviousDevice) { x.Until-- },
		func(x *PreviousDevice) { x.Until = time.Now().Add(time.Hour).Unix() },
	} {
		x := p
		change(&x)
		c.PreviousDevice = &x
		if c.ValidatePreviousDevice() == nil {
			t.Fatalf("accepted pin %d", i)
		}
	}
	var bad PreviousDevice
	if json.Unmarshal([]byte(`{"permanent":null}`), &bad) == nil {
		t.Fatal("null term")
	}
	g := Grant{Issuer: p.Issuer, Subject: p.Subject, Until: p.Until, DeviceLimit: 1}
	owner := Owner(p.Issuer, p.Subject)
	now := time.Now().Add(30 * 24 * time.Hour)
	var missing *PreviousDevice
	if !p.allowedPublication(g, owner, p.DeviceID, p.Thumbprint, true, now) ||
		missing.allowedPublication(g, owner, p.DeviceID, p.Thumbprint, true, now) ||
		p.allowedPublication(g, owner, p.DeviceID, p.Thumbprint, false, now) ||
		p.allowedPublication(g, owner, p.DeviceID, "other", true, now) ||
		p.allowedPublication(g, owner, "other", p.Thumbprint, true, now) {
		t.Fatal("wrong approved binding")
	}
}
