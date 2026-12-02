package bootstrap

import (
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/contracts"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

type wireParts struct {
	Header    string `json:"header"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

func (p wireParts) compact() string {
	return strings.Join([]string{p.Header, p.Payload, p.Signature}, ".")
}
func TestSharedGoKotlinBootstrapCertificates(t *testing.T) {
	raw, e := contracts.Files.ReadFile("v1/bootstrap-wire-vectors.json")
	if e != nil {
		t.Fatal(e)
	}
	var fixture struct {
		Version  int       `json:"version"`
		Now      int64     `json:"now"`
		Anchor   Anchor    `json:"anchor"`
		Manifest wireParts `json:"manifest"`
		Floor    Floor     `json:"floor"`
		Previous wireParts `json:"previous"`
		Next     wireParts `json:"next"`
		Advanced Anchor    `json:"advanced"`
		Fresh    wireParts `json:"fresh"`
		NewFloor Floor     `json:"newFloor"`
		Code     string    `json:"code"`
	}
	if identity.Decode(raw, &fixture, true) != nil || fixture.Version != 1 {
		t.Fatal("shared bootstrap fixture")
	}
	now := time.Unix(fixture.Now, 0)
	d, floor, e := VerifyDescriptor(fixture.Manifest.compact(), fixture.Anchor, Floor{}, now)
	if e != nil || floor != fixture.Floor {
		t.Fatal("shared service floor", e)
	}
	advanced, e := AdvanceRoot(Rotation{fixture.Previous.compact(), fixture.Next.compact()}, fixture.Anchor, now)
	if e != nil || advanced != fixture.Advanced {
		t.Fatal("shared dual-authority transition", e)
	}
	_, next, e := VerifyDescriptor(fixture.Fresh.compact(), advanced, floor, now)
	if e != nil || next != fixture.NewFloor {
		t.Fatal("shared new root descriptor", e)
	}
	if _, _, e := VerifyDescriptor(fixture.Manifest.compact(), advanced, Floor{}, now); e == nil {
		t.Fatal("shared retired root remained enrollment authority")
	}
	// Android projects the same signed descriptor into Bootstrap, including the
	// empty development CA and omitting the absent optional control origin.
	const expectedAuthority = "4YF1DZlnS3g7431wIA_3OZZpUVIfBLTU-cB7FKqXdDc"
	if got, err := VerifyDeviceBootstrapAuthority(fixture.Manifest.compact(), fixture.Anchor, floor, now); err != nil || got != expectedAuthority {
		t.Fatal("shared original device bootstrap projection differs", err)
	}
	if got, err := VerifyDeviceBootstrapAuthority(fixture.Fresh.compact(), advanced, next, now); err != nil || got != expectedAuthority {
		t.Fatal("same operational profile changed after offline root rotation", err)
	}
	if got, err := VerifyDeviceBootstrapAuthority(fixture.Manifest.compact(), advanced, Floor{}, now); err == nil || got != "" {
		t.Fatal("retired anchor created a device authority")
	}
	link, e := Link(Invitation{ServiceID: d.ServiceID, Origin: d.APIOrigin, Code: fixture.Code, Manifest: fixture.Manifest.compact()})
	if e != nil {
		t.Fatal(e)
	}
	if value, e := AuthenticateLink(link, fixture.Anchor, Floor{}, now); e != nil || value.Floor != floor || value.Code != fixture.Code {
		t.Fatal("shared authenticated invitation", e)
	}
}
