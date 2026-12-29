package main

import (
	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"testing"
)

func TestControlAdmissionRejectsDivergentWorkerPolicies(t *testing.T) {
	common := catalog.RuntimeConfig{
		Audience: identity.ControlAudience, Issuer: "https://identity.example.invalid/realms/control",
		ClientIDs: []string{"syn443-control-web", identity.ControlMobileClient},
		Origin:    "https://control.example.invalid", AssuranceACR: "2", EncryptionKey: "fixture",
	}
	layers := deviceprovisioning.ConfigurationRuntimeConfig{ControlOrigin: common.Origin, Issuer: common.Issuer, Audience: common.Audience, AssuranceACR: common.AssuranceACR, ClientIDs: common.ClientIDs, SourceEncryptionKey: common.EncryptionKey}
	invites := invitation.Config{ControlOrigin: common.Origin, Issuer: common.Issuer, Audience: common.Audience, AssuranceACR: common.AssuranceACR, ClientIDs: common.ClientIDs}
	check := func(layerOK, inviteOK bool) {
		t.Helper()
		if sameConfigurationPolicy(common, layers) != layerOK || sameInvitationPolicy(common, invites) != inviteOK {
			t.Fatal("mismatched operator policy")
		}
	}
	check(true, true)
	common.MobileAssuranceACR = identity.ControlMobileACR
	check(false, false)
	layers.MobileAssuranceACR = identity.ControlMobileACR
	check(true, false)
	invites.MobileAssuranceACR = identity.ControlMobileACR
	check(true, true)
	for _, change := range []func(*catalog.RuntimeConfig){
		func(c *catalog.RuntimeConfig) { c.Origin += ".other" },
		func(c *catalog.RuntimeConfig) { c.Issuer += "/other" },
		func(c *catalog.RuntimeConfig) { c.Audience = "syn443-api" },
		func(c *catalog.RuntimeConfig) { c.ClientIDs = c.ClientIDs[:1] },
		func(c *catalog.RuntimeConfig) { c.ClientIDs = []string{c.ClientIDs[1], c.ClientIDs[0]} },
		func(c *catalog.RuntimeConfig) { c.AssuranceACR = identity.ControlMobileACR },
		func(c *catalog.RuntimeConfig) { c.MobileAssuranceACR = "" },
	} {
		changed := common
		change(&changed)
		if sameConfigurationPolicy(changed, layers) || sameInvitationPolicy(changed, invites) {
			t.Fatal("uncoordinated control policy accepted")
		}
	}
	layers.SourceEncryptionKey += "other"
	check(false, true)
}
