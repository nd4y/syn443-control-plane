package main

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/bootstrap"
)

// Produce only public inputs for a single disposable enrollment-admin invocation.
func serviceExport(out io.Writer, now time.Time) error {
	anchor, signer, err := key("offline-fixture-admin", 1)
	if err != nil {
		return err
	}
	online, _, err := key("online-fixture-admin", 1)
	if err != nil {
		return err
	}
	admin := bootstrap.AdminBootstrap{
		Issuer:       "https://admin-id.example.invalid/realms/control",
		APIOrigin:    "https://admin-api.example.invalid",
		ClientID:     bootstrap.AdminClientID,
		Audience:     bootstrap.AdminAudience,
		AssuranceACR: bootstrap.AdminAssuranceACR,
	}
	descriptor := bootstrap.Descriptor{
		SchemaVersion:      1,
		Audience:           "syn443-client-bootstrap",
		RootEpoch:          anchor.Epoch,
		Revision:           1,
		ServiceID:          "fixture-admin-service",
		ClientID:           "syn443-android",
		Issuer:             "https://device-id.example.invalid/realms/device",
		APIOrigin:          "https://device-api.example.invalid",
		ControlPanelOrigin: "https://console.example.invalid",
		AdminBootstrap:     &admin,
		Roots:              map[string]string{online.ID: online.SPKI},
		IssuedAt:           now.Unix(),
		NotBefore:          now.Unix(),
		Expires:            now.Add(15 * time.Minute).Unix(),
	}
	service, err := bootstrap.SignDescriptor(descriptor, anchor, signer, now)
	if err != nil {
		return err
	}
	verified, floor, err := bootstrap.VerifyDescriptor(service, anchor, bootstrap.Floor{}, now)
	if err != nil {
		return err
	}
	profile, err := json.Marshal(struct {
		SchemaVersion int              `json:"schemaVersion"`
		Anchor        bootstrap.Anchor `json:"anchor"`
		Service       string           `json:"service"`
	}{1, anchor, service})
	if err != nil {
		return err
	}
	encoded := base64.RawURLEncoding.EncodeToString(profile)
	if len(encoded) > 12_000 {
		return bootstrap.ErrUntrusted
	}
	return json.NewEncoder(out).Encode(struct {
		SchemaVersion int              `json:"schemaVersion"`
		Profile       string           `json:"profile"`
		Anchor        bootstrap.Anchor `json:"anchor"`
		ServiceID     string           `json:"serviceId"`
		Floor         bootstrap.Floor  `json:"floor"`
		Purpose       string           `json:"purpose"`
	}{1, encoded, anchor, verified.ServiceID, floor, "administrator"})
}
