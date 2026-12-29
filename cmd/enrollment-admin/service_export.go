package main

import (
	"encoding/base64"
	"io"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/bootstrap"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

// Export one existing signed service. The expected installation authority and
// the last accepted descriptor floor come from the operator, outside the profile.
// This path has no root key, invitation, grant, database or network dependency.
func exportService(input io.Reader, output io.Writer, clock func() time.Time) error {
	const inputLimit = 16 * 1024
	if input == nil || output == nil || clock == nil {
		return identity.ErrInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(input, inputLimit+1))
	defer clear(raw)
	var request struct {
		SchemaVersion int              `json:"schemaVersion"`
		Profile       string           `json:"profile"`
		Anchor        bootstrap.Anchor `json:"anchor"`
		ServiceID     string           `json:"serviceId"`
		Purpose       string           `json:"purpose"`
		Floor         struct {
			ServiceID *string `json:"serviceId"`
			Revision  *int64  `json:"revision"`
			Hash      *string `json:"hash"`
		} `json:"floor"`
	}
	if err != nil || len(raw) > inputLimit || identity.DecodeOperatorDocument(raw, &request) != nil ||
		request.SchemaVersion != 1 || request.Anchor.Validate() != nil || request.Anchor.LastTransition != "" ||
		request.Floor.ServiceID == nil || request.Floor.Revision == nil || request.Floor.Hash == nil ||
		request.ServiceID == "" || len(request.Profile) == 0 || len(request.Profile) > 12_000 ||
		(request.Purpose != "service" && request.Purpose != "administrator") {
		return identity.ErrInvalid
	}
	body, err := base64.RawURLEncoding.Strict().DecodeString(request.Profile)
	defer clear(body)
	var profile installationProfile
	if err != nil || base64.RawURLEncoding.EncodeToString(body) != request.Profile ||
		identity.DecodeOperatorDocument(body, &profile) != nil || profile.Anchor != request.Anchor {
		return identity.ErrInvalid
	}
	floor := bootstrap.Floor{ServiceID: *request.Floor.ServiceID, Revision: *request.Floor.Revision, Hash: *request.Floor.Hash}
	// Capture the time only after reading all input. The output cannot advance
	// the receiver's anchor, even when the source is a rotation profile.
	now := clock()
	service, err := bootstrap.VerifyServiceExport(profile.Service, request.Anchor, floor, now)
	if err != nil || service.ServiceID != request.ServiceID ||
		request.Purpose == "administrator" && (service.AdminBootstrap == nil || service.ControlPanelOrigin == "") {
		return identity.ErrInvalid
	}
	switch profile.SchemaVersion {
	case 1:
		if profile.Upgrade != nil {
			return identity.ErrInvalid
		}
	case 2:
		upgrade := profile.Upgrade
		if upgrade == nil || upgrade.PreviousAnchor.LastTransition != "" {
			return identity.ErrInvalid
		}
		next, err := bootstrap.AdvanceRoot(upgrade.Rotation, upgrade.PreviousAnchor, now)
		next.LastTransition = ""
		if err != nil || next != request.Anchor {
			return identity.ErrInvalid
		}
		for _, publicKey := range service.Roots {
			if publicKey == upgrade.PreviousAnchor.SPKI {
				return identity.ErrInvalid
			}
		}
	default:
		return identity.ErrInvalid
	}

	// Android parses this carrier lexically. A final LF would change it.
	link := []byte("syn443://service/v1#" + profile.Service)
	n, err := output.Write(link)
	if err == nil && n != len(link) {
		return io.ErrShortWrite
	}
	return err
}
