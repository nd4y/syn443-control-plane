package identity

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"time"
)

// These pins are shared by the signed Android discovery data and the
// operator-owned runtime files. A caller never supplies them over the API.
const (
	ControlMobileClient = "syn443-control-mobile"
	ControlAudience     = "syn443-control-api"
	ControlMobileACR    = "urn:syn443:loa:2"
)

// MobileAssuranceACR is opt-in. Older configurations omit it entirely and
// keep their exact common ACR for every explicitly allowed client.
type MobileAssuranceACR string

func (m *MobileAssuranceACR) UnmarshalJSON(raw []byte) error {
	var value string
	if json.Unmarshal(raw, &value) != nil || value != ControlMobileACR {
		return ErrInvalid
	}
	*m = MobileAssuranceACR(value)
	return nil
}

func (m MobileAssuranceACR) ValidFor(clients []string) bool {
	return m == "" || m == ControlMobileACR && slices.Contains(clients, ControlMobileClient)
}

type controlAssurance struct {
	base     string
	required string
}

// NewControlProvider belongs only to the control API and its receipt verifiers.
// The configured issuer, audience and exact signed azp are checked by the
// same OIDC verifier that checks the signature, including after a key rotation.
func NewControlProvider(ctx context.Context, issuer, audience, clientID string, transport http.RoundTripper, loopbackFixture bool, baseACR string, mobileACR MobileAssuranceACR) (*Provider, error) {
	if audience != ControlAudience || (clientID != ControlMobileClient && clientID != "syn443-control-web") ||
		baseACR == "" || (mobileACR != "" && (mobileACR != ControlMobileACR || len(baseACR) > 128)) {
		return nil, ErrInvalid
	}
	provider, err := NewProvider(ctx, issuer, audience, clientID, transport, loopbackFixture)
	if err != nil {
		return nil, err
	}
	if mobileACR != "" {
		required := baseACR
		if clientID == ControlMobileClient {
			required = string(mobileACR)
		}
		provider.assurance = controlAssurance{base: baseACR, required: required}
	}
	return provider, nil
}

func (p *Provider) verifyToken(token string, now time.Time) (Principal, error) {
	principal, err := p.oidc.Verify(token, now)
	if err != nil {
		return Principal{}, err
	}
	principal.control = p.assurance
	return principal, nil
}

// ControlMFAUntil selects exactly one signed ACR for the verified client.
// A node using a different base policy cannot consume this proof. The
// underlying method still requires a recent auth_time and a strong AMR.
func (p Principal) ControlMFAUntil(configured string, now time.Time) int64 {
	if p.control.base != "" {
		if p.control.base != configured {
			return 0
		}
		configured = p.control.required
	}
	return p.MFAUntil(configured, now)
}
