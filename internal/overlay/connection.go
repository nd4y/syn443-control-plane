package overlay

import (
	"fmt"
	"io"

	"github.com/nd4y/syn443-control-plane/internal/overlay/binding"
)

// IdentityRef is a reference to local state, never a private key or filesystem path.
type IdentityRef struct {
	ServiceID string `json:"-"`
	OwnerTag  string `json:"-"`
	DeviceID  string `json:"-"`
	Epoch     int64  `json:"-"`
}

func (IdentityRef) String() string               { return "OverlayIdentityRef([redacted])" }
func (IdentityRef) GoString() string             { return "OverlayIdentityRef([redacted])" }
func (v IdentityRef) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, v.String()) }

// ProviderConfig is closed to this package. A future provider supplies its own
// type rather than inheriting NetBird's management endpoint.
type ProviderConfig interface{ overlayConfig() }

type NetBirdConfig struct {
	ManagementURL string `json:"-"`
}

func (NetBirdConfig) overlayConfig()               {}
func (NetBirdConfig) String() string               { return "NetBirdConfig([redacted])" }
func (NetBirdConfig) GoString() string             { return "NetBirdConfig([redacted])" }
func (v NetBirdConfig) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, v.String()) }

// OverlayConnection is the identity-bearing part of an overlay assignment.
// Native routing, DNS and direct/VLESS selection stay outside this stable key.
type OverlayConnection struct {
	OverlayID      string               `json:"-"`
	ProviderType   binding.ProviderType `json:"-"`
	ResourceID     string               `json:"-"`
	NetworkID      string               `json:"-"`
	IdentityRef    IdentityRef          `json:"-"`
	EngineRef      binding.EngineRef    `json:"-"`
	ProviderConfig ProviderConfig       `json:"-"`
}

func (OverlayConnection) String() string               { return "OverlayConnection([redacted])" }
func (OverlayConnection) GoString() string             { return "OverlayConnection([redacted])" }
func (v OverlayConnection) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, v.String()) }

func connectionFromV1(a Address) (OverlayConnection, error) {
	if a.Provider != binding.NetBirdWire {
		return OverlayConnection{}, ErrInvalid
	}
	return OverlayConnection{
		OverlayID: a.OverlayID, ProviderType: binding.NetBird, ResourceID: a.ResourceID, NetworkID: a.NetworkID,
		IdentityRef: IdentityRef{ServiceID: a.ServiceID, OwnerTag: a.OwnerTag, DeviceID: a.DeviceID, Epoch: a.IdentityEpoch},
		EngineRef:   binding.NetBirdEngine, ProviderConfig: NetBirdConfig{ManagementURL: a.ManagementURL},
	}, nil
}

func (c OverlayConnection) Namespace() (string, error) {
	if err := c.ProviderType.CheckV1(c.EngineRef); err != nil {
		return "", err
	}
	config, ok := c.ProviderConfig.(NetBirdConfig)
	if !ok {
		return "", ErrInvalid
	}
	id := c.IdentityRef
	a := Address{
		ServiceID: id.ServiceID, OwnerTag: id.OwnerTag, DeviceID: id.DeviceID, IdentityEpoch: id.Epoch,
		OverlayID: c.OverlayID, Provider: binding.NetBirdWire, ResourceID: c.ResourceID, NetworkID: c.NetworkID,
		ManagementURL: config.ManagementURL,
	}
	return a.netBirdNamespaceV1()
}
