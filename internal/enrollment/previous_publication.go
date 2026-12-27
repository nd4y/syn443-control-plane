package enrollment

import (
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

// A permanent grant is never a general-purpose primary or migration grant.
func (old *PreviousDevice) matchesTerm(g Grant) bool {
	if g.Until == PermanentDeviceUntil {
		return old.permanent() && g.Issuer == old.Issuer && g.Subject == old.Subject && g.DeviceLimit == 1
	}
	return old == nil || !old.Permanent || g.Issuer != old.Issuer
}

// ValidatePublicationGrant checks active worker inputs before they enter the
// publication map. Every actual delivery also checks the locked device.
func (c Config) ValidatePublicationGrant(g Grant, now time.Time) error {
	if c.ValidatePreviousDevice() != nil || !c.MatchesDeviceGrant(g) {
		return identity.ErrInvalid
	}
	return g.validate(now, c.PreviousDevice.permanent())
}

func (old *PreviousDevice) validatesGrant(g Grant, now time.Time) bool {
	return old.matchesTerm(g) && g.validate(now, old.permanent()) == nil
}

// MatchesDeviceGrant keeps the normal single-issuer rule. A transition can
// preserve one previously approved device, never another account from the
// previous authority. Do not shorten a signed grant in place: the database
// and worker compare a fingerprint over all its original fields.
func (c Config) MatchesDeviceGrant(g Grant) bool {
	old := c.PreviousDevice
	if !old.matchesTerm(g) {
		return false
	}
	if old.replacement() && g.Issuer == old.PrimaryIssuer && g.Subject == old.PrimarySubject {
		return false
	}
	if g.Issuer == c.Issuer {
		return g.Issuer != ""
	}
	return old != nil && g.Issuer == old.Issuer && g.Subject == old.Subject && g.DeviceLimit == 1 && g.Until <= old.Until
}

// Already approved refreshes and capability deliveries need not carry an
// OIDC receipt. Reapply the same device boundary to these worker paths.
// Policy, refresh and offline deadlines are capped by g.Until.
func (old *PreviousDevice) allowedPublication(g Grant, owner, device, jkt string, approved bool, now time.Time) bool {
	if !old.matchesTerm(g) {
		return false
	}
	if old == nil {
		return true
	}
	if g.Issuer != old.Issuer {
		return !old.overlaps(owner, device, jkt) &&
			(!old.replacement() || g.Issuer == old.PrimaryIssuer && g.Subject != old.PrimarySubject)
	}
	return approved && device == old.DeviceID && jkt == old.Thumbprint && owner == Owner(old.Issuer, old.Subject) &&
		g.Subject == old.Subject && g.DeviceLimit == 1 && now.Unix() < g.Until && g.Until <= old.Until
}
