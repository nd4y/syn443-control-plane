package enrollment

import "time"

// MatchesDeviceGrant keeps the normal single-issuer rule. A transition can
// preserve one previously approved device, never another account from the
// previous authority. Do not shorten a signed grant in place: the database
// and worker compare a fingerprint over all its original fields.
func (c Config) MatchesDeviceGrant(g Grant) bool {
	old := c.PreviousDevice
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
