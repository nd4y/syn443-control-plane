package enrollment

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

// PermanentDeviceUntil represents no scheduled expiry for one confirmed
// replacement. It does not extend an access token or a signed policy lease.
const PermanentDeviceUntil int64 = 253402300799

// PreviousDevice is an allowance for one existing binding. The
// device ID is checked against the stored registration, never read from a JWT.
type PreviousDevice struct {
	Issuer         string `json:"issuer"`
	Subject        string `json:"subject"`
	Thumbprint     string `json:"thumbprint"`
	DeviceID       string `json:"deviceId"`
	Until          int64  `json:"until"`
	Permanent      bool   `json:"permanent,omitempty"`
	PrimaryIssuer  string `json:"primaryIssuer,omitempty"`
	PrimarySubject string `json:"primarySubject,omitempty"`
}

func (PreviousDevice) String() string   { return "PreviousDevice([redacted])" }
func (PreviousDevice) GoString() string { return "PreviousDevice([redacted])" }

// Only absence of both fields selects the legacy login. An empty or null
// replacement supplied by a configuration template must not re-enable it.
func (old *PreviousDevice) UnmarshalJSON(raw []byte) error {
	type record PreviousDevice
	var value record
	var fields map[string]json.RawMessage
	if identity.Decode(raw, &value, true) != nil || json.Unmarshal(raw, &fields) != nil {
		return identity.ErrInvalid
	}
	if string(fields["permanent"]) == "null" {
		return identity.ErrInvalid
	}
	if (fields["primaryIssuer"] != nil || fields["primarySubject"] != nil) &&
		(value.PrimaryIssuer == "" || value.PrimarySubject == "") {
		return identity.ErrInvalid
	}
	*old = PreviousDevice(value)
	return nil
}

var realmPath = regexp.MustCompile(`^/realms/[a-zA-Z0-9._-]{1,128}$`)
var realmHostLabel = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

func realmHost(issuer string) string {
	u, err := url.Parse(issuer)
	if err != nil || u.Hostname() == "" || u.User != nil || issuer != "https://"+u.Host+u.Path ||
		!realmPath.MatchString(u.Path) || u.Path == "/realms/." || u.Path == "/realms/.." ||
		strings.HasSuffix(u.Host, ":") || len(u.Hostname()) > 253 {
		return ""
	}
	if port := u.Port(); port != "" {
		value, err := strconv.ParseUint(port, 10, 16)
		if err != nil || value == 0 || strconv.FormatUint(value, 10) != port {
			return ""
		}
	}
	if strings.HasPrefix(u.Host, "[") {
		ip, err := netip.ParseAddr(u.Hostname())
		if err != nil || !ip.Is6() || ip.Zone() != "" {
			return ""
		}
	} else {
		for _, label := range strings.Split(u.Hostname(), ".") {
			if !realmHostLabel.MatchString(label) {
				return ""
			}
		}
	}
	return u.Host
}

func validTransitionSubject(subject string) bool {
	return subject != "" && len(subject) <= 256 && utf8.ValidString(subject) &&
		strings.IndexFunc(subject, unicode.IsControl) < 0 && strings.IndexFunc(subject, unicode.IsSpace) < 0
}

func (old *PreviousDevice) replacement() bool {
	return old != nil && old.PrimaryIssuer != "" && old.PrimarySubject != ""
}

func (old *PreviousDevice) permanent() bool {
	return old.replacement() && old.Permanent && old.Until == PermanentDeviceUntil &&
		old.Issuer != old.PrimaryIssuer && old.Subject != "" && old.DeviceID != "" && old.Thumbprint != ""
}

// matchesLogin checks a verified principal against the single active login.
// The registered device and owner are checked separately under the SQL lock.
func (old *PreviousDevice) matchesLogin(p identity.Principal, now int64) bool {
	if old == nil || now >= old.Until || now >= p.Expires || p.Thumbprint != old.Thumbprint || !p.HasScope("syn443.enroll") {
		return false
	}
	if old.replacement() {
		return p.Issuer == old.PrimaryIssuer && p.Subject == old.PrimarySubject
	}
	return old.PrimaryIssuer == "" && old.PrimarySubject == "" && p.Issuer == old.Issuer && p.Subject == old.Subject
}

// ValidatePreviousDevice permits startup after expiry. A replacement keeps
// the reserved key and primary account isolated even when login has expired.
func (c Config) ValidatePreviousDevice() error {
	p := c.PreviousDevice
	if p == nil {
		return nil
	}
	host := realmHost(c.Issuer)
	if host == "" || host != realmHost(p.Issuer) || c.Issuer == p.Issuer ||
		!validTransitionSubject(p.Subject) ||
		!overlayDigest(p.Thumbprint) || !overlayDigest(p.DeviceID) ||
		p.Until <= 0 || p.Permanent != p.permanent() ||
		(!p.Permanent && p.Until > time.Now().Add(7*24*time.Hour).Unix()) {
		return identity.ErrInvalid
	}
	if (p.PrimaryIssuer != "" || p.PrimarySubject != "") &&
		(p.PrimaryIssuer != c.Issuer || !validTransitionSubject(p.PrimarySubject)) {
		return identity.ErrInvalid
	}
	return nil
}

type deviceVerifier struct {
	issuer   string
	primary  Verifier
	pin      PreviousDevice
	previous Verifier
}

// DeviceVerifier is for device OIDC only. Neither provider is ever tried as
// a fallback for the other. The web verifier retains its own issuer and client.
func (c Config) DeviceVerifier(ctx context.Context, transport http.RoundTripper, primary Verifier) (Verifier, error) {
	if primary == nil || c.ValidatePreviousDevice() != nil {
		return nil, identity.ErrInvalid
	}
	if c.PreviousDevice == nil {
		return primary, nil
	}
	pin := *c.PreviousDevice
	if pin.replacement() {
		return &deviceVerifier{issuer: c.Issuer, primary: primary, pin: pin}, nil
	}
	if pin.Until <= time.Now().Unix() {
		return primary, nil
	}
	previous, err := identity.NewPreviousDeviceProvider(ctx, pin.Issuer, c.Audience, c.ClientID, transport)
	if err != nil {
		return nil, err
	}
	return &deviceVerifier{issuer: c.Issuer, primary: primary, pin: pin, previous: previous}, nil
}

func (v *deviceVerifier) Verify(ctx context.Context, token string, now time.Time) (identity.Principal, error) {
	issuer, subject, thumbprint, err := identity.DeviceTokenHint(token)
	if err != nil || ctx == nil || ctx.Err() != nil {
		return identity.Principal{}, identity.ErrInvalid
	}
	pin := v.pin
	if issuer == v.issuer {
		p, err := v.primary.Verify(ctx, token, now)
		if !pin.replacement() {
			return p, err
		}
		if err != nil || ctx.Err() != nil || p.Issuer != issuer || p.Subject != subject || p.Thumbprint != thumbprint {
			return identity.Principal{}, identity.ErrInvalid
		}
		if (p.Subject == pin.PrimarySubject || p.Thumbprint == pin.Thumbprint) &&
			!pin.matchesLogin(p, max(now.Unix(), time.Now().Unix())) {
			return identity.Principal{}, identity.ErrInvalid
		}
		return p, nil
	}
	if v.previous == nil || issuer != pin.Issuer || subject != pin.Subject || thumbprint != pin.Thumbprint ||
		now.Unix() >= pin.Until || time.Now().Unix() >= pin.Until {
		return identity.Principal{}, identity.ErrInvalid
	}
	ctx, cancel := context.WithDeadline(ctx, time.Unix(pin.Until, 0))
	defer cancel()
	p, err := v.previous.Verify(ctx, token, now)
	if err != nil || ctx.Err() != nil || time.Now().Unix() >= pin.Until ||
		p.Issuer != pin.Issuer || p.Subject != pin.Subject || p.Thumbprint != pin.Thumbprint {
		return identity.Principal{}, identity.ErrInvalid
	}
	return p, nil
}
