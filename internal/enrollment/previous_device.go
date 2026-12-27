package enrollment

import (
	"context"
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

// PreviousDevice is a temporary allowance for one existing binding. The
// device ID is checked against the stored registration, never read from a JWT.
type PreviousDevice struct {
	Issuer     string `json:"issuer"`
	Subject    string `json:"subject"`
	Thumbprint string `json:"thumbprint"`
	DeviceID   string `json:"deviceId"`
	Until      int64  `json:"until"`
}

func (PreviousDevice) String() string   { return "PreviousDevice([redacted])" }
func (PreviousDevice) GoString() string { return "PreviousDevice([redacted])" }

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

// ValidatePreviousDevice accepts an expired, otherwise valid entry. It will
// be inert on restart, without requiring the retired realm to be online.
func (c Config) ValidatePreviousDevice() error {
	p := c.PreviousDevice
	if p == nil {
		return nil
	}
	host := realmHost(c.Issuer)
	if host == "" || host != realmHost(p.Issuer) || c.Issuer == p.Issuer ||
		p.Subject == "" || len(p.Subject) > 256 || !utf8.ValidString(p.Subject) ||
		strings.IndexFunc(p.Subject, unicode.IsControl) >= 0 || strings.IndexFunc(p.Subject, unicode.IsSpace) >= 0 ||
		!overlayDigest(p.Thumbprint) || !overlayDigest(p.DeviceID) ||
		p.Until <= 0 || p.Until > time.Now().Add(7*24*time.Hour).Unix() {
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
	if c.PreviousDevice == nil || c.PreviousDevice.Until <= time.Now().Unix() {
		return primary, nil
	}
	pin := *c.PreviousDevice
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
	if issuer == v.issuer {
		return v.primary.Verify(ctx, token, now)
	}
	pin := v.pin
	if issuer != pin.Issuer || subject != pin.Subject || thumbprint != pin.Thumbprint ||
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
