package enrollment

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestPreviousDeviceReplacementRequiresBothPrimaryFields(t *testing.T) {
	c := transitionConfig()
	pin := c.PreviousDevice
	if pin.replacement() || (*PreviousDevice)(nil).replacement() {
		t.Fatal("replacement enabled without an explicit primary identity")
	}
	raw, err := json.Marshal(pin)
	if err != nil || strings.Contains(string(raw), "primary") {
		t.Fatal("legacy configuration changed")
	}
	for _, field := range []string{
		`"primaryIssuer":""`, `"primarySubject":null`,
		`"primaryIssuer":null,"primarySubject":null`, `"primaryIssuer":"","primarySubject":""`,
	} {
		var decoded PreviousDevice
		data := strings.TrimSuffix(string(raw), "}") + "," + field + "}"
		if identity.Decode([]byte(data), &decoded, true) == nil {
			t.Fatal("empty replacement fields enabled legacy login")
		}
	}
	for _, invalid := range [][2]string{
		{c.Issuer, ""}, {"", "user"}, {pin.Issuer, "user"},
		{"https://id.example.invalid/realms/other", "user"},
		{c.Issuer, "bad user"}, {c.Issuer, "bad\x00user"}, {c.Issuer, strings.Repeat("x", 257)},
		{c.Issuer, string([]byte{0xff})},
	} {
		pin.PrimaryIssuer, pin.PrimarySubject = invalid[0], invalid[1]
		if c.ValidatePreviousDevice() == nil {
			t.Fatal("partial or ambiguous primary identity")
		}
	}
	pin.PrimaryIssuer, pin.PrimarySubject = c.Issuer, "new-user"
	raw, err = json.Marshal(pin)
	var parsed PreviousDevice
	if err != nil || !strings.Contains(string(raw), `"primaryIssuer":`) || !strings.Contains(string(raw), `"primarySubject":`) ||
		identity.Decode(raw, &parsed, true) != nil || parsed != *pin || !parsed.replacement() || c.ValidatePreviousDevice() != nil {
		t.Fatal("cannot read the full replacement configuration")
	}
}

func TestPreviousDeviceMatchesExactlyOneLoginPerPhase(t *testing.T) {
	c := transitionConfig()
	pin := c.PreviousDevice
	now := pin.Until - 60
	login := identity.Principal{Issuer: pin.Issuer, Subject: pin.Subject, Thumbprint: pin.Thumbprint, Expires: now + 120, Scope: "openid syn443.enroll"}
	if (*PreviousDevice)(nil).matchesLogin(login, now) {
		t.Fatal("missing device admitted")
	}
	next := login
	next.Issuer = c.Issuer // Subject text can be identical in two realms.
	for _, replacement := range []bool{false, true} {
		want, other := login, next
		if replacement {
			pin.PrimaryIssuer, pin.PrimarySubject = next.Issuer, next.Subject
			want, other = next, login
		}
		if !pin.matchesLogin(want, pin.Until-1) || pin.matchesLogin(want, pin.Until) || pin.matchesLogin(other, now) {
			t.Fatal("login phase or deadline ignored")
		}
		for _, change := range []func(*identity.Principal){
			func(p *identity.Principal) { p.Subject = "other" },
			func(p *identity.Principal) { p.Thumbprint = identity.Hash([]byte("other")) },
			func(p *identity.Principal) { p.Scope = "openid syn443.enroll.other" },
			func(p *identity.Principal) { p.Expires = now },
		} {
			bad := want
			change(&bad)
			if pin.matchesLogin(bad, now) {
				t.Fatal("invalid binding, scope or expiry accepted")
			}
		}
	}
}

type replacementPrimaryVerifier struct {
	oidc  identity.OIDC
	calls int
}

func (v *replacementPrimaryVerifier) Verify(_ context.Context, raw string, now time.Time) (identity.Principal, error) {
	v.calls++
	return v.oidc.Verify(raw, now)
}

func TestReplacementVerifiesPrimaryOnlyAndKeepsReservationAfterExpiry(t *testing.T) {
	ctx := context.Background()
	c := transitionConfig()
	now := time.Now()
	pin := c.PreviousDevice
	pin.PrimaryIssuer, pin.PrimarySubject, pin.Until = c.Issuer, "new-user", now.Add(2*time.Minute).Unix()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	main := &replacementPrimaryVerifier{oidc: identity.OIDC{
		Issuer: c.Issuer, Audience: c.Audience, Client: c.ClientID,
		Keys: map[string]*rsa.PublicKey{"fixture": &key.PublicKey},
	}}
	tr := chatIssuerTransport(func(*http.Request) (*http.Response, error) {
		t.Fatal("retired provider contacted during replacement")
		return nil, identity.ErrInvalid
	})
	sign := func(issuer, subject, jkt, scope, client string) string {
		data, err := json.Marshal(map[string]any{
			"iss": issuer, "sub": subject, "aud": c.Audience, "azp": client, "scope": scope,
			"amr": []string{"otp"}, "acr": "fixture", "auth_time": now.Unix(),
			"iat": now.Unix(), "exp": now.Unix() + 300, "cnf": map[string]string{"jkt": jkt},
		})
		if err != nil {
			t.Fatal(err)
		}
		encode := base64.RawURLEncoding.EncodeToString
		input := encode([]byte(`{"alg":"RS256","typ":"JWT","kid":"fixture"}`)) + "." + encode(data)
		sum := sha256.Sum256([]byte(input))
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		return input + "." + encode(sig)
	}
	login := func(subject, jkt string) string {
		return sign(c.Issuer, subject, jkt, "openid syn443.enroll", c.ClientID)
	}
	exact := login(pin.PrimarySubject, pin.Thumbprint)
	otherKey := identity.Hash([]byte("other-key"))
	other := sign(c.Issuer, "unrelated", otherKey, "openid", c.ClientID)
	legacy := sign(pin.Issuer, pin.Subject, pin.Thumbprint, "syn443.enroll", c.ClientID)
	reject := func(v Verifier, token string, at time.Time) {
		t.Helper()
		if p, err := v.Verify(ctx, token, at); err == nil || !reflect.DeepEqual(p, identity.Principal{}) {
			t.Fatal("invalid login returned a principal")
		}
	}
	for _, expired := range []bool{false, true} {
		if expired {
			pin.Until = now.Unix()
		}
		v, err := c.DeviceVerifier(ctx, tr, main)
		if err != nil {
			t.Fatal(err)
		}
		calls := main.calls
		reject(v, legacy, now)
		if main.calls != calls {
			t.Fatal("old issuer fell through to primary")
		}
		reject(v, login(pin.PrimarySubject, otherKey), now)
		reject(v, login("unrelated", pin.Thumbprint), now)
		reject(v, sign(c.Issuer, pin.PrimarySubject, pin.Thumbprint, "openid", c.ClientID), now)
		reject(v, sign(c.Issuer, pin.PrimarySubject, pin.Thumbprint, "syn443.enroll", "other-client"), now)
		reject(v, exact[:strings.LastIndexByte(exact, '.')+1]+"AA", now)
		reject(v, exact, time.Unix(pin.Until, 0))
		if expired {
			reject(v, exact, now.Add(-time.Second))
		} else {
			want, err := main.oidc.Verify(exact, now)
			got, verifyErr := v.Verify(ctx, exact, now)
			if err != nil || verifyErr != nil || !reflect.DeepEqual(got, want) || got.Issuer != c.Issuer || got.Subject != pin.PrimarySubject {
				t.Fatal("verified primary identity was not preserved")
			}
		}
		if p, err := v.Verify(ctx, other, now); err != nil || p.Subject != "unrelated" || p.Thumbprint != otherKey {
			t.Fatal("unrelated account affected by replacement")
		}
	}
}
