package enrollment

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func transitionConfig() Config {
	c := chatIssuerConfig()
	c.PreviousDevice = &PreviousDevice{
		Issuer: "https://id.example.invalid/realms/previous", Subject: "fixture-member",
		Thumbprint: identity.Hash([]byte("fixture-jkt")), DeviceID: identity.Hash([]byte("fixture-device")),
		Until: time.Now().Add(time.Hour).Unix(),
	}
	return c
}

func TestPreviousDeviceConfigBindsOneRealmAndCanonicalDevice(t *testing.T) {
	c := transitionConfig()
	c.PreviousDevice.Until = time.Now().Add(7 * 24 * time.Hour).Unix()
	path := filepath.Join(t.TempDir(), "config.json")
	raw, err := json.Marshal(c)
	if err != nil || os.WriteFile(path, raw, 0600) != nil {
		t.Fatal("fixture config")
	}
	if got, err := ReadConfig(path); err != nil || !reflect.DeepEqual(got, c) {
		t.Fatal("maximum duration not accepted")
	}
	if os.WriteFile(path, []byte(`{"previousDevice":{"until":1}}`), 0600) != nil {
		t.Fatal("write incomplete fixture")
	}
	if _, err := ReadConfig(path); err == nil {
		t.Fatal("partial allowance accepted")
	}
	for _, host := range []string{"id.example.invalid:8443", "[::1]:8443"} {
		v := transitionConfig()
		v.Issuer = "https://" + host + "/realms/current"
		v.PreviousDevice.Issuer = "https://" + host + "/realms/old-1.0"
		if v.ValidatePreviousDevice() != nil {
			t.Fatal("identical HTTPS authority rejected")
		}
	}
	for _, bad := range []string{
		"", c.Issuer, "http://id.example.invalid/realms/old", "https://other.example.invalid/realms/old",
		"https://id.example.invalid:8443/realms/old", "https://user@id.example.invalid/realms/old",
		"https://id.example.invalid/realms/..", "https://id.example.invalid/realms/%6Fld",
		"https://id.example.invalid/notrealms/old", "https://id.example.invalid/realms/old/other",
		"https://id.example.invalid/realms/old#", "https://id.example.invalid/realms/old?",
		"https://id.example.invalid/realms/old/", "https://[bad]/realms/old", "https://bad..name/realms/old",
		"https://id.example.invalid:0/realms/old", "https://id.example.invalid:65536/realms/old",
	} {
		v := transitionConfig()
		v.PreviousDevice.Issuer = bad
		if v.ValidatePreviousDevice() == nil {
			t.Fatal("untrusted previous issuer")
		}
		if bad != c.Issuer {
			v.Issuer, v.PreviousDevice.Issuer = bad, c.Issuer
			if v.ValidatePreviousDevice() == nil {
				t.Fatal("untrusted current issuer")
			}
		}
	}
	for _, edit := range []func(*PreviousDevice){
		func(p *PreviousDevice) { p.Subject = "" }, func(p *PreviousDevice) { p.Subject = "a b" },
		func(p *PreviousDevice) { p.Subject = "a\x00b" }, func(p *PreviousDevice) { p.Subject = strings.Repeat("a", 257) },
		func(p *PreviousDevice) { p.Thumbprint += "=" }, func(p *PreviousDevice) { p.Thumbprint = strings.Repeat("B", 43) },
		func(p *PreviousDevice) { p.DeviceID = "short" }, func(p *PreviousDevice) { p.DeviceID += "\n" },
		func(p *PreviousDevice) { p.Until = 0 }, func(p *PreviousDevice) { p.Until = time.Now().Add(7*24*time.Hour + time.Minute).Unix() },
	} {
		v := transitionConfig()
		edit(v.PreviousDevice)
		if v.ValidatePreviousDevice() == nil {
			t.Fatal("invalid previous binding")
		}
	}
}

type countedDeviceVerifier struct {
	Verifier
	calls int
}

func (v *countedDeviceVerifier) Verify(ctx context.Context, token string, now time.Time) (identity.Principal, error) {
	v.calls++
	return v.Verifier.Verify(ctx, token, now)
}

func TestDeviceVerifierPinsIssuerSubjectKeyAndDeadlineWithoutFallback(t *testing.T) {
	ctx := context.Background()
	c := transitionConfig()
	pin := *c.PreviousDevice
	now := time.Now()
	keys := map[string]*rsa.PrivateKey{}
	for _, issuer := range []string{c.Issuer, pin.Issuer} {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		keys[issuer] = key
	}
	encode := base64.RawURLEncoding.EncodeToString
	previousCalls := 0
	offline := false
	tr := chatIssuerTransport(func(r *http.Request) (*http.Response, error) {
		for issuer, key := range keys {
			var body string
			switch r.URL.String() {
			case issuer + "/.well-known/openid-configuration":
				body = fmt.Sprintf(`{"issuer":%q,"jwks_uri":%q}`, issuer, issuer+"/protocol/openid-connect/certs")
			case issuer + "/protocol/openid-connect/certs":
				body = fmt.Sprintf(`{"keys":[{"kty":"RSA","alg":"RS256","use":"sig","kid":"fixture","n":%q,"e":"AQAB"}]}`, encode(key.N.Bytes()))
			default:
				continue
			}
			status := http.StatusOK
			if issuer == pin.Issuer {
				previousCalls++
				if offline {
					status = http.StatusServiceUnavailable
				}
			}
			return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
		}
		t.Fatal("discovery used an unconfigured endpoint")
		return nil, identity.ErrInvalid
	})
	sign := func(signer string, changes map[string]any) string {
		claims := map[string]any{
			"iss": pin.Issuer, "sub": pin.Subject, "cnf": map[string]string{"jkt": pin.Thumbprint},
			"iat": now.Unix(), "exp": now.Unix() + 300, "aud": c.Audience, "azp": c.ClientID,
			"auth_time": now.Unix(), "amr": []string{"otp"}, "acr": "fixture-mfa", "scope": "device",
		}
		for k, value := range changes {
			claims[k] = value
		}
		data, err := json.Marshal(claims)
		if err != nil {
			t.Fatal(err)
		}
		input := encode([]byte(`{"alg":"RS256","typ":"JWT","kid":"fixture"}`)) + "." + encode(data)
		sum := sha256.Sum256([]byte(input))
		sig, err := rsa.SignPKCS1v15(rand.Reader, keys[signer], crypto.SHA256, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		return input + "." + encode(sig)
	}
	primary, web, err := c.APIProviders(ctx, tr, false)
	if err != nil {
		t.Fatal(err)
	}
	main := &countedDeviceVerifier{Verifier: primary}
	for _, expired := range []bool{false, true} {
		v := transitionConfig()
		if expired {
			v.PreviousDevice.Until = time.Now().Unix()
		} else {
			v.PreviousDevice = nil
		}
		if got, err := v.DeviceVerifier(ctx, tr, main); err != nil || got != main {
			t.Fatal("ordinary or expired startup did not preserve primary verifier")
		}
	}
	device, err := c.DeviceVerifier(ctx, tr, main)
	if err != nil || previousCalls != 0 {
		t.Fatal("startup depends on previous provider")
	}
	reject := func(v Verifier, raw string, at time.Time) {
		t.Helper()
		if p, err := v.Verify(ctx, raw, at); err == nil || !reflect.DeepEqual(p, identity.Principal{}) {
			t.Fatal("unexpected authenticated principal")
		}
	}
	previous := sign(pin.Issuer, nil)
	current := sign(c.Issuer, map[string]any{"iss": c.Issuer, "sub": "current-account", "cnf": map[string]string{"jkt": identity.Hash([]byte("current"))}})
	reject(web, sign(pin.Issuer, map[string]any{"aud": c.ChatWebAudience, "azp": c.ChatWebClientID}), now)
	reject(primary, previous, now)
	reject(device, "malformed", now)
	reject(device, previous, time.Unix(pin.Until, 0))
	for _, edits := range []map[string]any{
		{"iss": "https://other.example.invalid/realms/bad"}, {"sub": "another"},
		{"cnf": map[string]string{"jkt": identity.Hash([]byte("different"))}},
	} {
		reject(device, sign(pin.Issuer, edits), now)
	}
	if previousCalls != 0 || main.calls != 0 {
		t.Fatal("unmatched tokens contacted a provider")
	}
	reject(device, sign(pin.Issuer, map[string]any{"iss": c.Issuer}), now)
	if main.calls != 1 || previousCalls != 0 {
		t.Fatal("primary failure triggered fallback")
	}
	// Both realms deliberately share the same kid. Their keys and principals must stay separate.
	reject(device, sign(c.Issuer, nil), now)
	for _, edits := range []map[string]any{
		{"aud": c.ChatWebAudience}, {"azp": c.ChatWebClientID}, {"exp": now.Unix()}, {"nbf": now.Unix() + 60},
	} {
		reject(device, sign(pin.Issuer, edits), now)
	}
	if p, err := device.Verify(ctx, previous, now); err != nil || p.Issuer != pin.Issuer || p.Subject != pin.Subject ||
		p.Thumbprint != pin.Thumbprint || !p.HasScope("device") || p.MFAUntil("fixture-mfa", now) != now.Unix()+300 ||
		main.calls != 1 || previousCalls != 2 {
		t.Fatal("signed previous identity changed or used fallback")
	}
	offline = true
	offlineDevice, err := c.DeviceVerifier(ctx, tr, main)
	if err != nil {
		t.Fatal(err)
	}
	reject(offlineDevice, previous, now)
	reject(offlineDevice, previous, now)
	if p, err := offlineDevice.Verify(ctx, current, now); err != nil || p.Issuer != c.Issuer || p.Subject != "current-account" ||
		main.calls != 2 || previousCalls != 3 {
		t.Fatal("unavailable previous issuer affected primary or bypassed backoff")
	}
}
