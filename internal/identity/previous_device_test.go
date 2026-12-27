package identity

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestDeviceTokenHintRejectsAmbiguousAndUnboundedJWTs(t *testing.T) {
	thumb := Hash([]byte("fixture"))
	claims := fmt.Sprintf(`{"iss":"realm","sub":"member","cnf":{"jkt":"%s"},"extra":false}`, thumb)
	token := func(raw string) string { return "e30." + b64.EncodeToString([]byte(raw)) + ".AA" }
	if iss, sub, jkt, err := DeviceTokenHint(token(claims)); err != nil || iss != "realm" || sub != "member" || jkt != thumb {
		t.Fatal("routing hints lost")
	}
	for _, invalid := range []string{
		"", "not.a.jwt", token(claims) + ".AA", strings.TrimSuffix(token(claims), "AA"),
		strings.TrimPrefix(token(claims), "e30"), token(claims) + strings.Repeat("A", 16384),
		token("[]"), token("{}"), token(claims + "{}"),
		token(strings.Replace(claims, `"iss"`, `"iss":"other","iss"`, 1)),
		token(strings.Replace(claims, `"iss"`, `"ISS":"other","iss"`, 1)),
		token(strings.Replace(claims, `"sub"`, `"SUB":"other","sub"`, 1)),
		token(strings.Replace(claims, `"cnf"`, `"CNF":{},"cnf"`, 1)),
		token(strings.Replace(claims, `"jkt"`, `"JKT":"other","jkt"`, 1)),
		token(strings.Replace(claims, `"sub"`, `"SUB"`, 1)),
		token(strings.Replace(claims, `"realm"`, `["realm"]`, 1)),
		token(strings.Replace(claims, thumb, "short", 1)),
	} {
		if iss, sub, jkt, err := DeviceTokenHint(invalid); err == nil || iss != "" || sub != "" || jkt != "" {
			t.Fatal("malformed JWT supplied a routing hint")
		}
	}
}

func TestPreviousDeviceProviderDefersDiscoveryAndUsesExistingBackoff(t *testing.T) {
	ctx := context.Background()
	key, keys := rsaFixture(t)
	m := invitationMetadata{keys: keys, faultAt: "discovery", status: 503}
	for _, issuer := range []string{"http://127.0.0.1:17845/realms/test", invitationIssuer + "?query"} {
		if p, err := NewPreviousDeviceProvider(ctx, issuer, "api", "android", m.transport(t)); err == nil || p != nil {
			t.Fatal("invalid provider accepted")
		}
	}
	p, err := NewPreviousDeviceProvider(ctx, invitationIssuer, "api", "android", m.transport(t))
	if err != nil || p == nil || m.calls != 0 {
		t.Fatal("startup contacted the previous realm")
	}
	now := time.Unix(1_800_000_000, 0)
	thumb := Hash([]byte("fixture"))
	raw := jwt(t, key, []byte(`{"alg":"RS256","typ":"JWT","kid":"fixture"}`), jsonBytes(t, map[string]any{
		"iss": invitationIssuer, "sub": "member", "aud": "api", "azp": "android",
		"iat": now.Unix(), "exp": now.Unix() + 300, "cnf": map[string]string{"jkt": thumb},
	}))
	requireInvitationDenied(t, p, raw, now)
	m.faultAt = ""
	requireInvitationDenied(t, p, raw, now)
	if m.calls != 1 {
		t.Fatal("backoff missing")
	}
	p.attempted = time.Now().Add(-31 * time.Second)
	if principal, err := p.Verify(ctx, raw, now); err != nil || principal.Issuer != invitationIssuer ||
		principal.Thumbprint != thumb || m.calls != 3 {
		t.Fatal("signed token rejected after provider recovery")
	}
}
