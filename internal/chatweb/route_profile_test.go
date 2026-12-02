package chatweb

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"
)

const profileFixture = `{"schemaVersion":2,"id":"home","revision":1,"deadlineMs":4000,"leaves":[{"id":"secure","check":{"method":"tls","target":"https://secure.example.invalid/"}},{"id":"a","check":{"method":"tcp","target":"a.example.invalid:443"}},{"id":"b","check":{"method":"tcp","target":"b.example.invalid:443"}}],"gates":["secure"],"stages":[{"any":[{"leaf":"a"},{"leaf":"b"}]}]}`

func TestConsoleProfileValidationUsesCanonicalGatesWithoutProbing(t *testing.T) {
	s, _, principal := webFixture(t)
	const path = "/control/route-check-profile"
	chatCookie := loginWeb(t, s)
	if w := webCall(s, path, profileFixture, chatCookie); w.Code != http.StatusNotFound {
		t.Fatalf("standalone chat returned %d for a console-only action", w.Code)
	}
	s.config.ControlConsole = true
	principal.Scope = "syn443.control"
	cookie := loginWeb(t, s)
	s.client.Transport = consoleTransportFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("validating check definitions called an upstream service")
		return nil, nil
	})
	w := webCall(s, path, profileFixture, cookie)
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"valid":true}` {
		t.Fatal("valid definition failed or preview disclosed its contents")
	}
	for _, bad := range []string{
		strings.Replace(profileFixture, `"gates":["secure"]`, `"gates":[]`, 1),
		strings.Replace(profileFixture, `"gates":["secure"],"stages":[`, `"gates":[],"stages":[{"leaf":"secure"},`, 1),
		strings.Replace(profileFixture, `"revision":1`, `"revision":1,"revision":1`, 1),
		strings.Replace(profileFixture, `"deadlineMs":4000`, `"deadlineMs":12001`, 1),
	} {
		if webCall(s, path, bad, cookie).Code != http.StatusBadRequest {
			t.Fatal("invalid profile passed")
		}
	}
	if webCall(s, path, strings.Repeat(" ", routeProfileLimit+1), cookie).Code != http.StatusRequestEntityTooLarge {
		t.Fatal("oversized request passed")
	}
	if webCall(s, path, profileFixture, nil).Code != http.StatusUnauthorized {
		t.Fatal("anonymous request passed")
	}
	s.sessions[cookie.Value].principal.Scope = "openid"
	if webCall(s, path, profileFixture, cookie).Code != http.StatusForbidden {
		t.Fatal("non-control account passed")
	}
}

func TestConsoleConditionsPreviewSharesStrictAuthAndNeverDispatches(t *testing.T) {
	s, _, principal := webFixture(t)
	chatCookie := loginWeb(t, s)
	if w := webCall(s, routeProfileConditionsPath, profileFixture, chatCookie); w.Code != http.StatusNotFound {
		t.Fatal("standalone chat exposed the console preview")
	}
	s.config.ControlConsole = true
	principal.Scope = "syn443.control"
	cookie := loginWeb(t, s)
	s.client.Transport = consoleTransportFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("definition preview dispatched an upstream profile or runtime operation")
		return nil, nil
	})
	w := webCall(s, routeProfileConditionsPath, profileFixture, cookie)
	hash := sha256.Sum256([]byte(profileFixture))
	want := `{"schemaVersion":1,"requestHash":"` + hex.EncodeToString(hash[:]) + `","leafCount":3,"gates":[3],"stages":[{"required":1,"of":[{"leaf":1},{"leaf":2}]}]}`
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != want || len(w.Body.Bytes()) > 1024 {
		t.Fatal("preview changed its closed body, exact request binding or size bound")
	}
	if strings.Contains(w.Body.String(), "example.invalid") || strings.Contains(w.Body.String(), "secure") {
		t.Fatal("preview disclosed a definition value")
	}
	for _, bad := range []string{
		strings.Replace(profileFixture, `"gates":["secure"]`, `"gates":[]`, 1),
		strings.Replace(profileFixture, `"revision":1`, `"revision":1,"revision":1`, 1),
		strings.Replace(profileFixture, `"method":"tcp"`, `"method":"unknown"`, 1),
	} {
		if webCall(s, routeProfileConditionsPath, bad, cookie).Code != http.StatusBadRequest {
			t.Fatal("preview weakened the existing strict profile decoder")
		}
	}
	if webCall(s, routeProfileConditionsPath, strings.Repeat(" ", routeProfileLimit+1), cookie).Code != http.StatusRequestEntityTooLarge {
		t.Fatal("preview weakened the existing body bound")
	}
	if webCall(s, routeProfileConditionsPath, profileFixture, nil).Code != http.StatusUnauthorized {
		t.Fatal("anonymous preview passed")
	}
	s.sessions[cookie.Value].principal.Scope = "openid"
	if webCall(s, routeProfileConditionsPath, profileFixture, cookie).Code != http.StatusForbidden {
		t.Fatal("non-control preview passed")
	}
}
