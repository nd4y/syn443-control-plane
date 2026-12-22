package chatweb

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

const syntheticArchiveAction = `{"action":"support.archive.request","payload":{"action":"diagnostic.archive.upload.v1","schemaVersion":1,"targetDevice":"synthetic-device","ttlSeconds":300},"requestId":"synthetic-archive-request-1","version":1}`

const syntheticArchiveGet = `{"action":"support.archive.get","payload":{"commandId":"A23456789abcdEFGHijklmnopqrsTUVwxYZ1234567A","targetDevice":"synthetic-device"},"requestId":"synthetic-archive-get-001","version":1}`

func TestConsoleArchiveGetRejectsOtherActionsAndObjects(t *testing.T) {
	on := consoleActionCapabilities{archive: true}
	if !validConsoleAction([]byte(syntheticArchiveGet), false, on) ||
		validConsoleAction([]byte(syntheticArchiveGet), true, on) ||
		validConsoleAction([]byte(syntheticArchiveGet), false, consoleActionCapabilities{status: true}) {
		t.Fatal("archive get must be available only to an archive console")
	}
	for _, pair := range [][2]string{
		{`{"action"`, `{ "action"`},
		{"support.archive.get", "support.archive.request"},
		{"support.archive.get", "support.archive.download"},
		{"support.archive.get", "support.status.get"},
		{"A2345", "X"},
		{"synthetic-archive-get-001", "tiny"},
		{"synthetic-device", "*"},
		{`"targetDevice":`, `"other":false,"targetDevice":`},
		{`"commandId":`, `"commandId":"other","commandId":`},
	} {
		if validConsoleAction([]byte(strings.Replace(syntheticArchiveGet, pair[0], pair[1], 1)), false, on) {
			t.Fatal("archive state admitted an ambiguous or unbound request")
		}
	}
}

func TestConsoleArchiveActionUsesOnlyCanonicalClosedRequests(t *testing.T) {
	on := consoleActionCapabilities{archive: true}
	for _, flags := range []consoleActionCapabilities{{}, {status: true, reconnect: true}} {
		if validConsoleAction([]byte(syntheticArchiveAction), false, flags) {
			t.Fatal("unconfigured archive action admitted")
		}
	}
	if !validConsoleAction([]byte(syntheticArchiveAction), false, on) || validConsoleAction([]byte(syntheticArchiveAction), true, on) {
		t.Fatal("archive API was unavailable or confused with source import")
	}
	for _, pair := range [][2]string{
		{`{"action"`, `{ "action"`},
		{`"ttlSeconds":300`, `"ttlSeconds":59`},
		{`"ttlSeconds":300`, `"ttlSeconds":901`},
		{`"targetDevice":"synthetic-device"`, `"targetDevice":"*"`},
		{`"schemaVersion":1,`, `"destination":"https://receiver.example.invalid","schemaVersion":1,`},
		{"diagnostic.archive.upload.v1", "diagnostic.archive.upload.v2"},
	} {
		if validConsoleAction([]byte(strings.Replace(syntheticArchiveAction, pair[0], pair[1], 1)), false, on) {
			t.Fatal("noncanonical, unknown or out-of-scope archive request admitted")
		}
	}
}

func TestConsoleArchiveCapabilityAndExactForwardingRequireTheAuthenticatedConsole(t *testing.T) {
	s, cookie, _ := reauthenticationFixture(t)
	underlying := s.client.Transport
	forwarded := 0
	expected := syntheticArchiveAction
	const challenge = `{"code":"catalog_reauthentication_required"}`
	s.client.Transport = consoleTransportFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/v1/control/action" {
			return underlying.RoundTrip(r)
		}
		forwarded++
		body, err := io.ReadAll(r.Body)
		auth := r.Header.Get("Authorization")
		if err != nil || string(body) != expected || !strings.HasPrefix(auth, "DPoP ") {
			t.Fatal("upstream did not receive the exact archive envelope")
		}
		if _, err := identity.VerifyProof(r.Header.Get("DPoP"), identity.ProofContext{
			Method: http.MethodPost, URI: r.URL.String(), Token: strings.TrimPrefix(auth, "DPoP "), BodyHash: identity.Hash(body), Now: time.Now(),
		}); err != nil {
			t.Fatal("forwarded proof did not bind the exact archive bytes")
		}
		return &http.Response{StatusCode: 403, Header: http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(strings.NewReader(challenge))}, nil
	})
	if w := webCall(s, "/control/action", syntheticArchiveAction, cookie); w.Code != 400 || forwarded != 0 {
		t.Fatal("disabled archive reached upstream")
	}
	s.config.ControlSupportArchive = true
	if w := webCall(s, "/session", "{}", nil); strings.Contains(w.Body.String(), "supportArchiveActions") {
		t.Fatal("anonymous user saw a management capability")
	}
	w := webCall(s, "/session", "{}", cookie)
	var session map[string]any
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &session) != nil || session["supportArchiveActions"] != true ||
		session["supportStatusActions"] != nil || session["supportReconnectActions"] != nil {
		t.Fatal("authenticated archive capability lost its independent boundary")
	}
	if w := webCall(s, "/control/action", syntheticArchiveAction, cookie); w.Code != 403 ||
		strings.TrimSpace(w.Body.String()) != challenge || forwarded != 1 {
		t.Fatal("ordinary Control route lost the fresh assurance challenge")
	}
	expected = syntheticArchiveGet
	if w := webCall(s, "/control/action", expected, cookie); w.Code != 403 ||
		strings.TrimSpace(w.Body.String()) != challenge || forwarded != 2 {
		t.Fatal("archive status lost the fresh assurance challenge")
	}
	config := s.config
	config.ControlConsole, config.ReauthenticationACR = false, ""
	if srv, err := New(context.Background(), config, s.client.Transport); srv != nil || err != invalid {
		t.Fatal("support-only configuration allowed archive administration")
	}
}
