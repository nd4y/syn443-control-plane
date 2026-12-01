package chatweb

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportarchive"
)

func downloadFixtureBody() string {
	return fmt.Sprintf(`{"action":"support.archive.download","payload":{"commandId":"%s","targetDevice":"synthetic-device-for-archive"},"requestId":"synthetic-download-request-001","version":1}`,
		identity.Hash([]byte("synthetic archived command")))
}

func downloadFixtureReply(body []byte) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body)),
		Header: http.Header{"Content-Type": {supportarchive.DownloadMediaType},
			"Content-Disposition": {supportarchive.DownloadDisposition}}}
}

func TestConsoleArchiveDownloadRequiresFreshMFAAndExactScopedProof(t *testing.T) {
	s, cookie, _ := reauthenticationFixture(t)
	var forwarded int
	raw := downloadFixtureBody()
	body := []byte("PK\x03\x04synthetic-archive-payload")
	s.client.Transport = consoleTransportFunc(func(r *http.Request) (*http.Response, error) {
		forwarded++
		actual, err := io.ReadAll(r.Body)
		token, bound := strings.CutPrefix(r.Header.Get("Authorization"), "DPoP ")
		if err != nil || string(actual) != raw || !bound || r.Method != http.MethodPost ||
			r.URL.String() != s.config.ControlArchiveDownloadOrigin+supportarchive.DownloadPath ||
			r.Header.Get("Origin") != "" || r.Header.Get("X-Syn443-CSRF") != "" ||
			r.Header.Get("Accept") != supportarchive.DownloadMediaType {
			t.Fatal("download used the wrong bounded downstream request")
		}
		if _, err := identity.VerifyProof(r.Header.Get("DPoP"), identity.ProofContext{Method: http.MethodPost,
			URI: r.URL.String(), Token: token, BodyHash: identity.Hash(actual), Now: time.Now()}); err != nil {
			t.Fatal("download proof did not bind the exact HTTPS URI and body")
		}
		return downloadFixtureReply(body), nil
	})
	if w := webCall(s, archiveDownloadConsolePath, raw, cookie); w.Code != 404 || forwarded != 0 {
		t.Fatal("disabled download reached the database-facing service")
	}
	s.config.ControlArchiveDownloadOrigin = "https://archives.example.invalid"
	if w := webCall(s, "/session", "{}", cookie); !strings.Contains(w.Body.String(), `"supportArchiveDownloads":true`) {
		t.Fatal("authenticated archive capability omitted")
	}
	if w := webCall(s, archiveDownloadConsolePath, raw, nil); w.Code != 401 || forwarded != 0 {
		t.Fatal("anonymous download reached upstream")
	}
	if w := webCall(s, archiveDownloadConsolePath, raw, cookie); w.Code != 403 ||
		!reauthenticationChallenge(w.Body.Bytes()) || forwarded != 0 {
		t.Fatal("fresh MFA was not required before forwarding")
	}
	strongAuthentication(&s.sessions[cookie.Value].principal)
	for _, invalid := range []string{" " + raw, strings.Replace(raw, `"commandId":`, `"url":"https://example.invalid","commandId":`, 1)} {
		if w := webCall(s, archiveDownloadConsolePath, invalid, cookie); w.Code != 400 || forwarded != 0 {
			t.Fatal("unbound or noncanonical command reached upstream")
		}
	}
	w := webCall(s, archiveDownloadConsolePath, raw, cookie)
	if w.Code != 200 || forwarded != 1 || !bytes.Equal(w.Body.Bytes(), body) ||
		w.Header().Get("Content-Type") != supportarchive.DownloadMediaType ||
		w.Header().Get("Content-Disposition") != supportarchive.DownloadDisposition || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("exact bounded archive was not relayed")
	}
	bad := s.config
	bad.ControlArchiveDownloadOrigin += "/redirect"
	if server, err := New(context.Background(), bad, s.client.Transport); server != nil || err == nil || forwarded != 1 {
		t.Fatal("configuration allowed a variable archive target path")
	}
}

func TestConsoleArchiveDownloadRejectsMalformedBinaryAndClosedSession(t *testing.T) {
	for _, mode := range []string{"redirect", "large", "wrong-media", "wrong-name", "truncated", "logout"} {
		t.Run(mode, func(t *testing.T) {
			s, cookie, _ := reauthenticationFixture(t)
			s.config.ControlArchiveDownloadOrigin = "https://archives.example.invalid"
			strongAuthentication(&s.sessions[cookie.Value].principal)
			raw := downloadFixtureBody()
			body := []byte("PK\x03\x04synthetic-archive-payload")
			count := 0
			s.client.Transport = consoleTransportFunc(func(r *http.Request) (*http.Response, error) {
				count++
				out := downloadFixtureReply(body)
				switch mode {
				case "redirect":
					out.StatusCode = 307
					out.Header.Set("Location", "https://elsewhere.example.invalid/")
				case "large":
					out.ContentLength = supportarchive.MaxArchiveBytes + 1
				case "wrong-media":
					out.Header.Set("Content-Type", "text/html")
				case "wrong-name":
					out.Header.Set("Content-Disposition", `attachment; filename="dangerous.html"`)
				case "truncated":
					out.ContentLength++
				case "logout":
					s.Close()
				}
				return out, nil
			})
			w := webCall(s, archiveDownloadConsolePath, raw, cookie)
			if count != 1 || w.Code < 400 || strings.Contains(w.Body.String(), "synthetic-archive-payload") ||
				w.Header().Get("Content-Disposition") != "" {
				t.Fatal("an invalid or stale binary response escaped its stored session")
			}
		})
	}
}
