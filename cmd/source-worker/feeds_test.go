package main

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/feedcache"
)

func TestAddressCacheOwnerFileAndTLS(t *testing.T) {
	for _, name := range []string{"SYN443_LOCAL_FEEDS_FILE", "SYN443_LOCAL_FEEDS_LISTEN", "SYN443_LOCAL_FEEDS_CERT", "SYN443_LOCAL_FEEDS_TLS_KEY"} {
		t.Setenv(name, "")
	}
	stop, err := startFeeds(t.Context(), "", func() {})
	if err != nil {
		t.Fatal("disabled by default")
	}
	stop()
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{5}, 32))
	buf := new(bytes.Buffer)
	if sealFeeds(key, strings.NewReader("{}"), buf) == nil || buf.Len() != 0 {
		t.Fatal("malformed file")
	}
	feed := `{"version":1,"sources":[{"credential":{"url":"https://upstream.example/fixtures"},"keys":["` + strings.Repeat("a", 64) + `"],"readers":["` + strings.Repeat("b", 64) + `"],"minutes":60}]}`
	if sealFeeds(key, strings.NewReader(feed), buf) != nil || strings.Contains(buf.String(), "upstream") {
		t.Fatal("sealing failed")
	}
	dir := t.TempDir()
	file := func(name string, b []byte, mode os.FileMode) string {
		path := filepath.Join(dir, name)
		if os.WriteFile(path, b, mode) != nil || os.Chmod(path, mode) != nil {
			t.Fatal("fixture write")
		}
		return path
	}
	mock := httptest.NewTLSServer(nil)
	defer mock.Close()
	pair := mock.TLS.Certificates[0]
	keyData, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SYN443_LOCAL_FEEDS_CERT", file("cert", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}), 0600))
	t.Setenv("SYN443_LOCAL_FEEDS_TLS_KEY", file("identity", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyData}), 0600))
	t.Setenv("SYN443_LOCAL_FEEDS_LISTEN", "127.0.0.1:0")
	path := file("data", buf.Bytes(), 0644)
	t.Setenv("SYN443_LOCAL_FEEDS_FILE", path)
	if _, err = startFeeds(t.Context(), key, func() {}); err == nil {
		t.Fatal("readable secret accepted")
	}
	if os.Chmod(path, 0600) != nil {
		t.Fatal("permissions")
	}
	stop, err = startFeeds(t.Context(), key, func() {})
	if err != nil {
		t.Fatal("loopback TLS rejected")
	}
	stop()
	t.Setenv("SYN443_LOCAL_FEEDS_LISTEN", "0.0.0.0:0")
	if _, err = startFeeds(t.Context(), key, func() {}); err == nil {
		t.Fatal("nonlocal bind")
	}
	if _, err = feedcache.Open(key, buf.Bytes()); err != nil {
		t.Fatal("owner file mismatch")
	}
}
