package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
)

// The client trusts only this test's issuer. The provider verification key
// is unrelated to both the TLS leaf and its temporary issuer.
func sourceEventTestFiles(t *testing.T) *x509.CertPool {
	t.Helper()
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	generate := func() (ed25519.PublicKey, ed25519.PrivateKey) {
		t.Helper()
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return public, private
	}
	now := time.Now()
	issuer, signer := generate()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Synthetic event test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, issuer, signer)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	public, private := generate()
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	cert, err := x509.CreateCertificate(rand.Reader, leaf, root, public, signer)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	provider, _ := generate()
	config := fmt.Sprintf(`{"version":1,"audience":"synthetic-event-site","sources":[{"sourceId":"demo","owner":"owner","revision":1,"minIntervalSeconds":60,"publicKey":%q}]}`, base64.RawURLEncoding.EncodeToString(provider))
	t.Setenv("SYN443_SOURCE_EVENTS_FILE", write("events.json", []byte(config)))
	t.Setenv("SYN443_SOURCE_EVENTS_CERT", write("cert.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})))
	t.Setenv("SYN443_SOURCE_EVENTS_TLS_KEY", write("key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})))
	t.Setenv("SYN443_SOURCE_EVENTS_LISTEN", "127.0.0.1:0")
	return roots
}

func TestSourceEventListenerRequiresPrivateConfigAndLoopback(t *testing.T) {
	store := &catalog.Store{DB: &sql.DB{}}
	reject := func(t *testing.T) {
		t.Helper()
		server, socket, err := sourceEventListener(t.Context(), store)
		if socket != nil {
			_ = socket.Close()
		}
		if err == nil || socket != nil || server != nil {
			t.Fatal("invalid configuration must fail without a server or socket")
		}
	}
	names := []string{"SYN443_SOURCE_EVENTS_FILE", "SYN443_SOURCE_EVENTS_CERT", "SYN443_SOURCE_EVENTS_TLS_KEY", "SYN443_SOURCE_EVENTS_LISTEN"}
	for _, name := range names {
		t.Setenv(name, "")
	}
	reject(t)
	sourceEventTestFiles(t)
	for _, name := range names {
		t.Run("unset_"+name, func(t *testing.T) {
			t.Setenv(name, "")
			reject(t)
		})
	}
	t.Run("missing_file", func(t *testing.T) {
		t.Setenv("SYN443_SOURCE_EVENTS_FILE", filepath.Join(t.TempDir(), "absent"))
		reject(t)
	})
	t.Run("wildcard", func(t *testing.T) {
		t.Setenv("SYN443_SOURCE_EVENTS_LISTEN", "0.0.0.0:0")
		reject(t)
	})
	for _, name := range []string{"SYN443_SOURCE_EVENTS_FILE", "SYN443_SOURCE_EVENTS_TLS_KEY"} {
		t.Run("shared_"+name, func(t *testing.T) {
			path := os.Getenv(name)
			if err := os.Chmod(path, 0644); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := os.Chmod(path, 0600); err != nil {
					t.Error(err)
				}
			})
			reject(t)
		})
	}
}

func TestSourceEventListenerRejectsUnsignedRequestOverTrustedTLS(t *testing.T) {
	roots := sourceEventTestFiles(t)
	server, socket, err := sourceEventListener(t.Context(), &catalog.Store{DB: &sql.DB{}})
	if err != nil || server == nil || socket == nil {
		t.Fatal("valid event listener configuration rejected")
	}
	defer socket.Close()
	addr, ok := socket.Addr().(*net.TCPAddr)
	if !ok || !addr.IP.IsLoopback() || addr.Port == 0 {
		t.Fatal("expected a bound loopback TCP listener")
	}
	done := make(chan error, 1)
	go func() { done <- server.ServeTLS(socket, "", "") }()
	defer func() {
		_ = server.Close()
		select {
		case err := <-done:
			if err != http.ErrServerClosed {
				t.Error("event listener failed to shut down normally")
			}
		case <-time.After(5 * time.Second):
			t.Error("event listener did not stop")
		}
	}()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	nonce := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 16))
	body := fmt.Sprintf(`{"type":"syn443.source.refresh.v1","audience":"synthetic-event-site","sourceId":"demo","revision":1,"nonce":%q,"issuedAt":%d}`, nonce, time.Now().Unix())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+addr.String()+"/v1/source-events", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	defer transport.CloseIdleConnections()
	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatal("verified loopback TLS request failed")
	}
	defer resp.Body.Close()
	if resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 || len(resp.TLS.VerifiedChains[0]) != 2 {
		t.Fatal("test issuer and listener certificate were not verified")
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1))
	if err != nil || len(data) != 0 || resp.StatusCode != http.StatusNotFound || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("unsigned event did not receive an empty no-store rejection")
	}
}
