package trialtransport

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

// Only in-memory PEM buffers are handed to the loaders.
type trialTLSFiles struct {
	now              time.Time
	paths            [3]string
	files            [3][]byte
	rootPin, leafPin [sha256.Size]byte
	delivered        [][]byte
	afterRead        func(int) error
}

func newTrialTLSFiles(t *testing.T, usage x509.ExtKeyUsage, change func(*x509.Certificate, *x509.Certificate)) *trialTLSFiles {
	t.Helper()
	key := func() *ecdsa.PrivateKey {
		t.Helper()
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal("synthetic TLS key", err)
		}
		return k
	}
	now := time.Unix(1_800_000_000, 0).UTC()
	root, leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic trial issuer"},
		NotBefore: now, NotAfter: now.Add(time.Hour), BasicConstraintsValid: true,
		IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "trial.example.invalid"},
		DNSNames: []string{"trial.example.invalid"}, NotBefore: now, NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
	}
	if change != nil {
		change(root, leaf)
	}
	issuer, local := key(), key()
	cert := func(template *x509.Certificate, k *ecdsa.PrivateKey) ([]byte, [sha256.Size]byte) {
		t.Helper()
		der, err := x509.CreateCertificate(rand.Reader, template, root, &k.PublicKey, issuer)
		if err != nil {
			t.Fatal("synthetic TLS certificate", err)
		}
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal("synthetic TLS parsing", err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), sha256.Sum256(parsed.RawSubjectPublicKeyInfo)
	}
	dir := t.TempDir()
	f := &trialTLSFiles{now: now, paths: [3]string{filepath.Join(dir, "ca"), filepath.Join(dir, "cert"), filepath.Join(dir, "key")}}
	f.files[0], f.rootPin = cert(root, issuer)
	f.files[1], f.leafPin = cert(leaf, local)
	der, err := x509.MarshalPKCS8PrivateKey(local)
	if err != nil {
		t.Fatal("synthetic key encoding", err)
	}
	defer clear(der)
	f.files[2] = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	original := f.files[2]
	t.Cleanup(func() {
		clear(original)
		clear(f.files[2])
		for _, raw := range f.delivered {
			if !bytes.Equal(raw, make([]byte, len(raw))) {
				t.Error("loader retained an input buffer")
			}
		}
	})
	return f
}

func (f *trialTLSFiles) read(path string, limit int64) ([]byte, error) {
	for i, name := range f.paths {
		if path != name {
			continue
		}
		if limit != [3]int64{16384, 32768, 8192}[i] {
			return nil, errors.New("changed input limit")
		}
		b := bytes.Clone(f.files[i])
		f.delivered = append(f.delivered, b)
		if f.afterRead != nil {
			return b, f.afterRead(i)
		}
		return b, nil
	}
	return nil, errors.New("unknown fixture file")
}

func (f *trialTLSFiles) reject(t *testing.T, ctx context.Context, pins ...[sha256.Size]byte) {
	t.Helper()
	trust, pair, err := ServerTLS(ctx, f.read, f.paths[0], f.paths[1], f.paths[2], f.now, pins...)
	if err != identity.ErrInvalid || trust != nil || !reflect.DeepEqual(pair, tls.Certificate{}) {
		t.Fatal("invalid TLS input returned partial credentials or an external error")
	}
}

func TestTrialServerTLSSeparatesPeerTrustAndEndpointRoles(t *testing.T) {
	server := newTrialTLSFiles(t, x509.ExtKeyUsageServerAuth, nil)
	client := newTrialTLSFiles(t, x509.ExtKeyUsageClientAuth, func(_, c *x509.Certificate) { c.DNSNames = nil })
	// Each listener and client receives only its peer's CA.
	server.files[0], client.files[0] = client.files[0], server.files[0]
	serverTrust, sc, err := ServerTLS(t.Context(), server.read, server.paths[0], server.paths[1], server.paths[2], server.now, client.leafPin)
	if err != nil || sc.Leaf == nil || sc.PrivateKey == nil || len(sc.Certificate) != 1 || serverTrust == nil {
		t.Fatal("server identity rejected at inclusive NotBefore", err)
	}
	clientTrust, cc, err := ClientTLS(t.Context(), client.read, client.paths[0], client.paths[1], client.paths[2], client.now, server.leafPin)
	if err != nil || cc.Leaf == nil || cc.PrivateKey == nil || len(cc.Certificate) != 1 || clientTrust == nil {
		t.Fatal("client identity rejected", err)
	}
	if _, err := sc.Leaf.Verify(x509.VerifyOptions{Roots: clientTrust, CurrentTime: server.now, DNSName: "trial.example.invalid"}); err != nil {
		t.Fatal("client did not receive server trust", err)
	}
	if _, err := cc.Leaf.Verify(x509.VerifyOptions{Roots: serverTrust, CurrentTime: server.now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatal("server did not receive client trust", err)
	}
	if _, err := sc.Leaf.Verify(x509.VerifyOptions{Roots: serverTrust, CurrentTime: server.now}); err == nil {
		t.Fatal("server inferred client trust from its own issuer")
	}
	client.reject(t, t.Context(), server.leafPin)
	roots, pair, err := ClientTLS(t.Context(), server.read, server.paths[0], server.paths[1], server.paths[2], server.now, client.leafPin)
	if err != identity.ErrInvalid || roots != nil || !reflect.DeepEqual(pair, tls.Certificate{}) {
		t.Fatal("server identity accepted for client use")
	}
	ip := newTrialTLSFiles(t, x509.ExtKeyUsageServerAuth, func(_, c *x509.Certificate) {
		c.DNSNames = nil
		c.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
	})
	_, cert, err := ServerTLS(t.Context(), ip.read, ip.paths[0], ip.paths[1], ip.paths[2], ip.now, client.leafPin, server.leafPin)
	if err != nil || cert.Leaf == nil || cert.Leaf.VerifyHostname("127.0.0.1") != nil {
		t.Fatal("valid IP SAN or two distinct client pins rejected", err)
	}
}

func TestTrialServerTLSRejectsAmbiguousPinsAndPaths(t *testing.T) {
	f := newTrialTLSFiles(t, x509.ExtKeyUsageServerAuth, nil)
	a, b, c := sha256.Sum256([]byte("first")), sha256.Sum256([]byte("second")), sha256.Sum256([]byte("third"))
	f.reject(t, t.Context())
	f.reject(t, t.Context(), [sha256.Size]byte{})
	f.reject(t, t.Context(), a, a)
	f.reject(t, t.Context(), a, b, c)
	original := f.paths
	f.paths[1] = f.paths[0]
	f.reject(t, t.Context(), a)
	f.paths = original
	f.paths[2] = "relative.key"
	f.reject(t, t.Context(), a)
	f.paths = original
	if len(f.delivered) != 0 {
		t.Fatal("ambiguous request opened TLS inputs")
	}
	f.reject(t, t.Context(), f.rootPin)
	f.reject(t, t.Context(), a, f.leafPin)
}

func TestTrialServerTLSRejectsInvalidCertificatesAndMissingSAN(t *testing.T) {
	pin := sha256.Sum256([]byte("pinned client"))
	for name, change := range map[string]func(*x509.Certificate, *x509.Certificate){
		"common-name-only": func(_, c *x509.Certificate) { c.DNSNames = nil },
		"empty-dns":        func(_, c *x509.Certificate) { c.DNSNames = []string{""} },
		"wrong-role":       func(_, c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} },
		"missing-role":     func(_, c *x509.Certificate) { c.ExtKeyUsage = nil },
		"shared-role":      func(_, c *x509.Certificate) { c.ExtKeyUsage = append(c.ExtKeyUsage, x509.ExtKeyUsageClientAuth) },
		"unknown-role":     func(_, c *x509.Certificate) { c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 2, 3, 4}} },
		"not-signing":      func(_, c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyAgreement },
		"cert-signing":     func(_, c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageCertSign },
		"leaf-ca":          func(_, c *x509.Certificate) { c.IsCA = true },
		"leaf-early":       func(_, c *x509.Certificate) { c.NotBefore = c.NotBefore.Add(time.Second) },
		"leaf-expired":     func(_, c *x509.Certificate) { c.NotAfter, c.NotBefore = c.NotBefore, c.NotBefore.Add(-time.Hour) },
		"root-not-ca":      func(c, _ *x509.Certificate) { c.IsCA = false },
		"root-not-signing": func(c, _ *x509.Certificate) { c.KeyUsage = x509.KeyUsageDigitalSignature },
		"root-early":       func(c, _ *x509.Certificate) { c.NotBefore = c.NotBefore.Add(time.Second) },
		"root-expired":     func(c, _ *x509.Certificate) { c.NotAfter, c.NotBefore = c.NotBefore, c.NotBefore.Add(-time.Hour) },
	} {
		t.Run(name, func(t *testing.T) {
			newTrialTLSFiles(t, x509.ExtKeyUsageServerAuth, change).reject(t, t.Context(), pin)
		})
	}
}

func TestTrialServerTLSRejectsMalformedOrMismatchedKeys(t *testing.T) {
	f := newTrialTLSFiles(t, x509.ExtKeyUsageServerAuth, nil)
	other := newTrialTLSFiles(t, x509.ExtKeyUsageServerAuth, nil)
	for i, raw := range f.files {
		for _, bad := range [][]byte{bytes.Repeat(raw, 2), append([]byte("unexpected\n"), raw...), append(bytes.Clone(raw), '!')} {
			f.files[i] = bad
			f.reject(t, t.Context(), other.leafPin)
			clear(bad)
		}
		f.files[i] = raw
	}
	for _, bad := range [][]byte{
		bytes.Clone(other.files[2]),
		bytes.ReplaceAll(f.files[2], []byte("PRIVATE KEY"), []byte("EC PRIVATE KEY")),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("invalid")}),
	} {
		f.files[2] = bad
		f.reject(t, t.Context(), other.leafPin)
		clear(bad)
	}
}

func TestTrialServerTLSBoundsReadsAndClearsBuffersOnCancellation(t *testing.T) {
	pin := sha256.Sum256([]byte("pinned client"))
	f := newTrialTLSFiles(t, x509.ExtKeyUsageServerAuth, nil)
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	f.reject(t, cancelled, pin)
	now := f.now
	f.now = time.Time{}
	f.reject(t, t.Context(), pin)
	f.now = now
	if len(f.delivered) != 0 {
		t.Fatal("cancelled or undated request opened inputs")
	}
	for i, limit := range []int{16384, 32768, 8192} {
		raw := f.files[i]
		f.files[i] = bytes.Repeat([]byte{1}, limit+1)
		before := len(f.delivered)
		f.reject(t, t.Context(), pin)
		f.files[i] = raw
		if len(f.delivered)-before != i+1 {
			t.Fatal("oversized input did not stop subsequent reads")
		}
	}
	for i := range f.paths {
		for _, interrupted := range []bool{false, true} {
			before := len(f.delivered)
			ctx, stop := context.WithCancel(t.Context())
			f.afterRead = func(n int) error {
				if n != i {
					return nil
				}
				if interrupted {
					stop()
					return nil
				}
				return errors.New("synthetic private file failure")
			}
			f.reject(t, ctx, pin)
			stop()
			if len(f.delivered)-before != i+1 {
				t.Fatal("read beyond cancellation or I/O failure")
			}
		}
	}
}
