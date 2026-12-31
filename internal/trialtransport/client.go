// Package trialtransport reads bounded, owner-controlled files for the private
// trial endpoints. It has no access to an application database or policy signing key.
package trialtransport

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/bootstrap"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

// Paths requires distinct, clean absolute names for every endpoint input.
func Paths(paths ...string) bool {
	seen := map[string]bool{}
	for _, p := range paths {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || len(p) > 4096 || seen[p] ||
			strings.IndexFunc(p, func(r rune) bool { return r < 32 || r == 127 }) >= 0 {
			return false
		}
		seen[p] = true
	}
	return true
}

// IssuerOrigin checks public identities before opening any client key.
func IssuerOrigin(origin, issuer string, fixture bool) (string, error) {
	u, err := url.Parse(issuer)
	if fixture || !bootstrap.ValidOrigin(origin) || strings.Contains(origin, "#") ||
		err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || u.RawPath != "" || strings.Contains(issuer, "#") ||
		!bootstrap.ValidOrigin("https://"+u.Host) || u.String() != issuer {
		return "", identity.ErrInvalid
	}
	return "https://" + u.Host, nil
}

// Pin accepts the canonical SPKI digest of a private endpoint.
func Pin(encoded string) ([sha256.Size]byte, error) {
	var pin [sha256.Size]byte
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(decoded) != len(pin) || base64.RawURLEncoding.EncodeToString(decoded) != encoded {
		return pin, identity.ErrInvalid
	}
	copy(pin[:], decoded)
	if pin == ([sha256.Size]byte{}) {
		return pin, identity.ErrInvalid
	}
	return pin, nil
}

// Read checks cancellation and applies the limit even to injected readers.
// The caller owns the returned buffer and must erase it before leaving scope.
func Read(ctx context.Context, read func(string, int64) ([]byte, error), p string, limit int64) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || read == nil || !Paths(p) || limit <= 0 {
		return nil, identity.ErrInvalid
	}
	b, err := read(p, limit)
	if err != nil || ctx.Err() != nil || len(b) == 0 || int64(len(b)) > limit {
		clear(b)
		return nil, identity.ErrInvalid
	}
	return b, nil
}

// Reject surrounding text, alternate labels and concatenated keys. Callers
// erase the original file buffer and this decoded block separately.
func trialSinglePEM(data []byte, label string) (*pem.Block, error) {
	trimmed := bytes.TrimSpace(data)
	if !bytes.HasPrefix(trimmed, []byte("-----BEGIN "+label+"-----")) ||
		bytes.Count(trimmed, []byte("-----BEGIN ")) != 1 {
		return nil, identity.ErrInvalid
	}
	b, rest := pem.Decode(trimmed)
	if b == nil {
		return nil, identity.ErrInvalid
	}
	if b.Type != label || len(b.Headers) != 0 || len(rest) != 0 || len(b.Bytes) == 0 {
		clear(b.Bytes)
		return nil, identity.ErrInvalid
	}
	return b, nil
}

// ClientTLS binds one private client identity to one or two independently
// pinned servers. Server trust is never inferred from the client issuer.
func ClientTLS(ctx context.Context, read func(string, int64) ([]byte, error), caPath, certPath, keyPath string, now time.Time, pins ...[sha256.Size]byte) (*x509.CertPool, tls.Certificate, error) {
	return endpointTLS(ctx, read, caPath, certPath, keyPath, now, x509.ExtKeyUsageClientAuth, pins...)
}

// Trust applies only to the peer. Keep each local identity bound to a single
// role, even when both endpoint types are installed on the same host.
func endpointTLS(ctx context.Context, read func(string, int64) ([]byte, error), caPath, certPath, keyPath string, now time.Time, usage x509.ExtKeyUsage, pins ...[sha256.Size]byte) (*x509.CertPool, tls.Certificate, error) {
	fail := func() (*x509.CertPool, tls.Certificate, error) { return nil, tls.Certificate{}, identity.ErrInvalid }
	if usage != x509.ExtKeyUsageClientAuth && usage != x509.ExtKeyUsageServerAuth {
		return fail()
	}
	if now.IsZero() || !Paths(caPath, certPath, keyPath) || len(pins) < 1 || len(pins) > 2 {
		return fail()
	}
	seen := make(map[[sha256.Size]byte]bool)
	for _, p := range pins {
		if p == ([sha256.Size]byte{}) || seen[p] {
			return fail()
		}
		seen[p] = true
	}
	caPEM, err := Read(ctx, read, caPath, 16384)
	if err != nil {
		return fail()
	}
	defer clear(caPEM)
	certPEM, err := Read(ctx, read, certPath, 32768)
	if err != nil {
		return fail()
	}
	defer clear(certPEM)
	keyPEM, err := Read(ctx, read, keyPath, 8192)
	if err != nil {
		return fail()
	}
	defer clear(keyPEM)
	root, err := trialSinglePEM(caPEM, "CERTIFICATE")
	if err != nil {
		return fail()
	}
	ca, err := x509.ParseCertificate(root.Bytes)
	if err != nil || !ca.IsCA || !ca.BasicConstraintsValid || ca.KeyUsage&x509.KeyUsageCertSign == 0 ||
		now.Before(ca.NotBefore) || !now.Before(ca.NotAfter) || seen[sha256.Sum256(ca.RawSubjectPublicKeyInfo)] {
		return fail()
	}
	leafBlock, err := trialSinglePEM(certPEM, "CERTIFICATE")
	if err != nil {
		return fail()
	}
	leaf, err := x509.ParseCertificate(leafBlock.Bytes)
	if err != nil || leaf.IsCA || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) ||
		len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != usage || len(leaf.UnknownExtKeyUsage) != 0 ||
		(usage == x509.ExtKeyUsageServerAuth && !hasServerSAN(leaf)) ||
		leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 || leaf.KeyUsage&x509.KeyUsageCertSign != 0 ||
		bytes.Equal(ca.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo) ||
		seen[sha256.Sum256(leaf.RawSubjectPublicKeyInfo)] {
		return fail()
	}
	key, err := trialSinglePEM(keyPEM, "PRIVATE KEY")
	if err != nil {
		return fail()
	}
	defer clear(key.Bytes)
	parsed, err := x509.ParsePKCS8PrivateKey(key.Bytes)
	signer, ok := parsed.(crypto.Signer)
	if err != nil || !ok {
		return fail()
	}
	public, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || !bytes.Equal(public, leaf.RawSubjectPublicKeyInfo) {
		return fail()
	}
	pair := tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: signer, Leaf: leaf}
	trust := x509.NewCertPool()
	trust.AddCert(ca)
	if ctx.Err() != nil {
		return fail()
	}
	return trust, pair, nil
}
