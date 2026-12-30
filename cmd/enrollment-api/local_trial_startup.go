package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net/url"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/bootstrap"
	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

const enrollmentTrialEnvironment = "SYN443_LOCAL_TRIAL_READER_CONFIG"

type enrollmentTrialConfig struct {
	SchemaVersion   int    `json:"schemaVersion"`
	Origin          string `json:"apiOrigin"`
	Issuer          string `json:"issuer"`
	ReaderOrigin    string `json:"readerOrigin"`
	ServerPin       string `json:"serverPin"`
	EpochFile       string `json:"epochFile"`
	CAFile          string `json:"caFile"`
	CertificateFile string `json:"certificateFile"`
	KeyFile         string `json:"keyFile"`
}

func (enrollmentTrialConfig) String() string     { return "enrollmentTrialConfig([redacted])" }
func (c enrollmentTrialConfig) GoString() string { return c.String() }

type enrollmentTrialStartup struct {
	origin, issuer string
	head           supportstatusauthority.EpochHead
	source         enrollment.LocalTrialDeliverySource
}

func (*enrollmentTrialStartup) String() string     { return "enrollmentTrialStartup([redacted])" }
func (s *enrollmentTrialStartup) GoString() string { return s.String() }

func enrollmentTrialPaths(paths ...string) bool {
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

func trialEnrollmentOrigin(c enrollment.Config) (string, error) {
	u, err := url.Parse(c.Issuer)
	if c.FixtureHTTP || !bootstrap.ValidOrigin(c.Origin) || strings.Contains(c.Origin, "#") ||
		err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || u.RawPath != "" || strings.Contains(c.Issuer, "#") ||
		!bootstrap.ValidOrigin("https://"+u.Host) || u.String() != c.Issuer {
		return "", identity.ErrInvalid
	}
	return "https://" + u.Host, nil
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

func enrollmentTrialTLS(caPEM, certPEM, keyPEM []byte, now time.Time, pin [sha256.Size]byte) (*x509.CertPool, tls.Certificate, error) {
	fail := func() (*x509.CertPool, tls.Certificate, error) { return nil, tls.Certificate{}, identity.ErrInvalid }
	root, err := trialSinglePEM(caPEM, "CERTIFICATE")
	if err != nil {
		return fail()
	}
	ca, err := x509.ParseCertificate(root.Bytes)
	if err != nil || !ca.IsCA || !ca.BasicConstraintsValid || ca.KeyUsage&x509.KeyUsageCertSign == 0 ||
		now.Before(ca.NotBefore) || !now.Before(ca.NotAfter) || sha256.Sum256(ca.RawSubjectPublicKeyInfo) == pin {
		return fail()
	}
	leafBlock, err := trialSinglePEM(certPEM, "CERTIFICATE")
	if err != nil {
		return fail()
	}
	leaf, err := x509.ParseCertificate(leafBlock.Bytes)
	if err != nil || leaf.IsCA || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) ||
		len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(leaf.UnknownExtKeyUsage) != 0 ||
		leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 || leaf.KeyUsage&x509.KeyUsageCertSign != 0 ||
		bytes.Equal(ca.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo) ||
		sha256.Sum256(leaf.RawSubjectPublicKeyInfo) == pin {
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
	return trust, pair, nil
}

func loadEnrollmentTrial(ctx context.Context, path string, c enrollment.Config, read func(string, int64) ([]byte, error), now time.Time) (*enrollmentTrialStartup, error) {
	if path == "" {
		return nil, nil
	}
	issuerOrigin, err := trialEnrollmentOrigin(c)
	if err != nil || ctx == nil || ctx.Err() != nil || now.IsZero() || read == nil ||
		!enrollmentTrialPaths(path) {
		return nil, identity.ErrInvalid
	}
	get := func(p string, limit int64) ([]byte, error) {
		if ctx.Err() != nil {
			return nil, identity.ErrInvalid
		}
		b, e := read(p, limit)
		if e != nil || ctx.Err() != nil || len(b) == 0 || int64(len(b)) > limit {
			clear(b)
			return nil, identity.ErrInvalid
		}
		return b, nil
	}
	raw, err := get(path, 16384)
	if err != nil {
		return nil, identity.ErrInvalid
	}
	defer clear(raw)
	var cfg enrollmentTrialConfig
	if identity.Decode(raw, &cfg, true) != nil || cfg.SchemaVersion != 1 ||
		cfg.Origin != c.Origin || cfg.Issuer != c.Issuer || !bootstrap.ValidOrigin(cfg.ReaderOrigin) ||
		cfg.ReaderOrigin == c.Origin || cfg.ReaderOrigin == issuerOrigin || strings.Contains(cfg.ReaderOrigin, "#") ||
		!enrollmentTrialPaths(path, cfg.EpochFile, cfg.CAFile, cfg.CertificateFile, cfg.KeyFile) {
		return nil, identity.ErrInvalid
	}
	var pin [sha256.Size]byte
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(cfg.ServerPin)
	if err != nil || len(decoded) != len(pin) || base64.RawURLEncoding.EncodeToString(decoded) != cfg.ServerPin {
		return nil, identity.ErrInvalid
	}
	copy(pin[:], decoded)
	if pin == ([sha256.Size]byte{}) {
		return nil, identity.ErrInvalid
	}
	head, err := loadEnrollmentSupportStatusEpoch(ctx, cfg.EpochFile)
	if err != nil || head == nil || ctx.Err() != nil {
		return nil, identity.ErrInvalid
	}
	ca, err := get(cfg.CAFile, 16384)
	if err != nil {
		return nil, identity.ErrInvalid
	}
	defer clear(ca)
	certificate, err := get(cfg.CertificateFile, 32768)
	if err != nil {
		return nil, identity.ErrInvalid
	}
	defer clear(certificate)
	key, err := get(cfg.KeyFile, 8192)
	if err != nil {
		return nil, identity.ErrInvalid
	}
	defer clear(key)
	trust, cert, err := enrollmentTrialTLS(ca, certificate, key, now, pin)
	if err != nil || ctx.Err() != nil {
		return nil, identity.ErrInvalid
	}
	source, err := deviceprovisioning.NewLocalTrialDeliveryClient(cfg.ReaderOrigin, trust, cert, pin)
	if err != nil || source == nil || ctx.Err() != nil {
		return nil, identity.ErrInvalid
	}
	return &enrollmentTrialStartup{origin: cfg.Origin, issuer: cfg.Issuer, head: head, source: source}, nil
}

// Build a fresh instance before any listener starts. The v2 witness must
// never become visible when the corresponding reader cannot be installed.
func newEnrollmentAPIWithLocalTrial(ctx context.Context, store *enrollment.Store, verifier enrollment.Verifier, c enrollment.Config,
	roots map[string]*ecdsa.PublicKey, trial *enrollmentTrialStartup) (*enrollment.API, error) {
	if trial == nil {
		return enrollment.NewAPI(store, verifier, c.Origin, roots, c.FixtureHTTP)
	}
	v := reflect.ValueOf(verifier)
	if _, err := trialEnrollmentOrigin(c); err != nil || trial.origin != c.Origin || trial.issuer != c.Issuer ||
		ctx == nil || ctx.Err() != nil || store == nil || !store.TrialReaderReady(store.DB) ||
		v.Kind() != reflect.Pointer || v.IsNil() || trial.head == nil || trial.source == nil {
		return nil, identity.ErrInvalid
	}
	check, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	api, err := enrollment.NewAPI(store, verifier, c.Origin, roots, false)
	if err != nil {
		return nil, identity.ErrInvalid
	}
	if api.InstallLocalTrialBootstrapWitness(check, trial.head) != nil || check.Err() != nil {
		return nil, identity.ErrInvalid
	}
	if api.InstallLocalTrialDelivery(check, trial.source) != nil || check.Err() != nil {
		return nil, identity.ErrInvalid
	}
	return api, nil
}
