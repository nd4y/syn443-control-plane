package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

const configEnvironment = "SYN443_ROUTE_ACTIVATION_CONFIG"

// Local owner input only. No caller target, signer or executable route settings.
type configuration struct {
	SchemaVersion      int               `json:"schemaVersion"`
	Listen             string            `json:"listen"`
	DatabaseFile       string            `json:"databaseFile"`
	EnrollmentKeyFile  string            `json:"enrollmentKeyFile"`
	EpochFile          string            `json:"epochFile"`
	PolicyRoots        map[string]string `json:"policyRoots"`
	TLSCAFile          string            `json:"tlsCaFile"`
	TLSCertificateFile string            `json:"tlsCertificateFile"`
	TLSKeyFile         string            `json:"tlsKeyFile"`
	ConfigClientSPKI   string            `json:"configClientSpkiSha256"`
	PolicyClientSPKI   string            `json:"policyClientSpkiSha256"`
	ControlClientSPKI  string            `json:"controlClientSpkiSha256,omitempty"`
}

func (configuration) String() string     { return "RouteActivationConfiguration([redacted])" }
func (c configuration) GoString() string { return c.String() }

type prepared struct {
	listen      string
	dsn, key    []byte
	roots       map[string]*ecdsa.PublicKey
	clientRoots *x509.CertPool
	certificate tls.Certificate
	pins        [2][sha256.Size]byte
	controlPin  [sha256.Size]byte
	head        supportstatusauthority.EpochHead
}

func (*prepared) String() string     { return "RouteActivationPrepared([redacted])" }
func (p *prepared) GoString() string { return p.String() }
func (p *prepared) clear() {
	if p != nil {
		clear(p.dsn)
		clear(p.key)
		p.dsn = nil
		p.key = nil
	}
}

func privatePath(value string) bool {
	return len(value) > 0 && len(value) <= 4096 && filepath.IsAbs(value) && filepath.Clean(value) == value && strings.IndexByte(value, 0) < 0
}
func privateListen(value string) bool {
	address, err := netip.ParseAddrPort(value)
	return err == nil && address.Port() != 0 && address.String() == value && address.Addr().Zone() == "" && !address.Addr().Is4In6() &&
		(address.Addr().IsLoopback() || address.Addr().IsPrivate())
}
func pin(value string) ([sha256.Size]byte, bool) {
	var result [sha256.Size]byte
	raw, err := hex.DecodeString(value)
	if err != nil || len(raw) != sha256.Size || hex.EncodeToString(raw) != value {
		return result, false
	}
	copy(result[:], raw)
	return result, result != ([sha256.Size]byte{})
}

func privateConfigurationPaths(path string, c configuration) bool {
	seen := map[string]bool{}
	for _, name := range []string{path, c.DatabaseFile, c.EnrollmentKeyFile, c.EpochFile, c.TLSCAFile, c.TLSCertificateFile, c.TLSKeyFile} {
		if !privatePath(name) || seen[name] {
			return false
		}
		seen[name] = true
	}
	return true
}

func load(ctx context.Context, path string, read func(string, int64) ([]byte, error), at time.Time) (*prepared, error) {
	if ctx == nil || ctx.Err() != nil || !privatePath(path) || read == nil {
		return nil, errUnavailable
	}
	raw, e := read(path, 16384)
	defer clear(raw)
	if e != nil || len(raw) == 0 || len(raw) > 16384 {
		return nil, errUnavailable
	}
	var c configuration
	if identity.Decode(raw, &c, true) != nil || c.SchemaVersion != 1 || !privateListen(c.Listen) {
		return nil, errUnavailable
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return nil, errUnavailable
	}
	if value, exists := fields["controlClientSpkiSha256"]; exists && (bytes.Equal(value, []byte("null")) || c.ControlClientSPKI == "") {
		return nil, errUnavailable
	}
	if !privateConfigurationPaths(path, c) {
		return nil, errUnavailable
	}
	p := &prepared{listen: c.Listen}
	var ok bool
	p.pins[0], ok = pin(c.ConfigClientSPKI)
	if !ok {
		return nil, errUnavailable
	}
	p.pins[1], ok = pin(c.PolicyClientSPKI)
	if !ok || p.pins[0] == p.pins[1] {
		return nil, errUnavailable
	}
	if c.ControlClientSPKI != "" {
		p.controlPin, ok = pin(c.ControlClientSPKI)
		if !ok || p.controlPin == p.pins[0] || p.controlPin == p.pins[1] {
			return nil, errUnavailable
		}
	}
	return loadMaterial(ctx, c, p, read, at)
}

// Shared private material validation; the caller has already admitted its own
// closed purpose and exact peer pins. This helper cannot select a service.
func loadMaterial(ctx context.Context, c configuration, p *prepared, read func(string, int64) ([]byte, error), at time.Time) (result *prepared, err error) {
	defer func() {
		if err != nil {
			p.clear()
		}
	}()
	var e error
	p.roots, e = enrollment.PublicRoots(enrollment.Config{Roots: c.PolicyRoots})
	if e != nil {
		return nil, errUnavailable
	}
	for id := range p.roots {
		if len(id) < 1 || len(id) > 64 {
			return nil, errUnavailable
		}
	}
	p.dsn, e = read(c.DatabaseFile, 8192)
	if e != nil || len(p.dsn) == 0 || len(p.dsn) > 8192 {
		return nil, errUnavailable
	}
	dsn := strings.TrimSpace(string(p.dsn))
	u, e := url.Parse(dsn)
	if e != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.User == nil || u.User.Username() != "syn443_identity_api" ||
		u.Hostname() == "" || u.Port() == "" || u.Path == "" || u.Path == "/" || u.Fragment != "" || u.Opaque != "" || strings.ContainsAny(dsn, "\r\n\x00") {
		return nil, errUnavailable
	}
	if password, present := u.User.Password(); !present || password == "" {
		return nil, errUnavailable
	}
	query, e := url.ParseQuery(u.RawQuery)
	if e != nil {
		return nil, errUnavailable
	}
	for name, values := range query {
		if len(values) != 1 {
			return nil, errUnavailable
		}
		switch name {
		case "sslmode":
			if values[0] != "verify-full" && !(u.Hostname() == "127.0.0.1" && values[0] == "disable") {
				return nil, errUnavailable
			}
		case "sslrootcert", "sslcert", "sslkey":
			if !privatePath(values[0]) {
				return nil, errUnavailable
			}
		default:
			return nil, errUnavailable
		}
	}
	if query.Get("sslmode") == "" {
		return nil, errUnavailable
	}
	// The existing connection parser enforces verified TLS except literal
	// loopback, finite connect timeout and a pool capped at four connections.
	keyRaw, e := read(c.EnrollmentKeyFile, 128)
	defer clear(keyRaw)
	encoded := bytes.TrimSpace(keyRaw)
	if e != nil || len(keyRaw) > 128 || len(encoded) != base64.StdEncoding.EncodedLen(32) {
		return nil, errUnavailable
	}
	p.key = make([]byte, base64.StdEncoding.DecodedLen(len(encoded)))
	n, e := base64.StdEncoding.Strict().Decode(p.key, encoded)
	if e != nil || n != 32 {
		return nil, errUnavailable
	}
	p.key = p.key[:n]
	if base64.StdEncoding.EncodeToString(p.key) != string(encoded) {
		return nil, errUnavailable
	}
	caRaw, e := read(c.TLSCAFile, 32768)
	defer clear(caRaw)
	if e != nil || len(caRaw) == 0 || len(caRaw) > 32768 {
		return nil, errUnavailable
	}
	p.clientRoots = x509.NewCertPool()
	rest := caRaw
	count := 0
	for len(bytes.TrimSpace(rest)) > 0 {
		block, tail := pem.Decode(rest)
		if block == nil || !bytes.HasPrefix(bytes.TrimSpace(rest), []byte("-----BEGIN CERTIFICATE-----")) || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, errUnavailable
		}
		certificate, parseErr := x509.ParseCertificate(block.Bytes)
		if parseErr != nil || !certificate.IsCA || !certificate.BasicConstraintsValid || certificate.KeyUsage&x509.KeyUsageCertSign == 0 ||
			at.Before(certificate.NotBefore) || !at.Before(certificate.NotAfter) {
			return nil, errUnavailable
		}
		p.clientRoots.AddCert(certificate)
		count++
		if count > 8 {
			return nil, errUnavailable
		}
		rest = tail
	}
	if count == 0 {
		return nil, errUnavailable
	}
	certificateRaw, e := read(c.TLSCertificateFile, 32768)
	defer clear(certificateRaw)
	if e != nil || len(certificateRaw) == 0 || len(certificateRaw) > 32768 {
		return nil, errUnavailable
	}
	privateRaw, e := read(c.TLSKeyFile, 16384)
	defer clear(privateRaw)
	if e != nil || len(privateRaw) == 0 || len(privateRaw) > 16384 {
		return nil, errUnavailable
	}
	rest = certificateRaw
	count = 0
	for len(bytes.TrimSpace(rest)) > 0 {
		block, tail := pem.Decode(rest)
		if block == nil || !bytes.HasPrefix(bytes.TrimSpace(rest), []byte("-----BEGIN CERTIFICATE-----")) || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, errUnavailable
		}
		if _, e = x509.ParseCertificate(block.Bytes); e != nil {
			return nil, errUnavailable
		}
		count++
		if count > 8 {
			return nil, errUnavailable
		}
		rest = tail
	}
	keyBlock, keyRest := pem.Decode(privateRaw)
	if keyBlock == nil || len(keyBlock.Headers) != 0 || len(bytes.TrimSpace(keyRest)) != 0 ||
		!bytes.HasPrefix(bytes.TrimSpace(privateRaw), []byte("-----BEGIN "+keyBlock.Type+"-----")) ||
		(keyBlock.Type != "PRIVATE KEY" && keyBlock.Type != "EC PRIVATE KEY" && keyBlock.Type != "RSA PRIVATE KEY") {
		return nil, errUnavailable
	}
	defer clear(keyBlock.Bytes)
	p.certificate, e = tls.X509KeyPair(certificateRaw, privateRaw)
	if e != nil || len(p.certificate.Certificate) == 0 || len(p.certificate.Certificate) > 8 {
		return nil, errUnavailable
	}
	leaf, e := x509.ParseCertificate(p.certificate.Certificate[0])
	if e != nil || leaf.IsCA || at.Before(leaf.NotBefore) || !at.Before(leaf.NotAfter) {
		return nil, errUnavailable
	}
	serverAuth := false
	for _, usage := range leaf.ExtKeyUsage {
		if usage == x509.ExtKeyUsageServerAuth {
			serverAuth = true
		}
	}
	if !serverAuth {
		return nil, errUnavailable
	}
	p.certificate.Leaf = leaf
	serverPin := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	if serverPin == p.pins[0] || serverPin == p.pins[1] || serverPin == p.controlPin {
		return nil, errUnavailable
	}
	for _, root := range p.roots {
		public, e := x509.MarshalPKIXPublicKey(root)
		if e != nil || sha256.Sum256(public) == serverPin || p.controlPin != ([sha256.Size]byte{}) && sha256.Sum256(public) == p.controlPin {
			return nil, errUnavailable
		}
	}
	p.head, e = supportstatusauthority.FileEpochHead(c.EpochFile)
	if e != nil {
		return nil, errUnavailable
	}
	if _, e = p.head(ctx); e != nil || ctx.Err() != nil {
		return nil, errUnavailable
	}
	return p, nil
}
