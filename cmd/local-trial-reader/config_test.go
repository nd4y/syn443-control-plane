package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/trialnode"
)

type readerFixture struct {
	path    string
	cfg     readerConfig
	runtime deviceprovisioning.ConfigurationWorkerRuntimeConfig
	control readerControl
	now     time.Time
}

func readerFixtureKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	return k
}
func readerFixtureWrite(t *testing.T, p string, body []byte) {
	t.Helper()
	if os.WriteFile(p, body, 0600) != nil {
		t.Fatal("synthetic reader file failed")
	}
}
func readerFixtureJSON(t *testing.T, p string, doc any) {
	t.Helper()
	raw, e := json.Marshal(doc)
	if e != nil {
		t.Fatal("fixture JSON failed")
	}
	defer clear(raw)
	readerFixtureWrite(t, p, raw)
}
func readerFixturePEM(t *testing.T, p, kind string, der []byte) {
	t.Helper()
	raw := pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
	defer clear(raw)
	readerFixtureWrite(t, p, raw)
}
func readerFixtureTLSKey(t *testing.T, path string, k *ecdsa.PrivateKey) {
	t.Helper()
	raw, e := x509.MarshalPKCS8PrivateKey(k)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(raw)
	readerFixturePEM(t, path, "PRIVATE KEY", raw)
}
func readerFixtureSPKI(t *testing.T, k *ecdsa.PrivateKey) []byte {
	t.Helper()
	raw, e := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if e != nil {
		t.Fatal(e)
	}
	return raw
}

func (f *readerFixture) save(t *testing.T) {
	t.Helper()
	readerFixtureJSON(t, f.path, f.cfg)
	readerFixtureJSON(t, f.cfg.Node.PublisherFile, f.runtime)
	readerFixtureJSON(t, f.cfg.ControlFile, f.control)
}

func newReaderFixture(t *testing.T) *readerFixture {
	t.Helper()
	dir, now := t.TempDir(), time.Now().UTC().Truncate(time.Second)
	file := func(n string) string { return filepath.Join(dir, n) }
	key := func() *ecdsa.PrivateKey { return readerFixtureKey(t) }
	public := func(k *ecdsa.PrivateKey) string { return base64.StdEncoding.EncodeToString(readerFixtureSPKI(t, k)) }
	endpoint := func(name string, usage x509.ExtKeyUsage) trialnode.Endpoint {
		root, leaf := key(), key()
		ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic " + name},
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
		service := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"node.example.invalid"},
			BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
			NotBefore: ca.NotBefore, NotAfter: ca.NotAfter}
		for label, obj := range map[string]struct {
			cert *x509.Certificate
			key  *ecdsa.PrivateKey
		}{"issuer": {ca, root}, "identity": {service, leaf}} {
			der, err := x509.CreateCertificate(rand.Reader, obj.cert, ca, &obj.key.PublicKey, root)
			if err != nil {
				t.Fatal(err)
			}
			readerFixturePEM(t, file(name+"-"+label), "CERTIFICATE", der)
		}
		readerFixtureTLSKey(t, file(name+"-key"), leaf)
		return trialnode.Endpoint{CAFile: file(name + "-issuer"), CertificateFile: file(name + "-identity"),
			KeyFile: file(name + "-key"), PeerPin: identity.Hash(readerFixtureSPKI(t, key()))}
	}
	cc := deviceprovisioning.ConfigurationRuntimeConfig{ConfigurationRequestVersion: 2,
		ControlOrigin: "https://control.example.invalid", Issuer: "https://id.example.invalid/realms/test",
		Audience: "syn443-control-api", ClientIDs: []string{"syn443-control-web", "syn443-control-mobile"},
		AssuranceACR: "urn:syn443:loa:2", LayerEncryptionKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{91}, 32)),
		SourceEncryptionKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{81}, 32)), Roots: map[string]string{"management": public(key())}}
	publisher := deviceprovisioning.ConfigurationWorkerRuntimeConfig{Database: "host=127.0.0.1 port=1 user=syn443_identity_publisher dbname=syn443 sslmode=disable",
		Configuration: cc, SupportStatusEpochFile: file("epoch")}
	config, policy := key(), key()
	n := trialnode.Config{Listen: "127.0.0.1:29943", Origin: cc.ControlOrigin, Issuer: cc.Issuer, PublisherFile: file("publisher"),
		BaselineOrigin: "https://proof.example.invalid", Server: endpoint("server", x509.ExtKeyUsageServerAuth),
		Baseline: endpoint("caller", x509.ExtKeyUsageClientAuth), ServiceAuthority: identity.Hash([]byte("synthetic installation")),
		ClockVersion: 2, TrialMs: 60000, ReserveMs: 60000, ConfigRoots: map[string]string{"trial-config": public(config)},
		PolicyRoots: map[string]string{"trial-policy": public(policy)}}
	readerFixtureWrite(t, publisher.SupportStatusEpochFile, []byte("7\n"))
	f := &readerFixture{
		path:    file("reader"),
		cfg:     readerConfig{SchemaVersion: 1, Purpose: "delivery", ControlFile: file("control"), Node: n},
		runtime: publisher,
		control: readerControl{Database: "postgres://syn443_control_api@127.0.0.1:1/syn443?sslmode=disable"},
		now:     now,
	}
	f.save(t)
	return f
}

func (f *readerFixture) reject(t *testing.T, ctx context.Context, read func(string, int64) ([]byte, error)) {
	t.Helper()
	node, control, err := loadReader(ctx, f.path, f.now, read)
	if err != identity.ErrInvalid || node != nil || !reflect.DeepEqual(control, catalog.RuntimeConfig{}) {
		t.Fatal("reader exposed a partial installation or a nonuniform error")
	}
}

func TestLocalTrialReaderStartupLoadsSeparatedReadOnlyInputs(t *testing.T) {
	f := newReaderFixture(t)
	ctx := t.Context()
	seen := map[string][]byte{}
	read := func(p string, limit int64) ([]byte, error) {
		if _, ok := seen[p]; ok {
			t.Fatal("duplicate startup read")
		}
		if p == f.path && limit != 32768 || p == f.cfg.ControlFile && limit != 8192 {
			t.Fatal("unbounded input")
		}
		raw, err := enrollment.PrivateFile(p, limit)
		seen[p] = raw
		return raw, err
	}
	node, control, err := loadReader(ctx, f.path, f.now, read)
	if err != nil || node == nil {
		t.Fatal("valid reader rejected")
	}
	if len(seen) != 9 {
		t.Fatal("unexpected startup read count", len(seen))
	}
	for _, raw := range seen {
		if len(raw) == 0 || !bytes.Equal(raw, make([]byte, len(raw))) {
			t.Fatal("startup retained private input")
		}
	}
	expected := catalog.RuntimeConfig{Database: f.control.Database, EncryptionKey: f.runtime.Configuration.SourceEncryptionKey}
	if !reflect.DeepEqual(control, expected) || node.Publisher.Database != f.runtime.Database || node.Listen != f.cfg.Node.Listen {
		t.Fatal("wrong control/publisher separation")
	}
	in := node.Inputs
	if node.Server.Leaf == nil || node.ClientRoots == nil || node.ClientPin == ([sha256.Size]byte{}) || in.Baseline == nil ||
		in.Store != nil || in.Sources != nil || in.Verifier != nil || in.Scope.AdmissionID != "" ||
		in.AdmissionRoots["management"] == nil || in.ConfigRoots["trial-config"] == nil || in.PolicyRoots["trial-policy"] == nil ||
		in.Scope.ClockPolicyHash != identity.Hash([]byte(`{"reserveMs":60000,"trialMs":60000,"version":2}`)) {
		t.Fatal("wrong reader scope or TLS inputs")
	}
	for _, v := range []any{f.cfg, f.control, node, control, in} {
		display := fmt.Sprintf("%v %#v", v, v)
		if strings.Count(display, "[redacted]") != 2 || strings.Contains(display, f.path) || strings.Contains(display, f.control.Database) {
			t.Fatal("startup exposes private inputs")
		}
	}
	if n, e := in.Epoch(ctx); e != nil || n != 7 {
		t.Fatal("missing initial epoch")
	}
	readerFixtureWrite(t, f.runtime.SupportStatusEpochFile, []byte("8\n"))
	if n, e := in.Epoch(ctx); e != nil || n != 8 {
		t.Fatal("cached epoch")
	}
}

func TestLocalTrialReaderStartupRejectsMixedDatabaseTargets(t *testing.T) {
	f := newReaderFixture(t)
	// Both DSN syntaxes and transport-only fallbacks for one address are valid.
	const control = " user=syn443_control_api dbname=syn443 sslmode=disable"
	readerFixtureJSON(t, f.cfg.ControlFile, readerControl{Database: "host=127.0.0.1 port=1 user=syn443_control_api dbname=syn443 sslmode=prefer"})
	if node, _, err := loadReader(t.Context(), f.path, f.now, enrollment.PrivateFile); err != nil || node == nil {
		t.Fatal("same endpoint rejected")
	}
	for label, dsn := range map[string]string{
		"missing":          "",
		"invalid":          "broken",
		"long":             f.control.Database + strings.Repeat(" ", 4096),
		"shared-role":      f.runtime.Database,
		"other-role":       strings.Replace(f.control.Database, "syn443_control_api", "other", 1),
		"changed-host":     strings.Replace(f.control.Database, "127.0.0.1", "127.0.0.2", 1),
		"changed-port":     strings.Replace(f.control.Database, ":1/", ":2/", 1),
		"changed-database": strings.Replace(f.control.Database, "/syn443?", "/other?", 1),
		"backup-host":      "host=127.0.0.1,127.0.0.2 port=1" + control,
		"backup-port":      "host=127.0.0.1,127.0.0.1 port=1,2" + control,
	} {
		t.Run(label, func(t *testing.T) {
			readerFixtureJSON(t, f.cfg.ControlFile, readerControl{Database: dsn})
			f.reject(t, t.Context(), enrollment.PrivateFile)
		})
	}
	f.save(t)
	for _, dsn := range []string{f.control.Database, strings.Replace(f.runtime.Database, "syn443_identity_publisher", "other", 1),
		strings.Replace(f.runtime.Database, "127.0.0.1", "127.0.0.1,127.0.0.2", 1)} {
		publisher := f.runtime
		publisher.Database = dsn
		readerFixtureJSON(t, f.cfg.Node.PublisherFile, publisher)
		f.reject(t, t.Context(), enrollment.PrivateFile)
	}
}

func TestLocalTrialReaderStartupRejectsDuplicateAndExtraFields(t *testing.T) {
	f := newReaderFixture(t)
	check := func(path string, doc any, changes [][2]string) {
		t.Helper()
		original, err := json.Marshal(doc)
		if err != nil {
			t.Fatal("fixture JSON failed")
		}
		defer clear(original)
		for _, change := range changes {
			bad := bytes.Replace(original, []byte(change[0]), []byte(change[1]), 1)
			if bytes.Equal(original, bad) {
				t.Fatal("missing mutation target")
			}
			readerFixtureWrite(t, path, bad)
			clear(bad)
			f.reject(t, t.Context(), enrollment.PrivateFile)
		}
		readerFixtureWrite(t, path, original)
	}
	check(f.path, f.cfg, [][2]string{
		{`"schemaVersion":1`, `"schemaVersion":2`},
		{`"delivery"`, `"policy"`},
		{`"purpose"`, `"Purpose"`},
		{`"purpose":`, `"purpose":"delivery","purpose":`},
		{`"node":`, `"signingKeyFile":"unused","node":`},
		{`"apiOrigin":`, `"unexpected":true,"apiOrigin":`},
		{`"controlFile":`, `"controlFile":"unused","controlFile":`},
	})
	check(f.cfg.ControlFile, f.control, [][2]string{
		{`"database":`, `"Database":`},
		{`"database":`, `"database":"unused","database":`},
		{`"database":`, `"encryptionKey":"unused","database":`},
		{`"database":`, `"keyFile":"unused","database":`},
	})
}

func TestLocalTrialReaderStartupRejectsSharedPathsAndKeys(t *testing.T) {
	f := newReaderFixture(t)
	n := f.cfg.Node
	for _, p := range []string{"", "relative", f.path, filepath.Dir(f.path) + "/./control", n.PublisherFile, f.runtime.SupportStatusEpochFile,
		n.Server.KeyFile, n.Server.CAFile, n.Server.CertificateFile, n.Baseline.KeyFile, n.Baseline.CAFile, n.Baseline.CertificateFile} {
		cfg := f.cfg
		cfg.ControlFile = p
		readerFixtureJSON(t, f.path, cfg)
		f.reject(t, t.Context(), func(path string, limit int64) ([]byte, error) {
			if path == p && path != f.path {
				t.Fatal("opened unapproved control path")
			}
			return enrollment.PrivateFile(path, limit)
		})
	}
	for _, change := range []func(*trialnode.Config){
		func(c *trialnode.Config) { c.Baseline.KeyFile = c.Server.KeyFile },
		func(c *trialnode.Config) { c.Baseline.PeerPin = c.Server.PeerPin },
		func(c *trialnode.Config) { c.PolicyRoots = map[string]string{"other": c.ConfigRoots["trial-config"]} },
		func(c *trialnode.Config) {
			c.ConfigRoots = map[string]string{"other": f.runtime.Configuration.Roots["management"]}
		},
	} {
		cfg := f.cfg
		change(&cfg.Node)
		readerFixtureJSON(t, f.path, cfg)
		f.reject(t, t.Context(), enrollment.PrivateFile)
	}
	f.save(t)
	for _, change := range []func(*deviceprovisioning.ConfigurationRuntimeConfig){
		func(c *deviceprovisioning.ConfigurationRuntimeConfig) { c.ConfigurationRequestVersion = 1 },
		func(c *deviceprovisioning.ConfigurationRuntimeConfig) { c.LayerEncryptionKey = c.SourceEncryptionKey },
		func(c *deviceprovisioning.ConfigurationRuntimeConfig) {
			c.ControlOrigin = "https://other.example.invalid"
		},
	} {
		publisher := f.runtime
		change(&publisher.Configuration)
		readerFixtureJSON(t, n.PublisherFile, publisher)
		f.reject(t, t.Context(), enrollment.PrivateFile)
	}
	f.save(t)
	if os.Chmod(f.cfg.ControlFile, 0644) != nil {
		t.Fatal("control mode fixture")
	}
	f.reject(t, t.Context(), enrollment.PrivateFile)
}

func TestLocalTrialReaderStartupClearsFailedReadsAndStopsOnCancellation(t *testing.T) {
	f := newReaderFixture(t)
	for _, mode := range []string{"error", "oversize", "invalid-json", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var seen [][]byte
			reached := false
			f.reject(t, ctx, func(p string, limit int64) ([]byte, error) {
				raw, err := enrollment.PrivateFile(p, limit)
				if err != nil || len(raw) == 0 {
					t.Fatal("private input unavailable")
				}
				if p == f.cfg.ControlFile {
					reached = true
					switch mode {
					case "error":
						err = errors.New("synthetic read failure")
					case "oversize":
						clear(raw)
						raw = bytes.Repeat([]byte{'a'}, int(limit)+1)
					case "invalid-json":
						raw[0] = '!'
					case "cancel":
						cancel()
					}
				}
				seen = append(seen, raw)
				return raw, err
			})
			if !reached {
				t.Fatal("control input not reached")
			}
			for _, raw := range seen {
				if len(raw) == 0 || !bytes.Equal(raw, make([]byte, len(raw))) {
					t.Fatal("failed load retained input")
				}
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	f.reject(t, ctx, func(string, int64) ([]byte, error) {
		t.Fatal("read after cancellation")
		return nil, nil
	})
	f.reject(t, t.Context(), nil)
	f.now = time.Time{}
	f.reject(t, t.Context(), enrollment.PrivateFile)
}
