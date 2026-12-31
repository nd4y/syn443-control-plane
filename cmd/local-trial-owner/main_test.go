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
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/trialnode"
)

type ownerFixture struct {
	path           string
	cfg            ownerConfig
	runtime        deviceprovisioning.ConfigurationWorkerRuntimeConfig
	now            time.Time
	config, policy *ecdsa.PrivateKey
}

func ownerFixtureKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	return k
}
func ownerFixtureWrite(t *testing.T, p string, body []byte) {
	t.Helper()
	if os.WriteFile(p, body, 0600) != nil {
		t.Fatal("synthetic owner file failed")
	}
}
func ownerFixtureJSON(t *testing.T, p string, doc any) {
	t.Helper()
	raw, e := json.Marshal(doc)
	if e != nil {
		t.Fatal("fixture JSON failed")
	}
	defer clear(raw)
	ownerFixtureWrite(t, p, raw)
}
func ownerFixturePEM(t *testing.T, p, kind string, der []byte) {
	t.Helper()
	raw := pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
	defer clear(raw)
	ownerFixtureWrite(t, p, raw)
}
func ownerFixtureSigner(t *testing.T, path string, k *ecdsa.PrivateKey) {
	t.Helper()
	raw, e := x509.MarshalPKCS8PrivateKey(k)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(raw)
	ownerFixturePEM(t, path, "PRIVATE KEY", raw)
}
func ownerFixtureSPKI(t *testing.T, k *ecdsa.PrivateKey) []byte {
	t.Helper()
	raw, e := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if e != nil {
		t.Fatal(e)
	}
	return raw
}
func (f *ownerFixture) save(t *testing.T) {
	t.Helper()
	ownerFixtureJSON(t, f.path, f.cfg)
	ownerFixtureJSON(t, f.cfg.Node.PublisherFile, f.runtime)
}
func (f *ownerFixture) getenv(name string) string {
	if name == configEnvironment && f.cfg.Role == "config" || name == policyEnvironment && f.cfg.Role == "policy" {
		return f.path
	}
	return ""
}

func newOwnerFixture(t *testing.T, role string) *ownerFixture {
	t.Helper()
	dir, now := t.TempDir(), time.Now().UTC().Truncate(time.Second)
	file := func(n string) string { return filepath.Join(dir, n) }
	key := func() *ecdsa.PrivateKey { return ownerFixtureKey(t) }
	public := func(k *ecdsa.PrivateKey) string { return base64.StdEncoding.EncodeToString(ownerFixtureSPKI(t, k)) }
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
			ownerFixturePEM(t, file(name+"-"+label), "CERTIFICATE", der)
		}
		ownerFixtureSigner(t, file(name+"-key"), leaf)
		return trialnode.Endpoint{CAFile: file(name + "-issuer"), CertificateFile: file(name + "-identity"),
			KeyFile: file(name + "-key"), PeerPin: identity.Hash(ownerFixtureSPKI(t, key()))}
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
	cfg := ownerConfig{SchemaVersion: 1, Role: role, Kid: "trial-" + role, KeyFile: file("owner-key"), Node: n}
	k := config
	if role == "policy" {
		k = policy
	}
	ownerFixtureSigner(t, cfg.KeyFile, k)
	ownerFixtureWrite(t, publisher.SupportStatusEpochFile, []byte("7\n"))
	f := &ownerFixture{path: file("owner"), cfg: cfg, now: now, runtime: publisher, config: config, policy: policy}
	f.save(t)
	return f
}
func (f *ownerFixture) reject(t *testing.T) {
	t.Helper()
	ownerFixtureJSON(t, f.path, f.cfg)
	if s, err := loadOwner(context.Background(), f.cfg.Role, f.path, enrollment.PrivateFile, f.now); s != nil || !errors.Is(err, identity.ErrInvalid) {
		t.Fatal("invalid trial owner accepted")
	}
}
func TestTrialOwnerCommandRequiresOneExplicitFile(t *testing.T) {
	ctx := context.Background()
	var log bytes.Buffer
	empty := func(string) string { return "" }
	if command(ctx, nil, empty, &log) != 0 || log.Len() != 0 {
		t.Fatal("disabled command performed work")
	}
	if n := command(ctx, []string{"fixture"}, empty, &log); n != 2 || log.String() != "trial_owner_unavailable\n" {
		t.Fatal("unexpected argument accepted")
	}
	for _, get := range []func(string) string{nil, func(string) string { return "private-file" }} {
		log.Reset()
		if command(ctx, nil, get, &log) != 1 || log.String() != "trial_owner_unavailable\n" {
			t.Fatal("mixed owner roles")
		}
	}
	if runOwner(ctx, empty, nil, nil, nil, nil) != nil {
		t.Fatal("disabled startup needed dependencies")
	}
	if _, err := loadOwner(ctx, "reader", "", nil, time.Time{}); err == nil {
		t.Fatal("wrong role")
	}
}

func TestTrialOwnerCommandLoadsOnlyDeclaredKeyAndLiveEpoch(t *testing.T) {
	for _, role := range []string{"config", "policy"} {
		f := newOwnerFixture(t, role)
		ctx := context.Background()
		seen := map[string][]byte{}
		read := func(p string, limit int64) ([]byte, error) {
			if _, exists := seen[p]; exists {
				t.Fatal("duplicate startup read")
			}
			raw, e := enrollment.PrivateFile(p, limit)
			seen[p] = raw
			return raw, e
		}
		selected, path, e := selectOwner(f.getenv)
		if e != nil || selected != role || path != f.path {
			t.Fatal("incorrect role selection")
		}
		o, e := loadOwner(ctx, selected, path, read, f.now)
		if e != nil || o == nil {
			t.Fatal("valid owner rejected")
		}
		if len(seen) != 9 {
			t.Fatal("unexpected private input count", len(seen))
		}
		for _, body := range seen {
			if len(body) == 0 || !bytes.Equal(body, make([]byte, len(body))) {
				t.Fatal("retained input")
			}
		}
		i := o.installation
		in := i.Inputs
		expected := f.config
		if role == "policy" {
			expected = f.policy
		}
		if o.role != role || o.kid != "trial-"+role || !o.signing.Equal(expected) ||
			i.Server.Leaf == nil || i.ClientRoots == nil || i.ClientPin == ([sha256.Size]byte{}) || in.Baseline == nil ||
			in.Store != nil || in.Sources != nil || in.Verifier != nil || in.Scope.AdmissionID != "" ||
			in.Scope.ClockPolicyHash != identity.Hash([]byte(`{"reserveMs":60000,"trialMs":60000,"version":2}`)) {
			t.Fatal("wrong owner inputs")
		}
		for _, v := range []any{f.cfg, f.cfg.Node, f.cfg.Node.Server, o, i, in} {
			display := fmt.Sprintf("%v %#v", v, v)
			if strings.Count(display, "[redacted]") != 2 || strings.Contains(display, f.path) {
				t.Fatal("startup exposes private details")
			}
		}
		if n, err := in.Epoch(ctx); err != nil || n != 7 {
			t.Fatal("starting epoch")
		}
		ownerFixtureWrite(t, f.runtime.SupportStatusEpochFile, []byte("8\n"))
		if n, err := in.Epoch(ctx); err != nil || n != 8 {
			t.Fatal("cached epoch")
		}
	}
}

func TestTrialOwnerCommandRefusesWrongScopeAndInstallations(t *testing.T) {
	f := newOwnerFixture(t, "config")
	mutate := []func(*ownerConfig){
		func(c *ownerConfig) { c.SchemaVersion++ }, func(c *ownerConfig) { c.Role = "policy" },
		func(c *ownerConfig) { c.Kid = "trial-policy" }, func(c *ownerConfig) { c.KeyFile = f.path },
		func(c *ownerConfig) { c.KeyFile = c.Node.Server.KeyFile }, func(c *ownerConfig) { c.Node.Listen = "0.0.0.0:443" },
		func(c *ownerConfig) { c.Node.Listen = "127.0.0.1:0" }, func(c *ownerConfig) { c.Node.Listen = "localhost:443" },
		func(c *ownerConfig) { c.Node.Origin = "https://other.example.invalid" },
		func(c *ownerConfig) { c.Node.Issuer += "/other" }, func(c *ownerConfig) { c.Node.BaselineOrigin = c.Node.Origin },
		func(c *ownerConfig) { c.Node.BaselineOrigin = "https://id.example.invalid" },
		func(c *ownerConfig) { c.Node.BaselineOrigin += "#" }, func(c *ownerConfig) { c.Node.BaselineOrigin = "http://proof.example.invalid" },
		func(c *ownerConfig) { c.Node.ClockVersion = 0 }, func(c *ownerConfig) { c.Node.TrialMs = 29000 },
		func(c *ownerConfig) { c.Node.TrialMs = 121000 }, func(c *ownerConfig) { c.Node.TrialMs++ },
		func(c *ownerConfig) { c.Node.ReserveMs = 48000 }, func(c *ownerConfig) { c.Node.ReserveMs = 121000 },
		func(c *ownerConfig) { c.Node.ReserveMs++ }, func(c *ownerConfig) { c.Node.ServiceAuthority = "incomplete" },
		func(c *ownerConfig) { c.Node.ConfigRoots = c.Node.PolicyRoots }, func(c *ownerConfig) { c.Node.PolicyRoots = nil },
		func(c *ownerConfig) { c.Node.PolicyRoots = f.runtime.Configuration.Roots },
		func(c *ownerConfig) {
			c.Node.PolicyRoots = map[string]string{"trial-config": c.Node.PolicyRoots["trial-policy"]}
		},
		func(c *ownerConfig) {
			c.Node.PolicyRoots = map[string]string{"other": c.Node.ConfigRoots["trial-config"]}
		},
		func(c *ownerConfig) { c.Node.Server, c.Node.Baseline = c.Node.Baseline, c.Node.Server },
		func(c *ownerConfig) { c.Node.Server.PeerPin = c.Node.Baseline.PeerPin }, func(c *ownerConfig) { c.Node.Baseline.PeerPin = "" },
		func(c *ownerConfig) { c.Node.Server.PeerPin = identity.Hash(ownerFixtureSPKI(t, f.config)) },
		func(c *ownerConfig) { c.Node.Baseline.KeyFile = c.KeyFile }, func(c *ownerConfig) { c.Node.Server.PeerPin += "=" },
		func(c *ownerConfig) { c.Node.Server.CertificateFile = c.Node.Server.CAFile },
	}
	for _, change := range mutate {
		other := *f
		change(&other.cfg)
		other.reject(t)
	}
	other := *f
	other.runtime.Configuration.ConfigurationRequestVersion = 1
	other.save(t)
	other.reject(t)
	other = *f
	other.runtime.SupportStatusEpochFile = f.cfg.KeyFile
	other.save(t)
	other.reject(t)
	f.save(t)
	ownerFixtureWrite(t, f.runtime.SupportStatusEpochFile, []byte("0\n"))
	f.reject(t)
}

func TestTrialOwnerCommandRejectsMixedSigningMaterial(t *testing.T) {
	f := newOwnerFixture(t, "policy")
	ctx := context.Background()
	p := f.cfg.KeyFile
	raw, err := enrollment.PrivateFile(p, 8192)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	for _, bad := range [][]byte{[]byte("bad"), append([]byte("unexpected\n"), raw...), bytes.Repeat(raw, 2), append(bytes.Clone(raw), '!'), bytes.Repeat([]byte{1}, 8193)} {
		ownerFixtureWrite(t, p, bad)
		f.reject(t)
		clear(bad)
	}
	ownerFixtureSigner(t, p, f.config)
	f.reject(t)
	ownerFixtureSigner(t, p, f.policy)
	if os.Chmod(p, 0644) != nil {
		t.Fatal("permissions")
	}
	f.reject(t)
	if os.Chmod(p, 0600) != nil {
		t.Fatal("permissions")
	}
	call, cancel := context.WithCancel(ctx)
	defer cancel()
	var captured []byte
	read := func(path string, limit int64) ([]byte, error) {
		buf, err := enrollment.PrivateFile(path, limit)
		if path == p {
			captured = buf
			cancel()
		}
		return buf, err
	}
	if o, e := loadOwner(call, "policy", f.path, read, f.now); o != nil || e == nil ||
		len(captured) == 0 || !bytes.Equal(captured, make([]byte, len(captured))) {
		t.Fatal("cancelled key read")
	}
}

func TestTrialOwnerCommandRefusesLateOrPartialStartup(t *testing.T) {
	f := newOwnerFixture(t, "config")
	for _, mode := range []string{"error", "nil", "late", "expired", "epoch", "mtls", "rollback"} {
		ctx, cancel := context.WithCancel(context.Background())
		reads, releases := 0, 0
		at := f.now
		open := func(_ context.Context, o *owner, clock func(context.Context) (time.Time, error)) (*http.Server, func(), error) {
			reads++
			release := func() { releases++ }
			switch mode {
			case "error":
				return nil, release, identity.ErrInvalid
			case "nil":
				return nil, release, nil
			case "late":
				cancel()
			case "expired":
				at = at.Add(time.Hour)
			case "rollback":
				at = at.Add(-time.Second)
			case "epoch":
				ownerFixtureWrite(t, f.runtime.SupportStatusEpochFile, []byte("0\n"))
			}
			return &http.Server{}, release, nil
		}
		bind := func(context.Context, string, string) (net.Listener, error) {
			t.Fatal("invalid owner opened socket")
			return nil, nil
		}
		err := runOwner(ctx, f.getenv, enrollment.PrivateFile, func() time.Time { return at }, open, bind)
		cancel()
		if err == nil || reads != 1 || releases != 1 {
			t.Fatal("partial startup", mode, reads, releases)
		}
		ownerFixtureWrite(t, f.runtime.SupportStatusEpochFile, []byte("7\n"))
	}
}
