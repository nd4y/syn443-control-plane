package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

type fixture struct {
	config                              configuration
	path                                string
	at                                  time.Time
	roots                               *x509.CertPool
	configCert, policyCert, foreignCert tls.Certificate
	serverPin                           [sha256.Size]byte
}

// Build only synthetic URL userinfo, following the existing disposable PG
// fixtures. No operational URI or supplied credential is retained in source.
func fixtureDSN(user string, password bool, query string) []byte {
	u := &url.URL{Scheme: "postgres", Host: "127.0.0.1:5432", Path: "/fixture", RawQuery: query, User: url.User(user)}
	if password {
		u.User = url.UserPassword(user, "synthetic-fixture-password")
	}
	return []byte(u.String())
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	at := time.Now().Truncate(time.Millisecond)
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	write := func(name string, raw []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	caKey := key()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: at.Add(-time.Hour), NotAfter: at.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	leaf := func(serial int64, usage x509.ExtKeyUsage) (tls.Certificate, []byte, []byte, [sha256.Size]byte) {
		private := key()
		template := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
		certDER, err := x509.CreateCertificate(rand.Reader, template, ca, &private.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(certDER)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(private)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{certDER}, PrivateKey: private, Leaf: cert}, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	}
	_, serverPEM, serverKey, serverPin := leaf(2, x509.ExtKeyUsageServerAuth)
	configCert, _, _, configPin := leaf(3, x509.ExtKeyUsageClientAuth)
	policyCert, _, _, policyPin := leaf(4, x509.ExtKeyUsageClientAuth)
	foreignCert, _, _, _ := leaf(5, x509.ExtKeyUsageClientAuth)
	policyRoot := key()
	spki, err := x509.MarshalPKIXPublicKey(&policyRoot.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{at: at, roots: x509.NewCertPool(), configCert: configCert, policyCert: policyCert, foreignCert: foreignCert, serverPin: serverPin}
	f.roots.AddCert(ca)
	f.config = configuration{SchemaVersion: 1, Listen: "127.0.0.1:18443", DatabaseFile: write("database", fixtureDSN("syn443_identity_api", true, "sslmode=disable")),
		EnrollmentKeyFile: write("enrollment-key", []byte(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{67}, 32)))), EpochFile: write("epoch", []byte("4\n")), PolicyRoots: map[string]string{"synthetic-policy": base64.StdEncoding.EncodeToString(spki)},
		TLSCAFile: write("client-ca", caPEM), TLSCertificateFile: write("server-cert", serverPEM), TLSKeyFile: write("server-key", serverKey), ConfigClientSPKI: hex.EncodeToString(configPin[:]), PolicyClientSPKI: hex.EncodeToString(policyPin[:])}
	f.path = filepath.Join(dir, "configuration")
	f.save(t)
	return f
}
func (f *fixture) save(t *testing.T) {
	t.Helper()
	raw, err := json.Marshal(f.config)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(f.path, raw, 0600); err != nil {
		t.Fatal(err)
	}
}
func (f *fixture) load(t *testing.T) (*prepared, error) {
	t.Helper()
	return load(t.Context(), f.path, enrollment.PrivateFile, f.at)
}

type verifyFunc func(context.Context, deviceprovisioning.RouteDiagnosticActivationEvidence, time.Time) (contract.LiveBinding, error)

func (fn verifyFunc) VerifyRouteDiagnosticActivation(ctx context.Context, e deviceprovisioning.RouteDiagnosticActivationEvidence, at time.Time) (contract.LiveBinding, error) {
	return fn(ctx, e, at)
}
func fixtureEvidence(at time.Time) deviceprovisioning.RouteDiagnosticActivationEvidence {
	b := supportstatus.ReconnectBinding{TargetDevice: "synthetic-route-device-0001", KeyThumbprint: identity.Hash([]byte("synthetic holder")), AuthorizationBinding: identity.Hash([]byte("synthetic grant")), SecurityEpoch: 4, RevocationFloor: 2, UntilMs: at.Add(20 * time.Second).UnixMilli()}
	return deviceprovisioning.RouteDiagnosticActivationEvidence{Command: contract.Command{SchemaVersion: 1, Action: contract.Action, CommandID: identity.Hash([]byte("synthetic command")), TargetDevice: b.TargetDevice, KeyThumbprint: b.KeyThumbprint, AuthorizationBinding: b.AuthorizationBinding, SecurityEpoch: b.SecurityEpoch, RevocationFloor: b.RevocationFloor,
		RequestedAtMs: at.Add(-time.Second).UnixMilli(), ExpiresAtMs: at.Add(59 * time.Second).UnixMilli(), RouteRef: contract.RouteReference{PolicyRevision: 3, ContentHash: strings.Repeat("a", 64), OutboundTag: "fixture", ProfileID: "synthetic", ProfileRevision: 1}},
		Authority: b, EnvelopeHash: identity.Hash([]byte("synthetic envelope")), Generation: 1, ActivatedAtMs: at.Add(-time.Second).UnixMilli(), OfflineUntilMs: at.Add(30 * time.Second).UnixMilli(), CheckCount: 1}
}
func fixtureVerifier(_ context.Context, e deviceprovisioning.RouteDiagnosticActivationEvidence, _ time.Time) (contract.LiveBinding, error) {
	return contract.LiveBinding{ReconnectBinding: e.Authority, RouteRef: e.Command.RouteRef, CheckCount: e.CheckCount}, nil
}

func TestRouteActivationServiceRequiresClosedOwnerConfigAndPrivateLiteral(t *testing.T) {
	// Synthetic allocation representatives, not observed deployment addresses.
	for _, address := range []string{"127.0.0.1:18443", netip.AddrFrom4([4]byte{10, 254, 254, 1}).String() + ":443", netip.AddrFrom4([4]byte{192, 168, 254, 1}).String() + ":443", netip.AddrFrom4([4]byte{172, 16, 254, 1}).String() + ":443", "[::1]:443", "[fd12:3456::2]:443"} {
		if !privateListen(address) {
			t.Fatal("allowed private literal rejected")
		}
	}
	for _, address := range []string{"0.0.0.0:443", "[::]:443", ":443", "localhost:443", "198.51.100.8:443", netip.AddrFrom4([4]byte{169, 254, 254, 1}).String() + ":443", "[fe80::1%eth0]:443", "[::ffff:127.0.0.1]:443", "127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:0443", "[2001:db8::1]:443"} {
		if privateListen(address) {
			t.Fatal("unsafe literal accepted")
		}
	}
	for _, mode := range []string{"valid", "unknown", "duplicate", "schema", "relative", "same-file", "wildcard", "too-large"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			switch mode {
			case "schema":
				f.config.SchemaVersion = 2
			case "relative":
				f.config.EpochFile = "epoch"
			case "same-file":
				f.config.TLSKeyFile = f.config.EnrollmentKeyFile
			case "wildcard":
				f.config.Listen = "0.0.0.0:443"
			}
			f.save(t)
			raw, err := os.ReadFile(f.path)
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "unknown":
				raw = append(raw[:len(raw)-1], []byte(`,"fixtureHTTP":true}`)...)
			case "duplicate":
				raw = append(raw[:len(raw)-1], []byte(`,"schemaVersion":1}`)...)
			case "too-large":
				raw = bytes.Repeat([]byte{' '}, 16385)
			}
			if err = os.WriteFile(f.path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			p, err := f.load(t)
			if p != nil {
				defer p.clear()
			}
			if (mode == "valid") != (err == nil) {
				t.Fatal("closed config disposition", err)
			}
		})
	}
}

func TestRouteActivationServiceRejectsSecretFileAndMaterialSubstitution(t *testing.T) {
	for _, mode := range []string{"config-permissions", "key-permissions", "symlink", "oversize-key", "unpadded-key", "decoded-33", "bad-key", "wrong-pem", "extra-key", "ca-prefix", "empty-roots", "private-root", "tls-policy-key", "expired-cert", "dsn-owner", "dsn-empty-password", "dsn-role-override", "dsn-implicit-tls", "epoch-missing"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			path := f.config.EnrollmentKeyFile
			raw := []byte("invalid")
			switch mode {
			case "config-permissions":
				if err := os.Chmod(f.path, 0644); err != nil {
					t.Fatal(err)
				}
			case "key-permissions":
				if err := os.Chmod(path, 0644); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				f.config.EnrollmentKeyFile = filepath.Join(filepath.Dir(f.path), "key-link")
				if err := os.Symlink(path, f.config.EnrollmentKeyFile); err != nil {
					t.Fatal(err)
				}
				f.save(t)
			case "oversize-key":
				raw = bytes.Repeat([]byte{'x'}, 129)
			case "unpadded-key":
				raw = []byte(base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)))
			case "decoded-33":
				raw = []byte(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 33)))
			case "wrong-pem":
				path = f.config.TLSKeyFile
			case "extra-key":
				path = f.config.TLSKeyFile
				one, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				raw = append(one, one...)
			case "ca-prefix":
				path = f.config.TLSCAFile
				one, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				raw = append([]byte("unexpected\n"), one...)
			case "empty-roots":
				f.config.PolicyRoots = nil
				f.save(t)
			case "private-root":
				f.config.PolicyRoots = map[string]string{"wrong": base64.StdEncoding.EncodeToString([]byte("synthetic private material"))}
				f.save(t)
			case "tls-policy-key":
				one, err := os.ReadFile(f.config.TLSCertificateFile)
				if err != nil {
					t.Fatal(err)
				}
				block, _ := pem.Decode(one)
				certificate, err := x509.ParseCertificate(block.Bytes)
				if err != nil {
					t.Fatal(err)
				}
				f.config.PolicyRoots = map[string]string{"wrong": base64.StdEncoding.EncodeToString(certificate.RawSubjectPublicKeyInfo)}
				f.save(t)
			case "expired-cert":
				f.at = f.at.Add(2 * time.Hour)
			case "dsn-owner":
				path = f.config.DatabaseFile
				raw = fixtureDSN("owner", true, "sslmode=disable")
			case "dsn-empty-password":
				path = f.config.DatabaseFile
				raw = fixtureDSN("syn443_identity_api", false, "sslmode=disable")
			case "dsn-role-override":
				path = f.config.DatabaseFile
				raw = fixtureDSN("syn443_identity_api", true, "sslmode=disable&user=owner")
			case "dsn-implicit-tls":
				path = f.config.DatabaseFile
				raw = fixtureDSN("syn443_identity_api", true, "")
			case "epoch-missing":
				if err := os.Remove(f.config.EpochFile); err != nil {
					t.Fatal(err)
				}
			}
			switch mode {
			case "config-permissions", "key-permissions", "symlink", "empty-roots", "private-root", "tls-policy-key", "expired-cert", "epoch-missing":
			default:
				if err := os.WriteFile(path, raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			p, err := f.load(t)
			if p != nil {
				p.clear()
			}
			if err == nil {
				t.Fatal("unsafe secret/configuration accepted")
			}
		})
	}
}

func TestRouteActivationServiceOwnsBuffersAndRequiresDistinctExactPins(t *testing.T) {
	for _, mode := range []string{"same-client", "server-client", "zero", "uppercase", "short", "invalid"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			switch mode {
			case "same-client":
				f.config.PolicyClientSPKI = f.config.ConfigClientSPKI
			case "server-client":
				f.config.ConfigClientSPKI = hex.EncodeToString(f.serverPin[:])
			case "zero":
				f.config.ConfigClientSPKI = strings.Repeat("0", 64)
			case "uppercase":
				f.config.ConfigClientSPKI = strings.ToUpper(f.config.ConfigClientSPKI)
			case "short":
				f.config.ConfigClientSPKI = "01"
			case "invalid":
				f.config.ConfigClientSPKI = strings.Repeat("z", 64)
			}
			f.save(t)
			p, err := f.load(t)
			if p != nil {
				p.clear()
			}
			if err == nil {
				t.Fatal("ambiguous pin accepted")
			}
		})
	}
	f := newFixture(t)
	var buffers [][]byte
	read := func(path string, max int64) ([]byte, error) {
		raw, err := enrollment.PrivateFile(path, max)
		buffers = append(buffers, raw)
		return raw, err
	}
	p, err := load(t.Context(), f.path, read, f.at)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.key) != 32 || p.roots["synthetic-policy"] == nil {
		t.Fatal("material not prepared")
	}
	p.clear()
	for _, raw := range buffers {
		if !bytes.Equal(raw, make([]byte, len(raw))) {
			t.Fatal("owned raw file buffer retained")
		}
	}
	for _, value := range []any{f.config, p} {
		if text := fmt.Sprintf("%v %#v", value, value); strings.Contains(text, f.path) || strings.Contains(text, f.config.ConfigClientSPKI) || !strings.Contains(text, "redacted") {
			t.Fatal("configuration formatting disclosed input")
		}
	}
}

func TestRouteActivationServiceClockAndEpochRemainIndependent(t *testing.T) {
	at := time.Now()
	clock := ownedClock(func() time.Time { return at })
	if _, err := clock(t.Context()); err != nil {
		t.Fatal(err)
	}
	at = at.Add(-time.Second)
	if _, err := clock(t.Context()); err == nil {
		t.Fatal("backward owned clock accepted")
	}
	at = time.UnixMilli(contract.MaxInteger)
	if _, err := clock(t.Context()); err == nil {
		t.Fatal("unsafe wall clock accepted")
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := ownedClock(time.Now)(canceled); err == nil {
		t.Fatal("canceled clock accepted")
	}
	f := newFixture(t)
	p, err := f.load(t)
	if err != nil {
		t.Fatal(err)
	}
	defer p.clear()
	if value, err := p.head(t.Context()); err != nil || value != 4 {
		t.Fatal("initial independently owned head", err)
	}
	if err := os.WriteFile(f.config.EpochFile, []byte("5\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if value, err := p.head(t.Context()); err != nil || value != 5 {
		t.Fatal("head was cached from startup", err)
	}
	if err := os.WriteFile(f.config.EpochFile, []byte("05\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = p.head(t.Context()); err == nil {
		t.Fatal("noncanonical epoch accepted")
	}
}

func TestRouteActivationServicePreflightsBeforeOpeningAnyListener(t *testing.T) {
	for _, mode := range []string{"failed", "missing-verifier", "missing-close", "canceled", "bind-failed"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var closed atomic.Int32
			open := func(ctx context.Context, p *prepared, clock enrollment.RouteDiagnosticActivationClock) (runtime, error) {
				if len(p.key) != 32 || len(p.dsn) == 0 || p.head == nil || clock == nil {
					t.Fatal("missing bounded startup dependency")
				}
				value := runtime{verifier: verifyFunc(fixtureVerifier), close: func() error { closed.Add(1); return nil }}
				switch mode {
				case "failed":
					return value, errors.New("must not be logged")
				case "missing-verifier":
					value.verifier = nil
				case "missing-close":
					value.close = nil
				case "canceled":
					cancel()
				}
				return value, nil
			}
			listen := func(context.Context, string, string) (net.Listener, error) {
				if mode == "bind-failed" {
					return nil, errors.New("synthetic bind detail must remain private")
				}
				t.Fatal("listener opened before accepted preflight")
				return nil, errUnavailable
			}
			if err := run(ctx, f.path, enrollment.PrivateFile, time.Now, open, listen); !errors.Is(err, errUnavailable) {
				t.Fatal("unsafe startup succeeded", err)
			}
			if mode != "missing-close" && closed.Load() != 1 {
				t.Fatal("opened resource not closed exactly once")
			}
		})
	}
}

func startService(t *testing.T, f *fixture, verifier verifyFunc) (string, context.CancelFunc, <-chan error, *atomic.Int32) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.config.Listen = listener.Addr().String()
	f.save(t)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	stopped := make(chan struct{})
	bound := make(chan struct{})
	closed := &atomic.Int32{}
	open := func(context.Context, *prepared, enrollment.RouteDiagnosticActivationClock) (runtime, error) {
		return runtime{verifier: verifier, close: func() error { closed.Add(1); return nil }}, nil
	}
	listen := func(ctx context.Context, network, address string) (net.Listener, error) {
		if ctx.Err() != nil || network != "tcp" || address != f.config.Listen {
			return nil, errUnavailable
		}
		close(bound)
		return listener, nil
	}
	go func() { done <- run(ctx, f.path, enrollment.PrivateFile, time.Now, open, listen); close(stopped) }()
	select {
	case <-bound:
	case err := <-done:
		cancel()
		listener.Close()
		t.Fatal("service failed before private bind", err)
	case <-time.After(3 * time.Second):
		cancel()
		listener.Close()
		t.Fatal("private bind timed out")
	}
	t.Cleanup(func() {
		cancel()
		listener.Close()
		select {
		case <-stopped:
		case <-time.After(5 * time.Second):
			t.Error("owned fixture service survived cleanup")
		}
	})
	return "https://" + f.config.Listen, cancel, done, closed
}
func awaitStopped(t *testing.T, done <-chan error, closed *atomic.Int32) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil || closed.Load() != 1 {
			t.Fatal("service did not close cleanly", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("owned service did not stop")
	}
}

func TestRouteActivationServiceServesOnlyPinnedPrivateTLS(t *testing.T) {
	f := newFixture(t)
	var calls atomic.Int32
	origin, cancel, done, closed := startService(t, f, func(ctx context.Context, e deviceprovisioning.RouteDiagnosticActivationEvidence, at time.Time) (contract.LiveBinding, error) {
		calls.Add(1)
		return fixtureVerifier(ctx, e, at)
	})
	defer func() { cancel(); awaitStopped(t, done, closed) }()
	evidence := fixtureEvidence(time.Now())
	for _, certificate := range []tls.Certificate{f.configCert, f.policyCert} {
		client, err := deviceprovisioning.NewRouteDiagnosticActivationClient(origin, f.roots, certificate, f.serverPin)
		if err != nil {
			t.Fatal(err)
		}
		got, err := client.VerifyRouteDiagnosticActivation(t.Context(), evidence, time.Now())
		if err != nil || got.RouteRef != evidence.Command.RouteRef || got.UntilMs != evidence.Authority.UntilMs {
			t.Fatal("exact pinned client unavailable", err)
		}
	}
	foreign, err := deviceprovisioning.NewRouteDiagnosticActivationClient(origin, f.roots, f.foreignCert, f.serverPin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = foreign.VerifyRouteDiagnosticActivation(t.Context(), evidence, time.Now()); err == nil {
		t.Fatal("unpinned client reached verifier")
	}
	noCertificate := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: f.roots}, Proxy: nil}
	defer noCertificate.CloseIdleConnections()
	if reply, err := (&http.Client{Transport: noCertificate, Timeout: 2 * time.Second}).Get(origin + "/internal/assigned-route-activation/v1"); err == nil {
		reply.Body.Close()
		t.Fatal("client certificate was optional")
	}
	plaintext := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 2 * time.Second}
	defer plaintext.CloseIdleConnections()
	if reply, err := plaintext.Get(strings.Replace(origin, "https://", "http://", 1) + "/internal/assigned-route-activation/v1"); err == nil {
		reply.Body.Close()
		if reply.StatusCode != http.StatusBadRequest {
			t.Fatal("plaintext was not rejected at TLS boundary")
		}
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: f.roots, Certificates: []tls.Certificate{f.configCert}}, Proxy: nil}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
	for _, path := range []string{"/readyz", "/v1/device/support-route-diagnostic/offer", "/internal/assigned-route-activation/v1?inspect=true"} {
		reply, err := client.Get(origin + path)
		if err != nil {
			t.Fatal(err)
		}
		reply.Body.Close()
		if reply.StatusCode != http.StatusNotFound {
			t.Fatal("unexpected public/alternate route")
		}
	}
	if calls.Load() != 2 {
		t.Fatal("unexpected verifier call")
	}
}

func TestRouteActivationServiceCancellationStopsInFlightWork(t *testing.T) {
	f := newFixture(t)
	entered := make(chan struct{})
	exited := make(chan struct{})
	origin, cancel, done, closed := startService(t, f, func(ctx context.Context, _ deviceprovisioning.RouteDiagnosticActivationEvidence, _ time.Time) (contract.LiveBinding, error) {
		close(entered)
		<-ctx.Done()
		close(exited)
		return contract.LiveBinding{}, ctx.Err()
	})
	client, err := deviceprovisioning.NewRouteDiagnosticActivationClient(origin, f.roots, f.configCert, f.serverPin)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	completed := make(chan error, 1)
	go func() {
		_, err := client.VerifyRouteDiagnosticActivation(t.Context(), fixtureEvidence(time.Now()), time.Now())
		completed <- err
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("request did not enter verifier")
	}
	cancel()
	awaitStopped(t, done, closed)
	select {
	case <-exited:
	case <-time.After(time.Second):
		t.Fatal("canceled verifier survived shutdown")
	}
	select {
	case err := <-completed:
		if err == nil {
			t.Fatal("canceled request returned success")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("owned client did not finish")
	}
}

func TestRouteActivationServiceDefaultsOffAndOutputsOnlyClosedErrors(t *testing.T) {
	if err := run(nil, "", nil, nil, nil, nil); err != nil {
		t.Fatal("omitted opt-in touched dependencies")
	}
	var out bytes.Buffer
	if code := command(t.Context(), nil, func(name string) string {
		if name != configEnvironment && name != baselineConfigEnvironment {
			t.Fatal("unexpected environment dependency")
		}
		return ""
	}, &out); code != 0 || out.Len() != 0 {
		t.Fatal("disabled process side effect")
	}
	for _, args := range [][]string{{"--fixture-http"}, {"--database", "sensitive-value"}} {
		out.Reset()
		if code := command(t.Context(), args, func(string) string { t.Fatal("arguments reached configuration"); return "" }, &out); code != 2 || out.String() != "route_activation_unavailable\n" {
			t.Fatal("argument error leaked or enabled")
		}
	}
	out.Reset()
	if code := command(t.Context(), nil, func(string) string { return filepath.Join(t.TempDir(), "private-missing-config") }, &out); code != 1 || out.String() != "route_activation_unavailable\n" {
		t.Fatal("startup error exposed details")
	}
}
