package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

type baselineFixture struct {
	owner  *fixture
	config baselineConfiguration
	path   string
}

func newBaselineFixture(t *testing.T) *baselineFixture {
	t.Helper()
	f := newFixture(t)
	c := f.config
	b := &baselineFixture{owner: f, path: filepath.Join(filepath.Dir(f.path), "baseline-configuration"),
		config: baselineConfiguration{SchemaVersion: 1, Purpose: baselinePurpose, Listen: c.Listen,
			DatabaseFile: c.DatabaseFile, EnrollmentKeyFile: c.EnrollmentKeyFile, EpochFile: c.EpochFile,
			PolicyRoots: c.PolicyRoots, TLSCAFile: c.TLSCAFile, TLSCertificateFile: c.TLSCertificateFile,
			TLSKeyFile: c.TLSKeyFile, ConfigClientSPKI: c.ConfigClientSPKI}}
	b.save(t)
	return b
}
func (b *baselineFixture) save(t *testing.T) {
	t.Helper()
	raw, err := json.Marshal(b.config)
	if err != nil || os.WriteFile(b.path, raw, 0600) != nil {
		t.Fatal("synthetic baseline configuration")
	}
}

type baselineVerifyFunc func(context.Context, enrollment.LocalTrialBaselineEvidence, time.Time) (enrollment.LocalTrialBaselineResult, error)

func (f baselineVerifyFunc) VerifyLocalTrialBaseline(ctx context.Context, e enrollment.LocalTrialBaselineEvidence, at time.Time) (enrollment.LocalTrialBaselineResult, error) {
	return f(ctx, e, at)
}
func baselineEvidence(at time.Time) enrollment.LocalTrialBaselineEvidence {
	jkt, grant := identity.Hash([]byte("synthetic baseline holder")), identity.Hash([]byte("synthetic baseline grant"))
	return enrollment.LocalTrialBaselineEvidence{Device: "synthetic-baseline-device-0001", KeyThumbprint: jkt, GrantHash: grant,
		AuthorizationBinding: identity.Hash([]byte(jkt + "\x00" + grant)), EnvelopeHash: identity.Hash([]byte("synthetic baseline envelope")),
		ContentHash: strings.Repeat("a", 64), Revision: 3, Generation: 1, SecurityEpoch: 4, RevocationFloor: 2,
		NotBeforeMs: at.Add(-time.Second).UnixMilli(), OfflineUntilMs: at.Add(time.Minute).UnixMilli(),
		AuthorityUntilMs: at.Add(40 * time.Second).UnixMilli(), RestoreUntilMs: at.Add(20 * time.Second).UnixMilli()}
}
func baselineReply(_ context.Context, e enrollment.LocalTrialBaselineEvidence, _ time.Time) (enrollment.LocalTrialBaselineResult, error) {
	return enrollment.LocalTrialBaselineResult{UntilMs: e.AuthorityUntilMs, PublicationCiphertextHash: identity.Hash([]byte("synthetic baseline publication"))}, nil
}

func TestLocalTrialBaselineStartupRequiresClosedPurposeAndOneIndependentPin(t *testing.T) {
	for _, mode := range []string{"valid", "legacy", "missing-purpose", "foreign-purpose", "policy-peer", "control-peer", "null-purpose", "duplicate-purpose", "unknown", "schema", "zero-pin", "server-pin", "policy-root-pin", "shared-path", "wildcard"} {
		t.Run(mode, func(t *testing.T) {
			b := newBaselineFixture(t)
			switch mode {
			case "missing-purpose":
				b.config.Purpose = ""
			case "foreign-purpose":
				b.config.Purpose = "syn443/assigned-route-activation/v1"
			case "schema":
				b.config.SchemaVersion = 2
			case "zero-pin":
				b.config.ConfigClientSPKI = strings.Repeat("0", 64)
			case "server-pin":
				b.config.ConfigClientSPKI = hex.EncodeToString(b.owner.serverPin[:])
			case "policy-root-pin":
				spki, _ := base64.StdEncoding.DecodeString(b.config.PolicyRoots["synthetic-policy"])
				pin := sha256.Sum256(spki)
				b.config.ConfigClientSPKI = hex.EncodeToString(pin[:])
			case "shared-path":
				b.config.EpochFile = b.config.DatabaseFile
			case "wildcard":
				b.config.Listen = "0.0.0.0:18443"
			}
			b.save(t)
			raw, err := os.ReadFile(b.path)
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "legacy":
				raw, err = os.ReadFile(b.owner.path)
			case "policy-peer":
				raw = append([]byte(`{"policyClientSpkiSha256":"`+b.owner.config.PolicyClientSPKI+`",`), raw[1:]...)
			case "control-peer":
				raw = append([]byte(`{"controlClientSpkiSha256":"`+b.owner.config.PolicyClientSPKI+`",`), raw[1:]...)
			case "null-purpose":
				raw = bytes.Replace(raw, []byte(`"purpose":"`+baselinePurpose+`"`), []byte(`"purpose":null`), 1)
			case "duplicate-purpose":
				raw = append([]byte(`{"purpose":"`+baselinePurpose+`",`), raw[1:]...)
			case "unknown":
				raw = append([]byte(`{"execute":true,`), raw[1:]...)
			}
			if err != nil || os.WriteFile(b.path, raw, 0600) != nil {
				t.Fatal("synthetic config mutation")
			}
			p, err := loadBaseline(t.Context(), b.path, enrollment.PrivateFile, b.owner.at)
			if p != nil {
				defer p.clear()
			}
			if mode == "valid" {
				if err != nil || p.pins[0] == ([sha256.Size]byte{}) || p.pins[1] != ([sha256.Size]byte{}) || p.controlPin != ([sha256.Size]byte{}) {
					t.Fatal("dedicated CONFIG peer unavailable", err)
				}
				if _, err := load(t.Context(), b.path, enrollment.PrivateFile, b.owner.at); err == nil {
					t.Fatal("baseline configuration entered route service")
				}
			} else if err == nil || p != nil {
				t.Fatal("foreign purpose or material accepted")
			}
		})
	}
}

func TestLocalTrialBaselineStartupDefaultsOffAndRejectsBothOptIns(t *testing.T) {
	if err := runBaseline(nil, "", nil, nil, nil, nil); err != nil {
		t.Fatal("disabled baseline touched dependencies")
	}
	for _, mode := range []string{"off", "both", "same-path", "baseline-missing", "route-missing"} {
		t.Run(mode, func(t *testing.T) {
			var out bytes.Buffer
			seen := map[string]int{}
			getenv := func(name string) string {
				if name != configEnvironment && name != baselineConfigEnvironment {
					t.Fatal("new environment dependency")
				}
				seen[name]++
				if mode == "off" || mode == "baseline-missing" && name == configEnvironment || mode == "route-missing" && name == baselineConfigEnvironment {
					return ""
				}
				if mode == "same-path" {
					return "not-an-absolute-path"
				}
				return "invalid-owner-path-" + name
			}
			path, baseline, selectionErr := selectStartupConfiguration(getenv)
			if mode == "both" || mode == "same-path" {
				if selectionErr == nil || path != "" || baseline {
					t.Fatal("ambiguous selection produced an executable path")
				}
			} else if selectionErr != nil || baseline != (mode == "baseline-missing") || (path == "") != (mode == "off") {
				t.Fatal("single-purpose selection changed")
			}
			seen = map[string]int{}
			code := command(t.Context(), nil, getenv, &out)
			if len(seen) != 2 || seen[configEnvironment] != 1 || seen[baselineConfigEnvironment] != 1 {
				t.Fatal("ambiguous environment selection")
			}
			if mode == "off" {
				if code != 0 || out.Len() != 0 {
					t.Fatal("default activated service")
				}
			} else if code != 1 || out.String() != "route_activation_unavailable\n" {
				t.Fatal("closed startup denial changed")
			}
		})
	}
	if _, err := openBaselineRuntime(nil, nil, nil); err == nil {
		t.Fatal("absent owner opened runtime")
	}
}

func TestLocalTrialBaselineStartupSharesPrivateFilesAndClearsOwnedBuffers(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprint(fail), func(t *testing.T) {
			b := newBaselineFixture(t)
			if fail && os.WriteFile(b.config.EpochFile, []byte("04\n"), 0600) != nil {
				t.Fatal("invalid synthetic epoch")
			}
			buffers := map[string][]byte{}
			read := func(path string, limit int64) ([]byte, error) {
				raw, err := enrollment.PrivateFile(path, limit)
				buffers[path] = raw
				return raw, err
			}
			p, err := loadBaseline(t.Context(), b.path, read, b.owner.at)
			if fail {
				if err == nil || p != nil {
					t.Fatal("invalid owner head admitted")
				}
			} else {
				if err != nil || len(p.key) != 32 || len(p.dsn) == 0 {
					t.Fatal("private material unavailable", err)
				}
				key := p.key
				p.clear()
				if !bytes.Equal(key, make([]byte, len(key))) || p.key != nil || p.dsn != nil {
					t.Fatal("owned store material retained")
				}
			}
			for _, raw := range buffers {
				if !bytes.Equal(raw, make([]byte, len(raw))) {
					t.Fatal("read buffer not cleared")
				}
			}
		})
	}
	b := newBaselineFixture(t)
	if os.Chmod(b.path, 0644) != nil {
		t.Fatal("fixture mode")
	}
	if p, err := loadBaseline(t.Context(), b.path, enrollment.PrivateFile, b.owner.at); err == nil || p != nil {
		t.Fatal("public owner file admitted")
	}
	if strings.Contains(fmt.Sprintf("%#v", b.config), b.path) || !strings.Contains(fmt.Sprintf("%#v", b.config), "[redacted]") {
		t.Fatal("configuration formatting exposed owner inputs")
	}
}

func TestLocalTrialBaselineStartupPreflightsAndRejectsLateOpen(t *testing.T) {
	for _, mode := range []string{"failed", "missing-verifier", "missing-close", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			b := newBaselineFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var closed atomic.Int32
			var key, dsn []byte
			open := func(c context.Context, p *prepared, clock enrollment.RouteDiagnosticActivationClock) (baselineRuntime, error) {
				deadline, ok := c.Deadline()
				if !ok || time.Until(deadline) > 5*time.Second || clock == nil {
					t.Fatal("unbounded owner preflight")
				}
				key, dsn = p.key, p.dsn
				value := baselineRuntime{verifier: baselineVerifyFunc(baselineReply), close: func() error { closed.Add(1); return nil }}
				switch mode {
				case "failed":
					return value, errors.New("private owner failure")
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
				t.Fatal("unaccepted runtime reached listener")
				return nil, errUnavailable
			}
			if err := runBaseline(ctx, b.path, enrollment.PrivateFile, time.Now, open, listen); !errors.Is(err, errUnavailable) {
				t.Fatal("unsafe baseline startup", err)
			}
			if mode != "missing-close" && closed.Load() != 1 {
				t.Fatal("late runtime not closed exactly once")
			}
			if !bytes.Equal(key, make([]byte, len(key))) || !bytes.Equal(dsn, make([]byte, len(dsn))) {
				t.Fatal("preflight retained owned material")
			}
		})
	}
}

func TestLocalTrialBaselineStartupClosesLateAndForeignListeners(t *testing.T) {
	for _, mode := range []string{"canceled", "error-with-listener", "foreign-address", "nil-listener"} {
		t.Run(mode, func(t *testing.T) {
			b := newBaselineFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			if mode != "foreign-address" {
				b.config.Listen = listener.Addr().String()
				b.save(t)
			}
			var closed atomic.Int32
			open := func(context.Context, *prepared, enrollment.RouteDiagnosticActivationClock) (baselineRuntime, error) {
				return baselineRuntime{verifier: baselineVerifyFunc(baselineReply), close: func() error { closed.Add(1); return nil }}, nil
			}
			listen := func(c context.Context, network, address string) (net.Listener, error) {
				deadline, ok := c.Deadline()
				if !ok || time.Until(deadline) > 2*time.Second || network != "tcp" || address != b.config.Listen {
					t.Fatal("unbounded private bind")
				}
				switch mode {
				case "canceled":
					cancel()
				case "error-with-listener":
					return listener, errors.New("private bind failure")
				case "nil-listener":
					return nil, nil
				}
				return listener, nil
			}
			if err := runBaseline(ctx, b.path, enrollment.PrivateFile, time.Now, open, listen); !errors.Is(err, errUnavailable) || closed.Load() != 1 {
				t.Fatal("unsafe listener retained runtime", err)
			}
			if mode != "nil-listener" {
				if err := listener.(*net.TCPListener).SetDeadline(time.Now()); err == nil {
					t.Fatal("rejected owned listener remains open")
				}
			}
		})
	}
}

func startBaselineService(t *testing.T, b *baselineFixture, verifier baselineVerifyFunc) (string, context.CancelFunc, <-chan error, *atomic.Int32) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b.config.Listen = listener.Addr().String()
	b.save(t)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	stopped := make(chan struct{})
	bound := make(chan struct{})
	closed := &atomic.Int32{}
	open := func(context.Context, *prepared, enrollment.RouteDiagnosticActivationClock) (baselineRuntime, error) {
		return baselineRuntime{verifier: verifier, close: func() error { closed.Add(1); return nil }}, nil
	}
	listen := func(c context.Context, network, address string) (net.Listener, error) {
		if c.Err() != nil || network != "tcp" || address != b.config.Listen {
			return nil, errUnavailable
		}
		close(bound)
		return listener, nil
	}
	go func() {
		done <- runBaseline(ctx, b.path, enrollment.PrivateFile, time.Now, open, listen)
		close(stopped)
	}()
	select {
	case <-bound:
	case err := <-done:
		cancel()
		listener.Close()
		t.Fatal("baseline failed before bind", err)
	case <-time.After(3 * time.Second):
		cancel()
		listener.Close()
		t.Fatal("baseline bind timeout")
	}
	t.Cleanup(func() {
		cancel()
		listener.Close()
		select {
		case <-stopped:
		case <-time.After(5 * time.Second):
			t.Error("owned baseline survived cleanup")
		}
	})
	return "https://" + b.config.Listen, cancel, done, closed
}

func TestLocalTrialBaselineStartupServesOnlyPinnedConfigAndDedicatedPurpose(t *testing.T) {
	b := newBaselineFixture(t)
	var calls atomic.Int32
	origin, cancel, done, closed := startBaselineService(t, b, func(ctx context.Context, e enrollment.LocalTrialBaselineEvidence, at time.Time) (enrollment.LocalTrialBaselineResult, error) {
		calls.Add(1)
		return baselineReply(ctx, e, at)
	})
	defer func() { cancel(); awaitStopped(t, done, closed) }()
	e := baselineEvidence(time.Now())
	for _, certificate := range []tls.Certificate{b.owner.configCert, b.owner.policyCert, b.owner.foreignCert} {
		client, err := deviceprovisioning.NewLocalTrialBaselineClient(origin, b.owner.roots, certificate, b.owner.serverPin)
		if err != nil {
			t.Fatal(err)
		}
		got, err := client.VerifyLocalTrialBaseline(t.Context(), e, time.Now())
		if bytes.Equal(certificate.Certificate[0], b.owner.configCert.Certificate[0]) {
			if err != nil || got.UntilMs != e.AuthorityUntilMs {
				t.Fatal("pinned CONFIG baseline unavailable", err)
			}
		} else if err == nil {
			t.Fatal("another valid PKI identity became CONFIG")
		}
	}
	route, err := deviceprovisioning.NewRouteDiagnosticActivationClient(origin, b.owner.roots, b.owner.configCert, b.owner.serverPin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := route.VerifyRouteDiagnosticActivation(t.Context(), fixtureEvidence(time.Now()), time.Now()); err == nil {
		t.Fatal("baseline invocation also served route purpose")
	}
	transport := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: b.owner.roots, Certificates: []tls.Certificate{b.owner.configCert}}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
	for _, path := range []string{"/readyz", "/internal/local-trial-baseline/v1?extra=true", "/v1/control/action"} {
		response, err := client.Post(origin+path, "application/json", strings.NewReader(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusNotFound {
			t.Fatal("alternate path exposed")
		}
	}
	if calls.Load() != 1 {
		t.Fatal("wrong-purpose or foreign peer reached baseline verifier")
	}
}

func TestLocalTrialBaselineStartupCancellationDrainsOnlyOwnedRequests(t *testing.T) {
	b := newBaselineFixture(t)
	entered, exited := make(chan struct{}), make(chan struct{})
	origin, cancel, done, closed := startBaselineService(t, b, func(ctx context.Context, _ enrollment.LocalTrialBaselineEvidence, _ time.Time) (enrollment.LocalTrialBaselineResult, error) {
		close(entered)
		<-ctx.Done()
		close(exited)
		return enrollment.LocalTrialBaselineResult{}, ctx.Err()
	})
	client, err := deviceprovisioning.NewLocalTrialBaselineClient(origin, b.owner.roots, b.owner.configCert, b.owner.serverPin)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	completed := make(chan error, 1)
	go func() {
		_, err := client.VerifyLocalTrialBaseline(t.Context(), baselineEvidence(time.Now()), time.Now())
		completed <- err
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("baseline did not enter owner")
	}
	cancel()
	awaitStopped(t, done, closed)
	select {
	case <-exited:
	case <-time.After(time.Second):
		t.Fatal("baseline request survived shutdown")
	}
	select {
	case err := <-completed:
		if err == nil {
			t.Fatal("canceled baseline returned success")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("baseline client survived shutdown")
	}
}

func TestLocalTrialBaselineStartupClockCannotOutliveOwnCertificate(t *testing.T) {
	for _, mode := range []string{"expired", "rollback"} {
		t.Run(mode, func(t *testing.T) {
			b := newBaselineFixture(t)
			at := b.owner.at
			open := func(ctx context.Context, p *prepared, clock enrollment.RouteDiagnosticActivationClock) (baselineRuntime, error) {
				if _, err := clock(ctx); err != nil {
					t.Fatal("fresh clock unavailable")
				}
				if mode == "expired" {
					at = p.certificate.Leaf.NotAfter
				} else {
					at = at.Add(-time.Millisecond)
				}
				if _, err := clock(ctx); err == nil {
					t.Fatal("stale process clock authorized baseline")
				}
				return baselineRuntime{}, errUnavailable
			}
			listen := func(context.Context, string, string) (net.Listener, error) {
				t.Fatal("clock failure reached bind")
				return nil, errUnavailable
			}
			if err := runBaseline(t.Context(), b.path, enrollment.PrivateFile, func() time.Time { return at }, open, listen); !errors.Is(err, errUnavailable) {
				t.Fatal("clock failure hidden", err)
			}
		})
	}
}
