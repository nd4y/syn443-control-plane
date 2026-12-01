package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
)

type routeActivationInspectFunc func(context.Context, RouteDiagnosticActivationInspectionEvidence, time.Time) (contract.LiveBinding, error)

func (f routeActivationInspectFunc) InspectRouteDiagnosticActivation(ctx context.Context, e RouteDiagnosticActivationInspectionEvidence, at time.Time) (contract.LiveBinding, error) {
	return f(ctx, e, at)
}

func inspectionEvidence() (RouteDiagnosticActivationInspectionEvidence, time.Time) {
	e, at := fixtureRouteActivationInput()
	return RouteDiagnosticActivationInspectionEvidence{Command: e.Command, Authority: e.Authority, EnvelopeHash: e.EnvelopeHash, Generation: e.Generation, ActivatedAtMs: e.ActivatedAtMs, OfflineUntilMs: e.OfflineUntilMs}, at
}
func startInspectionServer(t *testing.T, pki routeActivationPKI, verifier RouteDiagnosticActivationVerifier, inspector RouteDiagnosticActivationInspector,
	clock func(context.Context) (time.Time, error)) (*http.Server, string) {
	t.Helper()
	policyPin := sha256.Sum256(pki.unrelated.Leaf.RawSubjectPublicKeyInfo)
	controlPin := sha256.Sum256(pki.control.Leaf.RawSubjectPublicKeyInfo)
	server, err := NewRouteDiagnosticActivationPurposeServer(verifier, inspector, clock, pki.roots, pki.server, controlPin, pki.clientPin, policyPin)
	if err != nil {
		t.Fatal("purpose server configuration", err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- server.ServeTLS(listener, "", "") }()
	t.Cleanup(func() {
		if server.Close() != nil || !errors.Is(<-done, http.ErrServerClosed) {
			t.Error("purpose server did not stop")
		}
	})
	return server, "https://" + listener.Addr().String()
}

func TestRouteControlInspectionReturnsOnlyExactMetadata(t *testing.T) {
	pki := newRouteActivationPKI(t)
	e, at := inspectionEvidence()
	// A new 60s request need not shorten the current 180s principal. The
	// response is only projection; CONTROL's SQL still clamps admission TTL.
	e.Authority.UntilMs = at.Add(120 * time.Second).UnixMilli()
	e.OfflineUntilMs = at.Add(180 * time.Second).UnixMilli()
	want := contract.LiveBinding{ReconnectBinding: e.Authority, RouteRef: e.Command.RouteRef, CheckCount: 3}
	var called atomic.Int32
	_, origin := startInspectionServer(t, pki, routeActivationVerifyFunc(func(context.Context, RouteDiagnosticActivationEvidence, time.Time) (contract.LiveBinding, error) {
		t.Error("CONTROL used verification path")
		return contract.LiveBinding{}, enrollment.ErrDenied
	}),
		routeActivationInspectFunc(func(_ context.Context, actual RouteDiagnosticActivationInspectionEvidence, now time.Time) (contract.LiveBinding, error) {
			called.Add(1)
			if actual != e || !now.Equal(at) {
				return contract.LiveBinding{}, enrollment.ErrDenied
			}
			return want, nil
		}),
		func(context.Context) (time.Time, error) { return at, nil })
	client, err := NewRouteDiagnosticActivationInspectionClient(origin, pki.roots, pki.control, pki.serverPin)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	actual, err := client.InspectRouteDiagnosticActivation(t.Context(), e, at)
	if err != nil || actual != want || called.Load() != 1 {
		t.Fatal("exact metadata inspection", err)
	}
	raw, _ := json.Marshal(routeActivationInspectionRequest{routeActivationInspectionPurpose, e})
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, client.endpoint, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	res, err := client.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	got, _ := io.ReadAll(io.LimitReader(res.Body, 129))
	wantRaw, _ := json.Marshal(routeActivationInspectionResponse{want.UntilMs, 3})
	if res.StatusCode != 200 || res.Header.Get("Cache-Control") != "no-store" || !bytes.Equal(got, wantRaw) {
		t.Fatal("reply exposed more than count and cutoff")
	}
}

func TestRouteControlInspectionSeparatesEveryPinnedPeerPurpose(t *testing.T) {
	pki := newRouteActivationPKI(t)
	e, at := inspectionEvidence()
	known, _ := fixtureRouteActivationInput()
	var inspected, verified atomic.Int32
	_, origin := startInspectionServer(t, pki, routeActivationVerifyFunc(func(_ context.Context, in RouteDiagnosticActivationEvidence, _ time.Time) (contract.LiveBinding, error) {
		verified.Add(1)
		return contract.LiveBinding{ReconnectBinding: in.Authority, RouteRef: in.Command.RouteRef, CheckCount: in.CheckCount}, nil
	}),
		routeActivationInspectFunc(func(_ context.Context, in RouteDiagnosticActivationInspectionEvidence, _ time.Time) (contract.LiveBinding, error) {
			inspected.Add(1)
			return contract.LiveBinding{ReconnectBinding: in.Authority, RouteRef: in.Command.RouteRef, CheckCount: 2}, nil
		}), func(context.Context) (time.Time, error) { return at, nil })
	for _, cert := range []tls.Certificate{pki.client, pki.unrelated} {
		legacy, err := NewRouteDiagnosticActivationClient(origin, pki.roots, cert, pki.serverPin)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = legacy.VerifyRouteDiagnosticActivation(t.Context(), known, at); err != nil {
			t.Fatal("existing verification rejected", err)
		}
		wrong, err := NewRouteDiagnosticActivationInspectionClient(origin, pki.roots, cert, pki.serverPin)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = wrong.InspectRouteDiagnosticActivation(t.Context(), e, at); err == nil {
			t.Fatal("verification peer acquired CONTROL purpose")
		}
		wrong.Close()
		legacy.client.CloseIdleConnections()
	}
	legacy, err := NewRouteDiagnosticActivationClient(origin, pki.roots, pki.control, pki.serverPin)
	if err != nil {
		t.Fatal(err)
	}
	defer legacy.client.CloseIdleConnections()
	if _, err = legacy.VerifyRouteDiagnosticActivation(t.Context(), known, at); err == nil {
		t.Fatal("CONTROL acquired known-count verification")
	}
	foreign := newRouteActivationPKI(t)
	for _, cert := range []tls.Certificate{foreign.client, {}} {
		transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pki.roots, Certificates: []tls.Certificate{cert}}}
		httpClient := &http.Client{Transport: transport, Timeout: time.Second}
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, origin+routeActivationInspectionPath, strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		res, err := httpClient.Do(req)
		if res != nil {
			res.Body.Close()
		}
		transport.CloseIdleConnections()
		if err == nil {
			t.Fatal("anonymous or foreign peer completed TLS")
		}
	}
	if inspected.Load() != 0 || verified.Load() != 2 {
		t.Fatal("cross-purpose request reached verifier")
	}
	controlPin := sha256.Sum256(pki.control.Leaf.RawSubjectPublicKeyInfo)
	if _, err = NewRouteDiagnosticActivationPurposeServer(routeActivationVerifyFunc(nil), routeActivationInspectFunc(nil), func(context.Context) (time.Time, error) { return at, nil }, pki.roots, pki.server, controlPin, controlPin); err == nil {
		t.Fatal("overlapping purpose pin accepted")
	}
}

func TestRouteControlInspectionRejectsClosedWireAndExclusiveCutoffs(t *testing.T) {
	pki := newRouteActivationPKI(t)
	e, at := inspectionEvidence()
	var ticks atomic.Int64
	ticks.Store(at.UnixMilli())
	var calls atomic.Int32
	_, origin := startInspectionServer(t, pki, routeActivationVerifyFunc(nil), routeActivationInspectFunc(func(_ context.Context, in RouteDiagnosticActivationInspectionEvidence, _ time.Time) (contract.LiveBinding, error) {
		calls.Add(1)
		return contract.LiveBinding{ReconnectBinding: in.Authority, RouteRef: in.Command.RouteRef, CheckCount: 2}, nil
	}), func(context.Context) (time.Time, error) { return time.UnixMilli(ticks.Load()), nil })
	client, err := NewRouteDiagnosticActivationInspectionClient(origin, pki.roots, pki.control, pki.serverPin)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	raw, _ := json.Marshal(routeActivationInspectionRequest{routeActivationInspectionPurpose, e})
	for _, body := range [][]byte{[]byte("{}"), append(append([]byte{}, raw...), byte(' ')), bytes.Replace(raw, []byte(routeActivationInspectionPurpose), []byte("foreign-purpose"), 1), bytes.Replace(raw, []byte(`"evidence":{`), []byte(`"evidence":{"checkCount":2,`), 1), []byte(strings.Repeat(" ", 4097))} {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, client.endpoint, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		res, err := client.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 400 {
			t.Fatal("noncanonical wire accepted")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("malformed request reached inspection")
	}
	ticks.Store(e.Command.ExpiresAtMs)
	if _, err = client.InspectRouteDiagnosticActivation(t.Context(), e, at); err == nil || calls.Load() != 0 {
		t.Fatal("exclusive command expiry accepted")
	}
	ticks.Store(at.UnixMilli())
	for _, body := range []string{`{"untilMs":1,"checkCount":2}`, `{"untilMs":1800000010000,"checkCount":0}`, `{"untilMs":1800000010000,"checkCount":2,"extra":true}`, `{"checkCount":2,"untilMs":1800000010000}`} {
		fake := &RouteDiagnosticActivationInspectionClient{endpoint: "https://inspection.example.invalid" + routeActivationInspectionPath, client: &http.Client{Transport: inspectionRoundTripper(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}, "Cache-Control": {"no-store"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}}
		if _, err = fake.InspectRouteDiagnosticActivation(t.Context(), e, at); err == nil {
			t.Fatal("invalid metadata response accepted")
		}
	}
}

type inspectionRoundTripper func(*http.Request) (*http.Response, error)

func (f inspectionRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRouteControlRuntimeDefaultsOffAndNarrowsOwnedFiles(t *testing.T) {
	if runtime, err := ReadRouteDiagnosticControlRuntime(nil, ""); err != nil || runtime.Activation != nil || runtime.Epoch != nil || runtime.Retention != 0 {
		t.Fatal("default runtime activated")
	}
	pki := newRouteActivationPKI(t)
	dir := t.TempDir()
	write := func(name string, raw []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(pki.control.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(keyDER)
	epoch := write("epoch", []byte("4\n"))
	ca := write("ca", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pki.rootDER}))
	cert := write("certificate", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pki.control.Certificate[0]}))
	key := write("key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	files, _ := json.Marshal(routeActivationClientFiles{Origin: "https://127.0.0.1:18443", CAFile: ca, CertificateFile: cert, KeyFile: key, ServerPin: base64.RawURLEncoding.EncodeToString(pki.serverPin[:])})
	clientFile := write("client", files)
	for _, mode := range []string{"valid", "schema", "retention-low", "retention-high", "relative", "same-file", "unknown", "duplicate", "null"} {
		t.Run(mode, func(t *testing.T) {
			config := routeDiagnosticControlFiles{1, epoch, clientFile, 900}
			path := filepath.Join(dir, "control")
			switch mode {
			case "schema":
				config.SchemaVersion = 2
			case "retention-low":
				config.RetentionSeconds = 899
			case "retention-high":
				config.RetentionSeconds = 2592001
			case "relative":
				config.EpochFile = "epoch"
			case "same-file":
				config.EpochFile = clientFile
			}
			raw, _ := json.Marshal(config)
			if mode == "unknown" {
				raw = append(raw[:len(raw)-1], []byte(`,"extra":true}`)...)
			}
			if mode == "duplicate" {
				raw = append(raw[:len(raw)-1], []byte(`,"schemaVersion":1}`)...)
			}
			if mode == "null" {
				raw = []byte(`{"schemaVersion":1,"epochFile":null,"activationClientFile":null,"retentionSeconds":900}`)
			}
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			runtime, err := ReadRouteDiagnosticControlRuntime(t.Context(), path)
			if runtime.Activation != nil {
				defer runtime.Activation.Close()
			}
			if mode == "valid" {
				if err != nil || runtime.Epoch == nil || runtime.Retention != 15*time.Minute || !strings.HasSuffix(runtime.Activation.endpoint, routeActivationInspectionPath) {
					t.Fatal("typed runtime unavailable", err)
				}
			} else if err == nil {
				t.Fatal("invalid control config accepted")
			}
		})
	}
}
