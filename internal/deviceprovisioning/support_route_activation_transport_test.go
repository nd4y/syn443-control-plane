package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

type routeActivationVerifyFunc func(context.Context, RouteDiagnosticActivationEvidence, time.Time) (contract.LiveBinding, error)

func (f routeActivationVerifyFunc) VerifyRouteDiagnosticActivation(ctx context.Context,
	e RouteDiagnosticActivationEvidence, at time.Time) (contract.LiveBinding, error) {
	return f(ctx, e, at)
}

type routeActivationPKI struct {
	roots                              *x509.CertPool
	server, client, unrelated, control tls.Certificate
	serverPin, clientPin               routeActivationPin
	rootDER                            []byte
}

func newRouteActivationPKI(t *testing.T) routeActivationPKI {
	t.Helper()
	now := time.Now()
	key := func() *ecdsa.PrivateKey {
		t.Helper()
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal("fixture key could not be created")
		}
		return k
	}
	issue := func(template, issuer *x509.Certificate, subject, signer *ecdsa.PrivateKey) []byte {
		t.Helper()
		out, err := x509.CreateCertificate(rand.Reader, template, issuer, &subject.PublicKey, signer)
		if err != nil {
			t.Fatal("fixture certificate could not be created")
		}
		return out
	}
	caKey := key()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), BasicConstraintsValid: true, IsCA: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
	}
	caDER := issue(ca, ca, caKey, caKey)
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal("fixture root could not be read")
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	leaf := func(serial int64, usage x509.ExtKeyUsage) (tls.Certificate, routeActivationPin) {
		t.Helper()
		leafKey := key()
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
			IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		}
		der := issue(template, ca, leafKey, caKey)
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal("fixture peer certificate could not be read")
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: leafKey, Leaf: cert}, sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	}
	server, serverPin := leaf(2, x509.ExtKeyUsageServerAuth)
	client, clientPin := leaf(3, x509.ExtKeyUsageClientAuth)
	unrelated, _ := leaf(4, x509.ExtKeyUsageClientAuth)
	control, _ := leaf(5, x509.ExtKeyUsageClientAuth)
	return routeActivationPKI{roots: roots, server: server, client: client, unrelated: unrelated, control: control, serverPin: serverPin, clientPin: clientPin, rootDER: caDER}
}

func startRouteActivationServer(t *testing.T, pki routeActivationPKI, verify RouteDiagnosticActivationVerifier,
	clock func(context.Context) (time.Time, error), additionalPins ...routeActivationPin) (*http.Server, string) {
	t.Helper()
	pins := append([]routeActivationPin{pki.clientPin}, additionalPins...)
	server, err := NewRouteDiagnosticActivationServer(verify, clock, pki.roots, pki.server, pins...)
	if err != nil {
		t.Fatal("valid closed server configuration rejected")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal("loopback listener could not be created")
	}
	done := make(chan error, 1)
	go func() { done <- server.ServeTLS(listener, "", "") }()
	t.Cleanup(func() {
		if server.Close() != nil || !errors.Is(<-done, http.ErrServerClosed) {
			t.Error("owned listener did not stop")
		}
	})
	return server, "https://" + listener.Addr().String()
}

func fixtureRouteActivationInput() (RouteDiagnosticActivationEvidence, time.Time) {
	at := time.Unix(1800000000, 0)
	binding := supportstatus.ReconnectBinding{
		TargetDevice: "synthetic-device", KeyThumbprint: identity.Hash([]byte("synthetic-holder")),
		AuthorizationBinding: identity.Hash([]byte("synthetic-grant")),
		SecurityEpoch:        4, RevocationFloor: 2, UntilMs: at.Add(20 * time.Second).UnixMilli(),
	}
	e := RouteDiagnosticActivationEvidence{
		Command: contract.Command{
			SchemaVersion: 1, Action: contract.Action, CommandID: identity.Hash([]byte("synthetic-command")),
			TargetDevice: binding.TargetDevice, KeyThumbprint: binding.KeyThumbprint, AuthorizationBinding: binding.AuthorizationBinding,
			SecurityEpoch: binding.SecurityEpoch, RevocationFloor: binding.RevocationFloor,
			RequestedAtMs: at.Add(-time.Second).UnixMilli(), ExpiresAtMs: at.Add(59 * time.Second).UnixMilli(),
			RouteRef: contract.RouteReference{PolicyRevision: 3, ContentHash: strings.Repeat("a", 64),
				OutboundTag: "fixture", ProfileID: "synthetic", ProfileRevision: 1},
		},
		Authority: binding, EnvelopeHash: identity.Hash([]byte("synthetic-envelope")),
		Generation: 3, ActivatedAtMs: at.Add(-time.Second).UnixMilli(), OfflineUntilMs: at.Add(30 * time.Second).UnixMilli(), CheckCount: 2,
	}
	return e, at
}

func TestRouteActivationTransportReturnsOnlyExactPinnedProof(t *testing.T) {
	pki := newRouteActivationPKI(t)
	e, at := fixtureRouteActivationInput()
	until := at.Add(8 * time.Second).UnixMilli()
	expected, valid := routeActivationBinding(e, until, at)
	if !valid {
		t.Fatal("fixture binding is invalid")
	}
	var calls atomic.Int32
	_, origin := startRouteActivationServer(t, pki, routeActivationVerifyFunc(func(_ context.Context,
		actual RouteDiagnosticActivationEvidence, now time.Time) (contract.LiveBinding, error) {
		calls.Add(1)
		if e != actual || !at.Equal(now) {
			return contract.LiveBinding{}, enrollment.ErrDenied
		}
		return expected, nil
	}), func(context.Context) (time.Time, error) { return at, nil })
	client, err := NewRouteDiagnosticActivationClient(origin, pki.roots, pki.client, pki.serverPin)
	if err != nil {
		t.Fatal("valid pinned activation client rejected")
	}
	binding, err := client.VerifyRouteDiagnosticActivation(t.Context(), e, at)
	if err != nil || binding != expected || calls.Load() != 1 {
		t.Fatal("the exact reconstructed binding was unavailable")
	}
}

func TestRouteActivationTransportRefusesWrongOrMissingPins(t *testing.T) {
	pki := newRouteActivationPKI(t)
	e, at := fixtureRouteActivationInput()
	var calls atomic.Int32
	_, origin := startRouteActivationServer(t, pki, routeActivationVerifyFunc(func(context.Context,
		RouteDiagnosticActivationEvidence, time.Time) (contract.LiveBinding, error) {
		calls.Add(1)
		return contract.LiveBinding{}, enrollment.ErrDenied
	}), func(context.Context) (time.Time, error) { return at, nil })
	for _, test := range []struct {
		name string
		cert tls.Certificate
		pin  routeActivationPin
	}{
		{"wrong-client", pki.unrelated, pki.serverPin},
		{"wrong-server", pki.client, pki.clientPin},
	} {
		t.Run(test.name, func(t *testing.T) {
			client, err := NewRouteDiagnosticActivationClient(origin, pki.roots, test.cert, test.pin)
			if err != nil {
				t.Fatal("well-formed untrusted peer fixture rejected before dial")
			}
			if _, err = client.VerifyRouteDiagnosticActivation(t.Context(), e, at); !errors.Is(err, enrollment.ErrUnavailable) {
				t.Fatal("unauthorized peer returned a certificate or detail")
			}
		})
	}
	anonymous := &http.Client{Timeout: routeActivationTimeout, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pki.roots, MinVersion: tls.VersionTLS13},
	}}
	if reply, err := anonymous.Post(origin+routeActivationPath, "application/json", strings.NewReader("{}")); err == nil {
		_ = reply.Body.Close()
		t.Fatal("listener admitted an unauthenticated TLS peer")
	}
	if _, err := NewRouteDiagnosticActivationClient(origin, pki.roots, tls.Certificate{}, pki.serverPin); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("anonymous client was created")
	}
	if _, err := NewRouteDiagnosticActivationClient(origin, pki.roots, pki.client, routeActivationPin{}); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("zero pin was accepted")
	}
	for _, changed := range []string{strings.Replace(origin, "https:", "http:", 1), origin + "?", origin + "/rewritten", origin + "#fragment"} {
		if _, err := NewRouteDiagnosticActivationClient(changed, pki.roots, pki.client, pki.serverPin); !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("unbounded origin was accepted")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("unauthorized peer reached the verifier")
	}
}

func TestRouteActivationTransportRejectsAlteredWireBeforeVerification(t *testing.T) {
	pki := newRouteActivationPKI(t)
	e, at := fixtureRouteActivationInput()
	var calls atomic.Int32
	_, origin := startRouteActivationServer(t, pki, routeActivationVerifyFunc(func(context.Context,
		RouteDiagnosticActivationEvidence, time.Time) (contract.LiveBinding, error) {
		calls.Add(1)
		return contract.LiveBinding{}, enrollment.ErrDenied
	}), func(context.Context) (time.Time, error) { return at, nil })
	client, err := NewRouteDiagnosticActivationClient(origin, pki.roots, pki.client, pki.serverPin)
	if err != nil {
		t.Fatal("fixture client failed to start")
	}
	raw, err := json.Marshal(routeActivationRequest{Evidence: e})
	if err != nil {
		t.Fatal("fixture marshaling failed")
	}
	for _, test := range []struct {
		name, method, path string
		body               []byte
		status             int
	}{
		{"excess", http.MethodPost, routeActivationPath, bytes.Repeat([]byte{'a'}, routeActivationLimit+1), http.StatusBadRequest},
		{"trailing", http.MethodPost, routeActivationPath, append(bytes.Clone(raw), '\n'), http.StatusBadRequest},
		{"extra", http.MethodPost, routeActivationPath, append(bytes.Clone(raw[:len(raw)-1]), []byte(`,"unexpected":0}`)...), http.StatusBadRequest},
		{"query", http.MethodPost, routeActivationPath + "?raw=1", raw, http.StatusNotFound},
		{"get", http.MethodGet, routeActivationPath, raw, http.StatusNotFound},
	} {
		t.Run(test.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), test.method, origin+test.path, bytes.NewReader(test.body))
			if err != nil {
				t.Fatal("fixture request was invalid")
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := client.client.Do(req)
			if err != nil {
				t.Fatal("authorized loopback request failed")
			}
			defer resp.Body.Close()
			if resp.StatusCode != test.status {
				t.Fatalf("unexpected error class: %d", resp.StatusCode)
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatal("malformed request reached the verifier")
	}
}

func TestRouteActivationTransportRejectsExpiredOrInconsistentProof(t *testing.T) {
	pki := newRouteActivationPKI(t)
	e, at := fixtureRouteActivationInput()
	for i, name := range []string{"mismatched-route", "inflated-deadline", "expired-in-flight", "reversed-clock"} {
		t.Run(name, func(t *testing.T) {
			var samples atomic.Int32
			_, origin := startRouteActivationServer(t, pki, routeActivationVerifyFunc(func(context.Context,
				RouteDiagnosticActivationEvidence, time.Time) (contract.LiveBinding, error) {
				b, _ := routeActivationBinding(e, at.Add(6*time.Second).UnixMilli(), at)
				if i == 0 {
					b.RouteRef.OutboundTag = "changed"
				}
				if i == 1 {
					b.UntilMs = e.Authority.UntilMs + 1
				}
				return b, nil
			}), func(context.Context) (time.Time, error) {
				if samples.Add(1) == 2 {
					if i == 2 {
						return at.Add(6 * time.Second), nil
					}
					if i == 3 {
						return at.Add(-time.Millisecond), nil
					}
				}
				return at, nil
			})
			client, err := NewRouteDiagnosticActivationClient(origin, pki.roots, pki.client, pki.serverPin)
			if err != nil {
				t.Fatal("fixture client failed to start")
			}
			if _, err = client.VerifyRouteDiagnosticActivation(t.Context(), e, at); !errors.Is(err, enrollment.ErrUnavailable) || samples.Load() != 2 {
				t.Fatalf("invalid proof did not fail after two clock samples: %d", samples.Load())
			}
		})
	}
}
