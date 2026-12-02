package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
)

const (
	routeActivationPath    = "/internal/assigned-route-activation/v1"
	routeActivationLimit   = 4096
	routeActivationTimeout = 1500 * time.Millisecond
)

type routeActivationPin = [sha256.Size]byte

type routeActivationRequest struct {
	Evidence RouteDiagnosticActivationEvidence `json:"evidence"`
}

type routeActivationResponse struct {
	UntilMs int64 `json:"untilMs"`
}

func routeActivationPeer(roots *x509.CertPool, cert tls.Certificate, pins ...routeActivationPin) (*tls.Config, error) {
	if roots == nil || len(cert.Certificate) == 0 || cert.PrivateKey == nil || len(pins) < 1 || len(pins) > 2 {
		return nil, enrollment.ErrDenied
	}
	allowed := make(map[routeActivationPin]struct{}, len(pins))
	for _, pin := range pins {
		if _, duplicate := allowed[pin]; duplicate || pin == (routeActivationPin{}) {
			return nil, enrollment.ErrDenied
		}
		allowed[pin] = struct{}{}
	}
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{cert},
		SessionTicketsDisabled: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
				return enrollment.ErrDenied
			}
			pin := sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo)
			if _, ok := allowed[pin]; !ok {
				return enrollment.ErrDenied
			}
			return nil
		},
	}, nil
}

func routeActivationInput(e RouteDiagnosticActivationEvidence, at time.Time) bool {
	c := e.Command
	b := e.Authority
	now := at.UnixMilli()
	return c.Validate() == nil && !at.IsZero() && c.RequestedAtMs <= now && b.UntilMs > now &&
		b.UntilMs <= c.ExpiresAtMs && b.TargetDevice == c.TargetDevice && b.KeyThumbprint == c.KeyThumbprint &&
		b.AuthorizationBinding == c.AuthorizationBinding && b.SecurityEpoch == c.SecurityEpoch && b.RevocationFloor == c.RevocationFloor &&
		routeDiagnosticDigest(e.EnvelopeHash) && e.Generation > 0 && e.Generation <= contract.MaxInteger &&
		e.ActivatedAtMs > 0 && e.ActivatedAtMs <= now && e.OfflineUntilMs >= b.UntilMs &&
		e.OfflineUntilMs <= contract.MaxInteger && e.CheckCount >= 1 && e.CheckCount <= 4
}

func routeActivationBinding(e RouteDiagnosticActivationEvidence, until int64, now time.Time) (contract.LiveBinding, bool) {
	if until <= now.UnixMilli() || until > e.Authority.UntilMs {
		return contract.LiveBinding{}, false
	}
	binding := e.Authority
	binding.UntilMs = until
	return contract.LiveBinding{ReconnectBinding: binding, RouteRef: e.Command.RouteRef, CheckCount: e.CheckCount}, true
}

func readRouteActivationWire[T any](reader io.Reader) (T, bool) {
	var v T
	raw, err := io.ReadAll(io.LimitReader(reader, routeActivationLimit+1))
	if err != nil || len(raw) > routeActivationLimit || json.Unmarshal(raw, &v) != nil {
		var zero T
		return zero, false
	}
	encoded, err := json.Marshal(v)
	return v, err == nil && bytes.Equal(encoded, raw)
}

func routeActivationJSON(headers http.Header) bool {
	contentType, params, err := mime.ParseMediaType(headers.Get("Content-Type"))
	return err == nil && contentType == "application/json" && len(params) == 0 && len(headers.Values("Content-Type")) == 1 &&
		len(headers.Values("Content-Encoding")) == 0
}

// NewRouteDiagnosticActivationServer owns a dedicated mTLS listener. The caller
// supplies a private CA, explicit CONFIG/POLICY client pins and its independent
// trusted clock. Serve it with ServeTLS and a private listener, never on a
// browser/device API mux. The verifier has no write or signing capability here.
func NewRouteDiagnosticActivationServer(verifier RouteDiagnosticActivationVerifier, clock func(context.Context) (time.Time, error),
	clientRoots *x509.CertPool, certificate tls.Certificate, clientPins ...[sha256.Size]byte) (*http.Server, error) {
	if verifier == nil || clock == nil {
		return nil, enrollment.ErrDenied
	}
	config, err := routeActivationPeer(clientRoots, certificate, clientPins...)
	if err != nil {
		return nil, err
	}
	config.ClientAuth = tls.RequireAndVerifyClientCert
	config.ClientCAs = clientRoots.Clone()
	available := make(chan struct{}, 4)
	return &http.Server{
		TLSConfig: config,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS == nil || config.VerifyConnection(*r.TLS) != nil || r.RequestURI != routeActivationPath || r.Method != http.MethodPost {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			if !routeActivationJSON(r.Header) || r.ContentLength > routeActivationLimit {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			wire, valid := readRouteActivationWire[routeActivationRequest](r.Body)
			if !valid {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			select {
			case available <- struct{}{}:
				defer func() { <-available }()
			default:
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), routeActivationTimeout)
			defer cancel()
			now, err := clock(ctx)
			if err != nil || ctx.Err() != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if !routeActivationInput(wire.Evidence, now) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			bound, err := verifier.VerifyRouteDiagnosticActivation(ctx, wire.Evidence, now)
			if err != nil || ctx.Err() != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			settled, err := clock(ctx)
			if err != nil || settled.Before(now) || ctx.Err() != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			expected, valid := routeActivationBinding(wire.Evidence, bound.UntilMs, settled)
			if !valid || expected != bound {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			raw, err := json.Marshal(routeActivationResponse{UntilMs: bound.UntilMs})
			if err != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(raw)
		}),
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       2 * time.Second,
		WriteTimeout:      4 * time.Second,
		IdleTimeout:       10 * time.Second,
		MaxHeaderBytes:    2048,
	}, nil
}

type RouteDiagnosticActivationClient struct {
	endpoint string
	client   *http.Client
}

func (*RouteDiagnosticActivationClient) String() string {
	return "RouteDiagnosticActivationClient([redacted])"
}

func (client *RouteDiagnosticActivationClient) GoString() string { return client.String() }

// NewRouteDiagnosticActivationClient only connects to the exact configured
// private TLS service. It never uses environment proxies or follows redirects.
func NewRouteDiagnosticActivationClient(origin string, serverRoots *x509.CertPool, certificate tls.Certificate,
	serverPin [sha256.Size]byte) (*RouteDiagnosticActivationClient, error) {
	endpoint, client, err := newPinnedActivationHTTPClient(origin, routeActivationPath, serverRoots, certificate, serverPin)
	if err != nil {
		return nil, err
	}
	return &RouteDiagnosticActivationClient{endpoint: endpoint, client: client}, nil
}

func newPinnedActivationHTTPClient(origin, path string, serverRoots *x509.CertPool, certificate tls.Certificate,
	serverPin [sha256.Size]byte) (string, *http.Client, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || len(origin) > 512 {
		return "", nil, enrollment.ErrDenied
	}
	config, err := routeActivationPeer(serverRoots, certificate, serverPin)
	if err != nil {
		return "", nil, err
	}
	config.RootCAs = serverRoots.Clone()
	config.ServerName = u.Hostname()
	u.Path = path
	dialer := &net.Dialer{Timeout: routeActivationTimeout}
	return u.String(), &http.Client{
		Transport: &http.Transport{
			DialContext:            dialer.DialContext,
			TLSClientConfig:        config,
			TLSHandshakeTimeout:    routeActivationTimeout,
			ResponseHeaderTimeout:  routeActivationTimeout,
			MaxResponseHeaderBytes: 2048,
			MaxConnsPerHost:        4,
			MaxIdleConnsPerHost:    2,
			IdleConnTimeout:        10 * time.Second,
			DisableCompression:     true,
		},
		Timeout:       routeActivationTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

func (client *RouteDiagnosticActivationClient) VerifyRouteDiagnosticActivation(ctx context.Context,
	e RouteDiagnosticActivationEvidence, at time.Time) (contract.LiveBinding, error) {
	if client == nil || client.client == nil || ctx == nil || ctx.Err() != nil || !routeActivationInput(e, at) {
		return contract.LiveBinding{}, enrollment.ErrDenied
	}
	start := time.Now()
	payload, err := json.Marshal(routeActivationRequest{Evidence: e})
	if err != nil || len(payload) > routeActivationLimit {
		return contract.LiveBinding{}, enrollment.ErrDenied
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, client.endpoint, bytes.NewReader(payload))
	if err != nil {
		return contract.LiveBinding{}, enrollment.ErrUnavailable
	}
	req.Header.Set("Content-Type", "application/json")
	reply, err := client.client.Do(req)
	if err != nil {
		return contract.LiveBinding{}, enrollment.ErrUnavailable
	}
	defer reply.Body.Close()
	if reply.StatusCode != http.StatusOK || reply.ContentLength > routeActivationLimit ||
		!routeActivationJSON(reply.Header) || reply.Header.Get("Cache-Control") != "no-store" {
		return contract.LiveBinding{}, enrollment.ErrUnavailable
	}
	result, valid := readRouteActivationWire[routeActivationResponse](reply.Body)
	if !valid || ctx.Err() != nil {
		return contract.LiveBinding{}, enrollment.ErrUnavailable
	}
	bound, valid := routeActivationBinding(e, result.UntilMs, at.Add(time.Since(start)))
	if !valid {
		return contract.LiveBinding{}, enrollment.ErrUnavailable
	}
	return bound, nil
}
