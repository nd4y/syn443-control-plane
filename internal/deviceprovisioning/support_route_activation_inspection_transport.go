package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
)

const (
	routeActivationInspectionPath       = "/internal/assigned-route-activation/inspect/v1"
	routeActivationInspectionPurpose    = "syn443/control-route-activation-inspection/v1"
	routeActivationInspectionReplyLimit = 128
)

type routeActivationInspectionRequest struct {
	Purpose  string                                      `json:"purpose"`
	Evidence RouteDiagnosticActivationInspectionEvidence `json:"evidence"`
}
type routeActivationInspectionResponse struct {
	UntilMs    int64 `json:"untilMs"`
	CheckCount int   `json:"checkCount"`
}

func routeActivationInspectionInput(e RouteDiagnosticActivationInspectionEvidence, at time.Time) bool {
	c := e.Command
	b := e.Authority
	now := at.UnixMilli()
	// First CONTROL admission may have a 60s command under a 180s principal.
	// SQL preserves that shorter command cutoff; do not invent/renew either.
	return c.Validate() == nil && !at.IsZero() && c.RequestedAtMs <= now && now < c.ExpiresAtMs && b.UntilMs > now &&
		b.TargetDevice == c.TargetDevice && b.KeyThumbprint == c.KeyThumbprint && b.AuthorizationBinding == c.AuthorizationBinding &&
		b.SecurityEpoch == c.SecurityEpoch && b.RevocationFloor == c.RevocationFloor && routeDiagnosticDigest(e.EnvelopeHash) &&
		e.Generation > 0 && e.Generation <= contract.MaxInteger && e.ActivatedAtMs > 0 && e.ActivatedAtMs <= now &&
		e.OfflineUntilMs >= b.UntilMs && e.OfflineUntilMs <= contract.MaxInteger
}

func routeActivationInspectionBinding(e RouteDiagnosticActivationInspectionEvidence, response routeActivationInspectionResponse, at time.Time) (contract.LiveBinding, bool) {
	if !routeActivationInspectionInput(e, at) || response.CheckCount < 1 || response.CheckCount > 4 ||
		response.UntilMs <= at.UnixMilli() || response.UntilMs > e.Authority.UntilMs {
		return contract.LiveBinding{}, false
	}
	bound := e.Authority
	bound.UntilMs = response.UntilMs
	return contract.LiveBinding{ReconnectBinding: bound, RouteRef: e.Command.RouteRef, CheckCount: response.CheckCount}, true
}

// NewRouteDiagnosticActivationPurposeServer extends the private listener only
// when explicitly selected. The original two-role constructors/path are kept
// unchanged. Every inner path authenticates its own pins after outer mTLS.
func NewRouteDiagnosticActivationPurposeServer(verifier RouteDiagnosticActivationVerifier, inspector RouteDiagnosticActivationInspector,
	clock func(context.Context) (time.Time, error), roots *x509.CertPool, certificate tls.Certificate,
	controlPin [sha256.Size]byte, verificationPins ...[sha256.Size]byte) (*http.Server, error) {
	if inspector == nil || controlPin == ([sha256.Size]byte{}) {
		return nil, enrollment.ErrDenied
	}
	for _, pin := range verificationPins {
		if pin == controlPin {
			return nil, enrollment.ErrDenied
		}
	}
	legacy, err := NewRouteDiagnosticActivationServer(verifier, clock, roots, certificate, verificationPins...)
	if err != nil {
		return nil, err
	}
	control, err := routeActivationPeer(roots, certificate, controlPin)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil || sha256.Sum256(leaf.RawSubjectPublicKeyInfo) == controlPin {
		return nil, enrollment.ErrDenied
	}
	oldPeer := legacy.TLSConfig.VerifyConnection
	controlPeer := control.VerifyConnection
	outer := legacy.TLSConfig.Clone()
	outer.VerifyConnection = func(state tls.ConnectionState) error {
		if oldPeer(state) == nil || controlPeer(state) == nil {
			return nil
		}
		return enrollment.ErrDenied
	}
	available := make(chan struct{}, 4)
	oldHandler := legacy.Handler
	legacy.TLSConfig = outer
	legacy.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		inspection := r.RequestURI == routeActivationInspectionPath && controlPeer(*r.TLS) == nil
		verification := r.RequestURI == routeActivationPath && oldPeer(*r.TLS) == nil
		if !inspection && !verification {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		select {
		case available <- struct{}{}:
			defer func() { <-available }()
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if verification {
			oldHandler.ServeHTTP(w, r)
			return
		}
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		if !routeActivationJSON(r.Header) || r.ContentLength > routeActivationLimit {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		wire, valid := readRouteActivationWire[routeActivationInspectionRequest](r.Body)
		if !valid || wire.Purpose != routeActivationInspectionPurpose {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), routeActivationTimeout)
		defer cancel()
		now, err := clock(ctx)
		if err != nil || ctx.Err() != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if !routeActivationInspectionInput(wire.Evidence, now) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		bound, err := inspector.InspectRouteDiagnosticActivation(ctx, wire.Evidence, now)
		if err != nil || ctx.Err() != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		settled, err := clock(ctx)
		if err != nil || settled.Before(now) || ctx.Err() != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		response := routeActivationInspectionResponse{bound.UntilMs, bound.CheckCount}
		expected, valid := routeActivationInspectionBinding(wire.Evidence, response, settled)
		if !valid || expected != bound {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		raw, err := json.Marshal(response)
		if err != nil || len(raw) > routeActivationInspectionReplyLimit {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	})
	return legacy, nil
}

type RouteDiagnosticActivationInspectionClient struct {
	endpoint string
	client   *http.Client
}

func (*RouteDiagnosticActivationInspectionClient) String() string {
	return "RouteActivationInspectionClient([redacted])"
}
func (c *RouteDiagnosticActivationInspectionClient) GoString() string { return c.String() }

func inspectionClient(legacy *RouteDiagnosticActivationClient) (*RouteDiagnosticActivationInspectionClient, error) {
	if legacy == nil || legacy.client == nil || !strings.HasSuffix(legacy.endpoint, routeActivationPath) {
		return nil, enrollment.ErrDenied
	}
	return &RouteDiagnosticActivationInspectionClient{strings.TrimSuffix(legacy.endpoint, routeActivationPath) + routeActivationInspectionPath, legacy.client}, nil
}

func NewRouteDiagnosticActivationInspectionClient(origin string, roots *x509.CertPool, certificate tls.Certificate,
	serverPin [sha256.Size]byte) (*RouteDiagnosticActivationInspectionClient, error) {
	legacy, err := NewRouteDiagnosticActivationClient(origin, roots, certificate, serverPin)
	if err != nil {
		return nil, err
	}
	return inspectionClient(legacy)
}

func (client *RouteDiagnosticActivationInspectionClient) Close() {
	if client != nil && client.client != nil {
		client.client.CloseIdleConnections()
	}
}

func (client *RouteDiagnosticActivationInspectionClient) InspectRouteDiagnosticActivation(ctx context.Context,
	e RouteDiagnosticActivationInspectionEvidence, at time.Time) (contract.LiveBinding, error) {
	zero := contract.LiveBinding{}
	if client == nil || client.client == nil || ctx == nil || ctx.Err() != nil || !routeActivationInspectionInput(e, at) {
		return zero, enrollment.ErrDenied
	}
	started := time.Now()
	raw, err := json.Marshal(routeActivationInspectionRequest{routeActivationInspectionPurpose, e})
	if err != nil || len(raw) > routeActivationLimit {
		return zero, enrollment.ErrDenied
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, client.endpoint, bytes.NewReader(raw))
	if err != nil {
		return zero, enrollment.ErrUnavailable
	}
	req.Header.Set("Content-Type", "application/json")
	reply, err := client.client.Do(req)
	if err != nil {
		return zero, enrollment.ErrUnavailable
	}
	defer reply.Body.Close()
	if reply.StatusCode != http.StatusOK || reply.ContentLength > routeActivationInspectionReplyLimit ||
		!routeActivationJSON(reply.Header) || reply.Header.Get("Cache-Control") != "no-store" {
		return zero, enrollment.ErrUnavailable
	}
	responseRaw, err := io.ReadAll(io.LimitReader(reply.Body, routeActivationInspectionReplyLimit+1))
	if err != nil || len(responseRaw) > routeActivationInspectionReplyLimit {
		return zero, enrollment.ErrUnavailable
	}
	var response routeActivationInspectionResponse
	if json.Unmarshal(responseRaw, &response) != nil {
		return zero, enrollment.ErrUnavailable
	}
	canonical, err := json.Marshal(response)
	if err != nil || !bytes.Equal(canonical, responseRaw) || ctx.Err() != nil {
		return zero, enrollment.ErrUnavailable
	}
	bound, valid := routeActivationInspectionBinding(e, response, at.Add(time.Since(started)))
	if !valid {
		return zero, enrollment.ErrUnavailable
	}
	return bound, nil
}
