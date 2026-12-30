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
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

const (
	trialPrepareCONFIG = "/internal/local-trial/v1/prepare-config"
	trialPreparePOLICY = "/internal/local-trial/v1/prepare-policy"
	trialPrepareLimit  = 512
	trialPrepareBudget = 9 * time.Second
)

// The caller cannot supply a key, a destination, a candidate or a trusted
// clock. Each private listener has one fixed role and no other endpoints.
type trialPreparationWire struct {
	Version      int    `json:"version"`
	AdmissionID  string `json:"admissionId"`
	Epoch        int64  `json:"epoch"`
	UntilMs      int64  `json:"untilMs"`
	ApprovalHash string `json:"approvalHash"`
	PermitHash   string `json:"permitHash"`
}

func (trialPreparationWire) String() string     { return "trialPreparationWire([redacted])" }
func (w trialPreparationWire) GoString() string { return w.String() }

func (w trialPreparationWire) job(path string, at time.Time) (LocalTrialPreparation, bool) {
	var zero LocalTrialPreparation
	digest := func(s string) bool { return len(s) == 43 && archiveAdmissionDigest(s) }
	if w.Version != 1 || at.Before(time.UnixMilli(1)) || !at.Before(time.UnixMilli(localtrial.MaxInteger-240000)) ||
		!digest(w.AdmissionID) || w.Epoch < 1 || w.Epoch > localtrial.MaxInteger || w.UntilMs <= at.UnixMilli() ||
		w.UntilMs-at.UnixMilli() > trialPrepareBudget.Milliseconds() {
		return zero, false
	}
	switch path {
	case trialPrepareCONFIG:
		if w.ApprovalHash != "" || w.PermitHash != "" {
			return zero, false
		}
	case trialPreparePOLICY:
		if !digest(w.ApprovalHash) || (w.PermitHash != "" && !digest(w.PermitHash)) {
			return zero, false
		}
	default:
		return zero, false
	}
	return LocalTrialPreparation{AdmissionID: w.AdmissionID, Epoch: w.Epoch, UntilMs: w.UntilMs,
		ApprovalHash: w.ApprovalHash, PermitHash: w.PermitHash}, true
}

func readTrialPreparation(r *http.Request) (trialPreparationWire, bool) {
	var w trialPreparationWire
	if r.Body == nil || r.ContentLength <= 0 || r.ContentLength > trialPrepareLimit || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 ||
		!routeActivationJSON(r.Header) {
		return w, false
	}
	for field := range r.Header {
		switch http.CanonicalHeaderKey(field) {
		case "Content-Length", "Content-Type", "User-Agent", "Connection":
		default:
			return w, false
		}
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, trialPrepareLimit+1))
	defer clear(data)
	if err != nil || len(data) != int(r.ContentLength) || json.Unmarshal(data, &w) != nil {
		return trialPreparationWire{}, false
	}
	raw, err := json.Marshal(w)
	defer clear(raw)
	if err != nil || !bytes.Equal(data, raw) {
		return trialPreparationWire{}, false
	}
	return w, true
}

func trialPreparationSelf(cert tls.Certificate, pins ...routeActivationPin) bool {
	if len(cert.Certificate) == 0 {
		return false
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil || leaf.IsCA {
		return false
	}
	own := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	for _, p := range pins {
		if own == p {
			return false
		}
	}
	return true
}

// Bind one dedicated private listener to a single
// concrete owner. Use ServeTLS with its supplied TLSConfig, never a public mux.
func NewLocalTrialPreparationServer(stage LocalTrialPreparationStage, clock func(context.Context) (time.Time, error), clientRoots *x509.CertPool, certificate tls.Certificate, clientPins ...[sha256.Size]byte) (*http.Server, error) {
	path := ""
	switch s := stage.(type) {
	case *localTrialConfigPreparation:
		if s != nil && s.open != nil {
			path = trialPrepareCONFIG
		}
	case *localTrialPolicyPreparation:
		if s != nil && s.open != nil {
			path = trialPreparePOLICY
		}
	}
	if path == "" || clock == nil || !trialPreparationSelf(certificate, clientPins...) {
		return nil, enrollment.ErrDenied
	}
	config, err := routeActivationPeer(clientRoots, certificate, clientPins...)
	if err != nil {
		return nil, enrollment.ErrDenied
	}
	config.ClientAuth = tls.RequireAndVerifyClientCert
	config.ClientCAs = clientRoots.Clone()
	return trialPreparationListener(config, path, stage, clock), nil
}

func trialPreparationListener(config *tls.Config, path string, stage LocalTrialPreparationStage, clock func(context.Context) (time.Time, error)) *http.Server {
	active := make(chan struct{}, 4)
	return &http.Server{TLSConfig: config, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 2 * time.Second,
		WriteTimeout: 12 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 2048,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || config.VerifyConnection(*r.TLS) != nil ||
				r.RequestURI != path || r.Method != http.MethodPost {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			select {
			case active <- struct{}{}:
				defer func() { <-active }()
			default:
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), trialPrepareBudget)
			defer cancel()
			wire, ok := readTrialPreparation(r)
			if !ok {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			start := time.Now()
			now, err := clock(ctx)
			if err != nil || ctx.Err() != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			job, ok := wire.job(path, now)
			if !ok {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			// The server charges time spent reading its own clock against the job.
			// A network deadline may shorten the job but can never renew an admission.
			end := start.Add(time.UnixMilli(job.UntilMs).Sub(now))
			step, stop := context.WithDeadline(ctx, end)
			defer stop()
			if runLocalTrialStage(step, stage, job, now) != nil || step.Err() != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			after, err := clock(step)
			if err != nil || after.Before(now) || after.UnixMilli() >= job.UntilMs || step.Err() != nil || !time.Now().Before(end) {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		})}
}

type trialPreparationClient struct {
	endpoint, path string
	client         *http.Client
}

func (*trialPreparationClient) String() string     { return "trialPreparationClient([redacted])" }
func (c *trialPreparationClient) GoString() string { return c.String() }

// The pair always binds distinct origins and
// leaf keys. The existing Control caller is the only client in each request.
func NewLocalTrialPreparationClients(configOrigin, policyOrigin string, serverRoots *x509.CertPool, certificate tls.Certificate, configPin, policyPin [sha256.Size]byte) (LocalTrialPreparationStage, LocalTrialPreparationStage, error) {
	if strings.EqualFold(configOrigin, policyOrigin) || configPin == policyPin || !trialPreparationSelf(certificate, configPin, policyPin) {
		return nil, nil, enrollment.ErrDenied
	}
	connect := func(origin, path string, pin routeActivationPin) *trialPreparationClient {
		endpoint, client, err := newPinnedActivationHTTPClient(origin, path, serverRoots, certificate, pin)
		if err != nil || endpoint != origin+path {
			return nil
		}
		transport, ok := client.Transport.(*http.Transport)
		if !ok {
			return nil
		}
		transport.ResponseHeaderTimeout = trialPrepareBudget
		// Keep connections single-use to recheck the peer cert on every attempt.
		transport.DisableKeepAlives = true
		client.Timeout = trialPrepareBudget
		return &trialPreparationClient{endpoint: endpoint, path: path, client: client}
	}
	config := connect(configOrigin, trialPrepareCONFIG, configPin)
	policy := connect(policyOrigin, trialPreparePOLICY, policyPin)
	if config == nil || policy == nil {
		return nil, nil, enrollment.ErrDenied
	}
	return config, policy, nil
}

func (c *trialPreparationClient) PrepareLocalTrial(ctx context.Context, p LocalTrialPreparation, at time.Time) error {
	if c == nil || c.client == nil || ctx == nil || ctx.Err() != nil {
		return enrollment.ErrUnavailable
	}
	attempt := trialOwnerAttempt{p, at, time.Now()}
	step, cancel, err := attempt.begin(ctx, trialPrepareBudget)
	if err != nil {
		return enrollment.ErrUnavailable
	}
	defer cancel()
	deadline, ok := step.Deadline()
	if !ok {
		return enrollment.ErrUnavailable
	}
	// Project before truncating. A cutoff in integral milliseconds must not
	// lose a second fraction when the trusted observation is between ticks.
	until := min(p.UntilMs, at.Add(deadline.Sub(attempt.started)).UnixMilli())
	wire := trialPreparationWire{1, p.AdmissionID, p.Epoch, until, p.ApprovalHash, p.PermitHash}
	if _, ok := wire.job(c.path, at); !ok {
		return enrollment.ErrUnavailable
	}
	raw, err := json.Marshal(wire)
	if err != nil || len(raw) > trialPrepareLimit {
		return enrollment.ErrUnavailable
	}
	// Transport owns this immutable, hash-only body until it closes the request.
	req, err := http.NewRequestWithContext(step, http.MethodPost, c.endpoint, bytes.NewReader(raw))
	if err != nil {
		return enrollment.ErrUnavailable
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return enrollment.ErrUnavailable
	}
	defer resp.Body.Close()
	for field := range resp.Header {
		switch http.CanonicalHeaderKey(field) {
		case "Cache-Control", "Connection", "Date":
		default:
			return enrollment.ErrUnavailable
		}
	}
	if body, readErr := io.ReadAll(io.LimitReader(resp.Body, 1)); readErr != nil || len(body) != 0 {
		return enrollment.ErrUnavailable
	}
	if resp.StatusCode != http.StatusNoContent || resp.ContentLength != 0 || len(resp.TransferEncoding) != 0 ||
		len(resp.Header.Values("Cache-Control")) != 1 || resp.Header.Get("Cache-Control") != "no-store" ||
		len(resp.Trailer) != 0 || step.Err() != nil || !time.Now().Before(deadline) || attempt.now().UnixMilli() >= until {
		return enrollment.ErrUnavailable
	}
	return nil
}
