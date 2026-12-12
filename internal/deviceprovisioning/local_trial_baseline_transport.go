package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

const localTrialBaselinePath = "/internal/local-trial-baseline/v1"

// These explicit fields are the scoped expected witness metadata. Enrollment
// never serves plaintext publication, private key bytes or the original admin
// receipt across this endpoint.
type localTrialBaselineWire struct {
	Device               string `json:"device"`
	KeyThumbprint        string `json:"keyThumbprint"`
	GrantHash            string `json:"grantHash"`
	AuthorizationBinding string `json:"authorizationBinding"`
	EnvelopeHash         string `json:"envelopeHash"`
	ContentHash          string `json:"contentHash"`
	Revision             int64  `json:"revision"`
	Generation           int64  `json:"generation"`
	SecurityEpoch        int64  `json:"securityEpoch"`
	RevocationFloor      int64  `json:"revocationFloor"`
	NotBeforeMs          int64  `json:"notBeforeMs"`
	OfflineUntilMs       int64  `json:"offlineUntilMs"`
	AuthorityUntilMs     int64  `json:"authorityUntilMs"`
	RestoreUntilMs       int64  `json:"restoreUntilMs"`
	HolderFloor          int64  `json:"holderFloor,omitempty"`
}

type localTrialBaselineRequest struct {
	Version  int                    `json:"version"`
	Evidence localTrialBaselineWire `json:"evidence"`
}

type localTrialBaselineReply struct {
	UntilMs int64 `json:"untilMs"`
}

type localTrialBaselineSnapshotReply struct {
	UntilMs                   int64  `json:"untilMs"`
	PublicationCiphertextHash string `json:"publicationCiphertextHash"`
	HolderFloor               int64  `json:"holderFloor,omitempty"`
}

func (localTrialBaselineWire) String() string        { return "LocalTrialBaselineWire([redacted])" }
func (v localTrialBaselineWire) GoString() string    { return v.String() }
func (localTrialBaselineRequest) String() string     { return "LocalTrialBaselineRequest([redacted])" }
func (v localTrialBaselineRequest) GoString() string { return v.String() }
func (localTrialBaselineSnapshotReply) String() string {
	return "LocalTrialBaselineSnapshot([redacted])"
}
func (v localTrialBaselineSnapshotReply) GoString() string { return v.String() }

// The wire reader enforces byte-for-byte canonical encoding. A zero or null
// holderFloor is never canonical, including for the two legacy revisions.
func (r localTrialBaselineRequest) validVersion() bool {
	switch r.Version {
	case 1, 2:
		return r.Evidence.HolderFloor == 0
	case 3:
		return r.Evidence.HolderFloor > 0 && r.Evidence.HolderFloor <= localtrial.MaxInteger
	default:
		return false
	}
}

type LocalTrialBaselineVerification interface {
	VerifyLocalTrialBaseline(context.Context, enrollment.LocalTrialBaselineEvidence, time.Time) (enrollment.LocalTrialBaselineResult, error)
}

func validLocalTrialBaselineReply(e enrollment.LocalTrialBaselineEvidence, until int64, now time.Time) bool {
	return e.ValidAt(now) && until > e.RestoreUntilMs && until <= min(e.AuthorityUntilMs, e.OfflineUntilMs)
}

// NewLocalTrialBaselineServer constructs a dedicated private listener with
// explicit CONFIG client pins and the Enrollment-owned verifier. Installation
// and listener startup are separate owner operations.
func NewLocalTrialBaselineServer(verifier LocalTrialBaselineVerification, clock func(context.Context) (time.Time, error),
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
	active := make(chan struct{}, 4)
	return &http.Server{
		TLSConfig: config,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS == nil || config.VerifyConnection(*r.TLS) != nil || r.RequestURI != localTrialBaselinePath || r.Method != http.MethodPost {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			if !routeActivationJSON(r.Header) || r.ContentLength > routeActivationLimit {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			wire, valid := readRouteActivationWire[localTrialBaselineRequest](r.Body)
			if !valid || !wire.validVersion() {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			select {
			case active <- struct{}{}:
				defer func() { <-active }()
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
			e := enrollment.LocalTrialBaselineEvidence(wire.Evidence)
			if !e.ValidAt(now) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			result, err := verifier.VerifyLocalTrialBaseline(ctx, e, now)
			if err != nil || ctx.Err() != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			settled, err := clock(ctx)
			if err != nil || settled.Before(now) || ctx.Err() != nil || !validLocalTrialBaselineReply(e, result.UntilMs, settled) {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			var reply any = localTrialBaselineReply{UntilMs: result.UntilMs}
			if wire.Version == 2 || wire.Version == 3 {
				if !archiveAdmissionDigest(result.PublicationCiphertextHash) {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				reply = localTrialBaselineSnapshotReply{UntilMs: result.UntilMs, PublicationCiphertextHash: result.PublicationCiphertextHash, HolderFloor: e.HolderFloor}
			}
			raw, err := json.Marshal(reply)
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

type LocalTrialBaselineClient struct {
	endpoint string
	client   *http.Client
}

func (*LocalTrialBaselineClient) String() string     { return "LocalTrialBaselineClient([redacted])" }
func (c *LocalTrialBaselineClient) GoString() string { return c.String() }

var _ LocalTrialBaselineVerification = (*LocalTrialBaselineClient)(nil)
var _ LocalTrialBaselineVerification = (*enrollment.StoredLocalTrialBaselineVerifier)(nil)

func NewLocalTrialBaselineClient(origin string, serverRoots *x509.CertPool, certificate tls.Certificate,
	serverPin [sha256.Size]byte) (*LocalTrialBaselineClient, error) {
	endpoint, client, err := newPinnedActivationHTTPClient(origin, localTrialBaselinePath, serverRoots, certificate, serverPin)
	if err != nil {
		return nil, err
	}
	return &LocalTrialBaselineClient{endpoint: endpoint, client: client}, nil
}

func (c *LocalTrialBaselineClient) VerifyLocalTrialBaseline(ctx context.Context, e enrollment.LocalTrialBaselineEvidence, at time.Time) (enrollment.LocalTrialBaselineResult, error) {
	zero := enrollment.LocalTrialBaselineResult{}
	if c == nil || c.client == nil || ctx == nil || ctx.Err() != nil || !e.ValidAt(at) {
		return zero, enrollment.ErrDenied
	}
	start := time.Now()
	version := 2
	if e.HolderFloor > 0 {
		version = 3
	}
	body, err := json.Marshal(localTrialBaselineRequest{Version: version, Evidence: localTrialBaselineWire(e)})
	if err != nil || len(body) > routeActivationLimit {
		return zero, enrollment.ErrDenied
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return zero, enrollment.ErrUnavailable
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return zero, enrollment.ErrUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.ContentLength > routeActivationLimit || !routeActivationJSON(resp.Header) ||
		resp.Header.Get("Cache-Control") != "no-store" {
		return zero, enrollment.ErrUnavailable
	}
	result, valid := readRouteActivationWire[localTrialBaselineSnapshotReply](resp.Body)
	if !valid || result.HolderFloor != e.HolderFloor || !archiveAdmissionDigest(result.PublicationCiphertextHash) || ctx.Err() != nil ||
		!validLocalTrialBaselineReply(e, result.UntilMs, at.Add(time.Since(start))) {
		return zero, enrollment.ErrUnavailable
	}
	return enrollment.LocalTrialBaselineResult{UntilMs: result.UntilMs, PublicationCiphertextHash: result.PublicationCiphertextHash}, nil
}
