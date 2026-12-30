package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

const (
	trialDeliveryReadPath = "/internal/local-trial/v1/read"
	trialQueryLimit       = 2048
	trialHeaderLimit      = 8192
	trialReadBudget       = 10 * time.Second
	trialReadType         = "application/octet-stream"
)

// These are the fifteen post-commit witness fields. There is deliberately
// no admission selector, owner URL, token, signed permit or proposed route.
type trialDeliveryQuery struct {
	Version    int    `json:"version"`
	Witness    string `json:"witness"`
	Trial      string `json:"trial"`
	Target     string `json:"target"`
	Owner      string `json:"owner"`
	Thumbprint string `json:"thumbprint"`
	GrantHash  string `json:"grant"`
	Service    string `json:"service"`
	Envelope   string `json:"envelope"`
	Content    string `json:"content"`
	Intent     string `json:"intent"`
	Epoch      int64  `json:"epoch"`
	Session    int64  `json:"session"`
	Revision   int64  `json:"revision"`
	Activation int64  `json:"activation"`
	UntilMs    int64  `json:"untilMs"`
}

func (trialDeliveryQuery) String() string     { return "trialDeliveryQuery([redacted])" }
func (q trialDeliveryQuery) GoString() string { return q.String() }
func trialQuery(req enrollment.LocalTrialDeliveryRequest) trialDeliveryQuery {
	return trialDeliveryQuery{1, req.WitnessID, req.TrialID, req.TargetDevice, req.Owner, req.KeyThumbprint, req.GrantHash,
		req.ServiceAuthority, req.BaselineEnvelopeHash, req.BaselineContentHash, req.AdminIntentHash, req.SecurityEpoch,
		req.SessionGeneration, req.BaselinePolicyRevision, req.BaselineActivationGeneration, req.UntilMs}
}
func (q trialDeliveryQuery) request() enrollment.LocalTrialDeliveryRequest {
	return enrollment.LocalTrialDeliveryRequest{WitnessID: q.Witness, TrialID: q.Trial, TargetDevice: q.Target, Owner: q.Owner,
		KeyThumbprint: q.Thumbprint, GrantHash: q.GrantHash, ServiceAuthority: q.Service, BaselineEnvelopeHash: q.Envelope,
		BaselineContentHash: q.Content, AdminIntentHash: q.Intent, SecurityEpoch: q.Epoch, SessionGeneration: q.Session,
		BaselinePolicyRevision: q.Revision, BaselineActivationGeneration: q.Activation, UntilMs: q.UntilMs}
}

func readTrialQuery(r *http.Request) (enrollment.LocalTrialDeliveryRequest, string, bool) {
	var zero enrollment.LocalTrialDeliveryRequest
	if r.Body == nil || r.ContentLength <= 0 || r.ContentLength > trialQueryLimit || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 || !routeActivationJSON(r.Header) {
		return zero, "", false
	}
	for name := range r.Header {
		switch http.CanonicalHeaderKey(name) {
		case "Content-Length", "Content-Type", "User-Agent", "Connection":
		default:
			return zero, "", false
		}
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, trialQueryLimit+1))
	defer clear(raw)
	var q trialDeliveryQuery
	if err != nil || len(raw) != int(r.ContentLength) || json.Unmarshal(raw, &q) != nil || q.Version != 1 {
		return zero, "", false
	}
	canonical, err := json.Marshal(q)
	defer clear(canonical)
	if err != nil || !bytes.Equal(raw, canonical) {
		return zero, "", false
	}
	return q.request(), identity.Hash(raw), true
}

// The length-prefixed header commits to this exact request. Keep the
// candidate out of JSON, immutable strings and general-purpose decoders.
// Enrollment must still independently verify the signed permit, current
// device, session, witness, baseline, authority and compiled content.
type trialDeliveryHeader struct {
	Version                  int              `json:"version"`
	QueryHash                string           `json:"queryHash"`
	AdmissionID              string           `json:"admissionId"`
	AdminIntentHash          string           `json:"adminIntentHash"`
	PreviewHash              string           `json:"previewHash"`
	TrialAuthorityUntilMs    int64            `json:"trialAuthorityUntilMs"`
	BaselineAuthorityUntilMs int64            `json:"baselineAuthorityUntilMs"`
	Permit                   string           `json:"permit"`
	Trial                    localtrial.Trial `json:"trial"`
	UntilMs                  int64            `json:"untilMs"`
}

func (trialDeliveryHeader) String() string     { return "trialDeliveryHeader([redacted])" }
func (h trialDeliveryHeader) GoString() string { return h.String() }
func trialReplyHeader(got enrollment.LocalTrialDeliveryResult, hash string) trialDeliveryHeader {
	r := got.Review
	return trialDeliveryHeader{1, hash, r.AdmissionID, r.AdminIntentHash, r.PreviewHash, r.TrialAuthorityUntilMs, r.BaselineAuthorityUntilMs,
		got.Permit, got.Trial, got.UntilMs}
}

func (h trialDeliveryHeader) matches(req enrollment.LocalTrialDeliveryRequest, hash string, at time.Time) bool {
	t := h.Trial
	return h.Version == 1 && h.QueryHash == hash && len(hash) == 43 && archiveAdmissionDigest(hash) &&
		len(h.AdmissionID) == 43 && archiveAdmissionDigest(h.AdmissionID) && len(h.PreviewHash) == 43 && archiveAdmissionDigest(h.PreviewHash) &&
		h.AdminIntentHash == req.AdminIntentHash && h.UntilMs > at.UnixMilli() && h.UntilMs <= min(req.UntilMs, t.TrialUntilMs) &&
		h.TrialAuthorityUntilMs > t.TrialUntilMs && h.TrialAuthorityUntilMs <= req.UntilMs &&
		h.BaselineAuthorityUntilMs > t.RestoreUntilMs && h.BaselineAuthorityUntilMs <= localtrial.MaxInteger &&
		len(h.Permit) > 0 && len(h.Permit) <= localtrial.MaxSignedBytes && t.Validate() == nil &&
		t.TrialID == req.TrialID && t.TargetDevice == req.TargetDevice && t.KeyThumbprint == req.KeyThumbprint &&
		t.ServiceAuthority == req.ServiceAuthority && t.SecurityEpoch == req.SecurityEpoch &&
		t.AuthorizationBinding == identity.Hash([]byte(req.KeyThumbprint+"\x00"+req.GrantHash)) &&
		t.BaselinePolicyRevision == req.BaselinePolicyRevision && t.BaselineEnvelopeHash == req.BaselineEnvelopeHash &&
		t.BaselineContentHash == req.BaselineContentHash
}

func (h trialDeliveryHeader) result(candidate []byte) enrollment.LocalTrialDeliveryResult {
	return enrollment.LocalTrialDeliveryResult{Trial: h.Trial, Permit: h.Permit, Candidate: candidate, UntilMs: h.UntilMs,
		Review: enrollment.LocalTrialDeliveryReview{AdmissionID: h.AdmissionID, AdminIntentHash: h.AdminIntentHash, PreviewHash: h.PreviewHash,
			TrialAuthorityUntilMs: h.TrialAuthorityUntilMs, BaselineAuthorityUntilMs: h.BaselineAuthorityUntilMs}}
}

func writeTrialReply(w http.ResponseWriter, h trialDeliveryHeader, data []byte, live func() bool) {
	raw, err := json.Marshal(h)
	defer clear(raw)
	if err != nil || len(raw) > trialHeaderLimit || localtrial.MatchCompiledCandidate(h.Trial, data) != nil || !live() {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(raw)))
	w.Header().Set("Content-Type", trialReadType)
	w.Header().Set("Content-Length", strconv.Itoa(len(size)+len(raw)+len(data)))
	w.WriteHeader(http.StatusOK)
	for _, part := range [][]byte{size[:], raw, data} {
		if !live() {
			return
		}
		if n, err := w.Write(part); err != nil || n != len(part) {
			return
		}
	}
}

func readTrialReply(resp *http.Response, req enrollment.LocalTrialDeliveryRequest, hash string, now func() time.Time) (enrollment.LocalTrialDeliveryResult, error) {
	var zero enrollment.LocalTrialDeliveryResult
	length := resp.ContentLength
	if length < 6 || length > 4+trialHeaderLimit+localtrial.MaxCandidateBytes || resp.StatusCode != http.StatusOK || resp.Uncompressed ||
		len(resp.TransferEncoding) != 0 || len(resp.Trailer) != 0 {
		return zero, enrollment.ErrUnavailable
	}
	for name := range resp.Header {
		switch http.CanonicalHeaderKey(name) {
		case "Content-Length", "Content-Type", "Date", "Connection", "Cache-Control":
		default:
			return zero, enrollment.ErrUnavailable
		}
	}
	for key, value := range map[string]string{"Content-Length": strconv.FormatInt(length, 10), "Content-Type": trialReadType, "Cache-Control": "no-store"} {
		if len(resp.Header.Values(key)) != 1 || resp.Header.Get(key) != value {
			return zero, enrollment.ErrUnavailable
		}
	}
	var size [4]byte
	if _, err := io.ReadFull(resp.Body, size[:]); err != nil {
		return zero, enrollment.ErrUnavailable
	}
	n := int64(binary.BigEndian.Uint32(size[:]))
	remaining := length - 4 - n
	if n < 1 || n > trialHeaderLimit || remaining < 1 || remaining > localtrial.MaxCandidateBytes {
		return zero, enrollment.ErrUnavailable
	}
	raw := make([]byte, n)
	defer clear(raw)
	var h trialDeliveryHeader
	if _, err := io.ReadFull(resp.Body, raw); err != nil || json.Unmarshal(raw, &h) != nil || !h.matches(req, hash, now()) {
		return zero, enrollment.ErrUnavailable
	}
	canonical, err := json.Marshal(h)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, raw) {
		return zero, enrollment.ErrUnavailable
	}
	data := make([]byte, remaining)
	keep := false
	defer func() {
		if !keep {
			clear(data)
		}
	}()
	if _, err := io.ReadFull(resp.Body, data); err != nil {
		return zero, enrollment.ErrUnavailable
	}
	var extra [1]byte
	nread, end := resp.Body.Read(extra[:])
	clear(extra[:])
	if nread != 0 || end != io.EOF || len(resp.Trailer) != 0 || localtrial.MatchCompiledCandidate(h.Trial, data) != nil || now().UnixMilli() >= h.UntilMs {
		return zero, enrollment.ErrUnavailable
	}
	keep = true
	return h.result(data), nil
}

// The dedicated listener binds only a verified reader router. It must
// have its own private ServeTLS listener, distinct from both signing stages
// and from the public Enrollment surface.
func NewLocalTrialDeliveryServer(router *LocalTrialRouter, clock func(context.Context) (time.Time, error), clientRoots *x509.CertPool, certificate tls.Certificate, clientPins ...[sha256.Size]byte) (*http.Server, error) {
	if router == nil || router.lookup == nil || router.open == nil || clock == nil || !trialPreparationSelf(certificate, clientPins...) {
		return nil, enrollment.ErrDenied
	}
	config, err := routeActivationPeer(clientRoots, certificate, clientPins...)
	if err != nil {
		return nil, enrollment.ErrDenied
	}
	config.ClientAuth = tls.RequireAndVerifyClientCert
	config.ClientCAs = clientRoots.Clone()
	return trialDeliveryListener(config, router, clock), nil
}

func trialDeliveryListener(config *tls.Config, source enrollment.LocalTrialDeliverySource, clock func(context.Context) (time.Time, error)) *http.Server {
	active := make(chan struct{}, 4)
	return &http.Server{TLSConfig: config, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 2 * time.Second, WriteTimeout: 13 * time.Second,
		IdleTimeout: 10 * time.Second, MaxHeaderBytes: 2048,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || config.VerifyConnection(*r.TLS) != nil ||
				r.Method != http.MethodPost || r.RequestURI != trialDeliveryReadPath {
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
			started := time.Now()
			ctx, stop := context.WithDeadline(r.Context(), started.Add(trialReadBudget))
			defer stop()
			req, hash, ok := readTrialQuery(r)
			if !ok {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			observed := time.Now()
			at, err := clock(ctx)
			if err != nil || ctx.Err() != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if !localTrialRouteRequest(req, at) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			deadline := observed.Add(time.UnixMilli(req.UntilMs).Sub(at))
			step, cancel := context.WithDeadline(ctx, deadline)
			defer cancel()
			current := func() time.Time { return at.Add(time.Since(observed)) }
			if !time.Now().Before(deadline) || step.Err() != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			result, err := source.DeliverLocalTrial(step, req, current())
			defer clear(result.Candidate)
			if err != nil || step.Err() != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			header := trialReplyHeader(result, hash)
			before := time.Now()
			after, err := clock(step)
			if err != nil || after.Before(at) || !header.matches(req, hash, after) || step.Err() != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			end := before.Add(time.UnixMilli(header.UntilMs).Sub(after))
			writeTrialReply(w, header, result.Candidate, func() bool {
				return step.Err() == nil && time.Now().Before(end) && current().UnixMilli() < header.UntilMs
			})
		})}
}

type trialDeliveryClient struct {
	endpoint string
	client   *http.Client
}

func (*trialDeliveryClient) String() string     { return "trialDeliveryClient([redacted])" }
func (c *trialDeliveryClient) GoString() string { return c.String() }

// The pinned reader never carries Enrollment's access token,
// upstream request, cookies, DPoP proof or database handle across this hop.
func NewLocalTrialDeliveryClient(origin string, serverRoots *x509.CertPool, certificate tls.Certificate, serverPin [sha256.Size]byte) (enrollment.LocalTrialDeliverySource, error) {
	if !trialPreparationSelf(certificate, serverPin) {
		return nil, enrollment.ErrDenied
	}
	endpoint, client, err := newPinnedActivationHTTPClient(origin, trialDeliveryReadPath, serverRoots, certificate, serverPin)
	if err != nil || endpoint != origin+trialDeliveryReadPath {
		return nil, enrollment.ErrDenied
	}
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		return nil, enrollment.ErrDenied
	}
	transport.DisableKeepAlives = true
	transport.ResponseHeaderTimeout = trialReadBudget
	client.Timeout = trialReadBudget
	return &trialDeliveryClient{endpoint, client}, nil
}

func (c *trialDeliveryClient) DeliverLocalTrial(ctx context.Context, req enrollment.LocalTrialDeliveryRequest, at time.Time) (enrollment.LocalTrialDeliveryResult, error) {
	var zero enrollment.LocalTrialDeliveryResult
	started := time.Now()
	if c == nil || c.client == nil || ctx == nil || ctx.Err() != nil || !localTrialRouteRequest(req, at) {
		return zero, enrollment.ErrDenied
	}
	bound := min(trialReadBudget, time.UnixMilli(req.UntilMs).Sub(at))
	step, cancel := context.WithDeadline(ctx, started.Add(bound))
	defer cancel()
	current := func() time.Time { return at.Add(time.Since(started)) }
	raw, err := json.Marshal(trialQuery(req))
	if err != nil || len(raw) > trialQueryLimit {
		return zero, enrollment.ErrDenied
	}
	// The request bytes contain commitments only. The HTTP transport can
	// continue reading this body briefly after its caller has returned.
	hash := identity.Hash(raw)
	r, err := http.NewRequestWithContext(step, http.MethodPost, c.endpoint, bytes.NewReader(raw))
	if err != nil {
		return zero, enrollment.ErrUnavailable
	}
	r.GetBody = nil
	r.Header.Set("Content-Type", "application/json")
	response, err := c.client.Do(r)
	if err != nil {
		return zero, enrollment.ErrUnavailable
	}
	got, readErr := readTrialReply(response, req, hash, current)
	closeErr := response.Body.Close()
	deadline, ok := step.Deadline()
	if readErr != nil || closeErr != nil || !ok || step.Err() != nil || !time.Now().Before(deadline) || current().UnixMilli() >= got.UntilMs {
		clear(got.Candidate)
		return zero, enrollment.ErrUnavailable
	}
	return got, nil
}
