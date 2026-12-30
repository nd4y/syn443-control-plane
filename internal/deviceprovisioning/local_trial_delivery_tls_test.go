package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

type deliveryTLSReader func(context.Context, enrollment.LocalTrialDeliveryRequest, time.Time) (enrollment.LocalTrialDeliveryResult, error)

func (f deliveryTLSReader) DeliverLocalTrial(ctx context.Context, req enrollment.LocalTrialDeliveryRequest, at time.Time) (enrollment.LocalTrialDeliveryResult, error) {
	return f(ctx, req, at)
}

func deliveryTLSClient(t *testing.T, origin string, roots *x509.CertPool, cert tls.Certificate, pin routeActivationPin) *trialDeliveryClient {
	t.Helper()
	source, err := NewLocalTrialDeliveryClient(origin, roots, cert, pin)
	if err != nil || source == nil {
		t.Fatal("could not bind delivery client")
	}
	return source.(*trialDeliveryClient)
}

func requireEmptyDeliveryRPC(t *testing.T, got enrollment.LocalTrialDeliveryResult, err, want error) {
	t.Helper()
	if err != want || got.Candidate != nil || got.Permit != "" || got.UntilMs != 0 ||
		got.Review != (enrollment.LocalTrialDeliveryReview{}) || got.Trial != (localtrial.Trial{}) {
		t.Fatal("unexpected error or partial delivery")
	}
}

func TestLocalTrialDeliveryTransportRequiresDistinctPinnedPeers(t *testing.T) {
	pki := newRouteActivationPKI(t)
	clock := func(context.Context) (time.Time, error) { return time.Now(), nil }
	router := &LocalTrialRouter{
		lookup: func(context.Context, enrollment.LocalTrialDeliveryRequest, time.Time) (localTrialDestination, error) {
			return localTrialDestination{}, enrollment.ErrDenied
		},
		open: func(context.Context, string) (*LocalTrialDelivery, error) { return nil, enrollment.ErrDenied },
	}
	for _, partial := range []*LocalTrialRouter{nil, {open: router.open}, {lookup: router.lookup}} {
		if s, err := NewLocalTrialDeliveryServer(partial, clock, pki.roots, pki.server, pki.clientPin); s != nil || err != enrollment.ErrDenied {
			t.Fatal("accepted incomplete reader")
		}
	}
	if s, err := NewLocalTrialDeliveryServer(router, nil, pki.roots, pki.server, pki.clientPin); s != nil || err != enrollment.ErrDenied {
		t.Fatal("missing independent clock")
	}
	for _, pins := range [][]routeActivationPin{nil, {{}}, {pki.serverPin}, {pki.clientPin, pki.serverPin}, {pki.clientPin, pki.clientPin}} {
		if s, err := NewLocalTrialDeliveryServer(router, clock, pki.roots, pki.server, pins...); s != nil || err != enrollment.ErrDenied {
			t.Fatal("accepted missing, repeated or shared pin")
		}
	}
	s, err := NewLocalTrialDeliveryServer(router, clock, pki.roots, pki.server, pki.clientPin)
	if err != nil || s == nil || s.TLSConfig == nil || s.TLSConfig.MinVersion != tls.VersionTLS13 ||
		!s.TLSConfig.SessionTicketsDisabled || s.TLSConfig.ClientAuth != tls.RequireAndVerifyClientCert || s.TLSConfig.ClientCAs == nil {
		t.Fatal("reader not bound to mutual authentication")
	}
	const origin = "https://reader.example.invalid"
	for _, bad := range []struct {
		origin string
		cert   tls.Certificate
		pin    routeActivationPin
	}{
		{origin, tls.Certificate{}, pki.serverPin}, {origin, pki.client, pki.clientPin}, {origin, pki.client, routeActivationPin{}},
		{"http://reader.example.invalid", pki.client, pki.serverPin}, {origin + trialPrepareCONFIG, pki.client, pki.serverPin},
		{origin + "?", pki.client, pki.serverPin}, {"https://caller@reader.example.invalid", pki.client, pki.serverPin},
	} {
		if c, err := NewLocalTrialDeliveryClient(bad.origin, pki.roots, bad.cert, bad.pin); c != nil || err != enrollment.ErrDenied {
			t.Fatal("accepted ambiguous reader or invalid credential")
		}
	}
	c := deliveryTLSClient(t, origin, pki.roots, pki.client, pki.serverPin)
	tr := c.client.Transport.(*http.Transport)
	if tr.Proxy != nil || !tr.DisableCompression || !tr.DisableKeepAlives || tr.TLSClientConfig.InsecureSkipVerify ||
		tr.TLSClientConfig.MinVersion != tls.VersionTLS13 || c.client.Jar != nil || c.client.Timeout != trialReadBudget {
		t.Fatal("delivery could reuse state or forward outside the pinned hop")
	}
}

func TestLocalTrialDeliveryTransportChecksEachCredentialAndRole(t *testing.T) {
	caller, owner := newRouteActivationPKI(t), newRouteActivationPKI(t)
	cfg, err := routeActivationPeer(caller.roots, owner.server, caller.clientPin)
	if err != nil {
		t.Fatal("could not bind delivery peer")
	}
	cfg.ClientAuth, cfg.ClientCAs = tls.RequireAndVerifyClientCert, caller.roots.Clone()
	at := time.UnixMilli(1800000000000)
	req, want := deliveryFixture(t, at)
	defer clear(want.Candidate)
	remote := at.Add(time.Second)
	var calls atomic.Int32
	reader := deliveryTLSReader(func(ctx context.Context, q enrollment.LocalTrialDeliveryRequest, seen time.Time) (enrollment.LocalTrialDeliveryResult, error) {
		end, ok := ctx.Deadline()
		if calls.Add(1) != 1 || q != req || !ok || ctx.Err() != nil || time.Until(end) > trialReadBudget || seen.Before(remote) {
			return enrollment.LocalTrialDeliveryResult{}, enrollment.ErrDenied
		}
		got := want
		got.Candidate = bytes.Clone(want.Candidate)
		return got, nil
	})
	service := trialDeliveryListener(cfg, reader, func(context.Context) (time.Time, error) { return remote, nil })
	server := httptest.NewUnstartedServer(service.Handler)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = cfg
	server.StartTLS()
	defer server.Close()
	open := func() *trialDeliveryClient {
		return deliveryTLSClient(t, server.URL, owner.roots, caller.client, owner.serverPin)
	}
	got, err := open().DeliverLocalTrial(t.Context(), req, at)
	defer clear(got.Candidate)
	if err != nil || got.Permit != want.Permit || got.Trial != want.Trial || got.Review != want.Review ||
		got.UntilMs != want.UntilMs || !bytes.Equal(got.Candidate, want.Candidate) {
		t.Fatal("pinned reader did not return the exact committed result")
	}
	missing := open()
	missing.client.Transport.(*http.Transport).TLSClientConfig.Certificates = nil
	config, policy := open(), open()
	config.endpoint, policy.endpoint = server.URL+trialPrepareCONFIG, server.URL+trialPreparePOLICY
	for _, c := range []*trialDeliveryClient{
		missing, config, policy,
		deliveryTLSClient(t, server.URL, owner.roots, caller.control, owner.serverPin),
		deliveryTLSClient(t, server.URL, owner.roots, caller.unrelated, owner.serverPin),
		deliveryTLSClient(t, server.URL, caller.roots, caller.client, owner.serverPin),
		deliveryTLSClient(t, server.URL, owner.roots, caller.client, caller.serverPin),
	} {
		bad, err := c.DeliverLocalTrial(t.Context(), req, at)
		requireEmptyDeliveryRPC(t, bad, err, enrollment.ErrUnavailable)
	}
	if calls.Load() != 1 {
		t.Fatal("unauthenticated or wrong-role request reached the reader")
	}
}

// For synchronous cancellation and wipe checks, re-use the verified client
// chain with a recorder. The preceding test exercises the actual handshake.
func deliveryTLSPost(t *testing.T, pki routeActivationPKI, req enrollment.LocalTrialDeliveryRequest) *http.Request {
	t.Helper()
	raw := deliveryFixtureJSON(t, trialQuery(req))
	chains, err := pki.client.Leaf.Verify(x509.VerifyOptions{Roots: pki.roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		t.Fatal("verify test caller")
	}
	r := httptest.NewRequest(http.MethodPost, trialDeliveryReadPath, bytes.NewReader(raw))
	r.Header.Set("Content-Type", "application/json")
	r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{pki.client.Leaf}, VerifiedChains: chains}
	return r
}

func TestLocalTrialDeliveryTransportRejectsForwardedRequests(t *testing.T) {
	pki := newRouteActivationPKI(t)
	cfg, err := routeActivationPeer(pki.roots, pki.server, pki.clientPin)
	if err != nil {
		t.Fatal("bind caller")
	}
	at := time.UnixMilli(1800000000000)
	req := trialRouterRequest(at)
	clocks := 0
	service := trialDeliveryListener(cfg, nil, func(context.Context) (time.Time, error) {
		clocks++
		return time.Time{}, enrollment.ErrDenied
	})
	for _, mode := range []string{"plaintext", "old-tls", "no-chain", "no-peer", "get", "query",
		"Authorization", "DPoP", "Cookie", "X-Forwarded-For", "Content-Encoding"} {
		t.Run(mode, func(t *testing.T) {
			r := deliveryTLSPost(t, pki, req)
			code := http.StatusNotFound
			switch mode {
			case "plaintext":
				r.TLS = nil
			case "old-tls":
				r.TLS.Version = tls.VersionTLS12
			case "no-chain":
				r.TLS.VerifiedChains = nil
			case "no-peer":
				r.TLS.PeerCertificates = nil
			case "get":
				r.Method = http.MethodGet
			case "query":
				r.RequestURI += "?"
				r.URL.ForceQuery = true
			default:
				r.Header.Set(mode, "synthetic")
				code = http.StatusBadRequest
			}
			w := httptest.NewRecorder()
			service.Handler.ServeHTTP(w, r)
			if clocks != 0 || w.Code != code || w.Body.Len() != 0 || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("request was not rejected with an empty private response")
			}
		})
	}
}

func TestLocalTrialDeliveryTransportRechecksReaderClockAndErasesCandidate(t *testing.T) {
	pki := newRouteActivationPKI(t)
	cfg, err := routeActivationPeer(pki.roots, pki.server, pki.clientPin)
	if err != nil {
		t.Fatal("bind caller")
	}
	at := time.UnixMilli(1800000000000)
	for _, mode := range []string{"ok", "expired-query", "no-clock", "source-error", "cancel", "rollback", "expired-reply", "lost-clock", "cancel-final"} {
		t.Run(mode, func(t *testing.T) {
			req, result := deliveryFixture(t, at)
			defer clear(result.Candidate)
			original := bytes.Clone(result.Candidate)
			defer clear(original)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			reads, clocks := 0, 0
			reader := deliveryTLSReader(func(step context.Context, q enrollment.LocalTrialDeliveryRequest, seen time.Time) (enrollment.LocalTrialDeliveryResult, error) {
				reads++
				if q != req || clocks != 1 || seen.Before(at) || step.Err() != nil {
					t.Fatal("unexpected projection or clock")
				}
				if mode == "cancel" {
					cancel()
				}
				if mode == "source-error" {
					return result, enrollment.ErrDenied
				}
				return result, nil
			})
			clock := func(context.Context) (time.Time, error) {
				clocks++
				if reads == 0 {
					switch mode {
					case "no-clock":
						return time.Time{}, enrollment.ErrUnavailable
					case "expired-query":
						return time.UnixMilli(req.UntilMs), nil
					}
				} else {
					switch mode {
					case "rollback":
						return at.Add(-time.Millisecond), nil
					case "expired-reply":
						return time.UnixMilli(result.UntilMs), nil
					case "lost-clock":
						return time.Time{}, enrollment.ErrUnavailable
					case "cancel-final":
						cancel()
					}
				}
				return at, nil
			}
			w := httptest.NewRecorder()
			defer func() { clear(w.Body.Bytes()) }()
			trialDeliveryListener(cfg, reader, clock).Handler.ServeHTTP(w, deliveryTLSPost(t, pki, req).WithContext(ctx))
			if w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("cacheable delivery")
			}
			code := http.StatusServiceUnavailable
			switch mode {
			case "expired-query", "no-clock":
				if mode == "expired-query" {
					code = http.StatusBadRequest
				}
				if reads != 0 || clocks != 1 || !bytes.Equal(result.Candidate, original) {
					t.Fatal("opened reader without a valid clock and request")
				}
			default:
				if reads != 1 || !bytes.Equal(result.Candidate, make([]byte, len(original))) {
					t.Fatal("retried or retained the reader buffer")
				}
				if mode != "cancel" && mode != "source-error" && clocks != 2 {
					t.Fatal("missing independent clock recheck")
				}
				if mode == "ok" {
					if w.Code != http.StatusOK || !bytes.HasSuffix(w.Body.Bytes(), original) {
						t.Fatal("valid response missing")
					}
					return
				}
			}
			if w.Code != code || w.Body.Len() != 0 {
				t.Fatal("uncertain reader returned content")
			}
		})
	}
}

func TestLocalTrialDeliveryTransportForbidsRedirectsAndReplay(t *testing.T) {
	pki := newRouteActivationPKI(t)
	at := time.UnixMilli(1800000000000)
	req, result := deliveryFixture(t, at)
	defer clear(result.Candidate)
	query := deliveryFixtureJSON(t, trialQuery(req))
	defer clear(query)
	const origin = "https://reader.example.invalid"
	for _, mode := range []string{"cancelled", "expired", "lost", "redirect", "preserve-post", "Location", "Set-Cookie", "WWW-Authenticate", "Content-Encoding"} {
		t.Run(mode, func(t *testing.T) {
			client := deliveryTLSClient(t, origin, pki.roots, pki.client, pki.serverPin)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			now := at
			if mode == "cancelled" {
				cancel()
			}
			if mode == "expired" {
				now = time.UnixMilli(req.UntilMs)
			}
			reply, _ := deliveryTLSReply(t, query, result)
			calls := 0
			client.client.Transport = preparationReplyFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				if calls != 1 || r.Body == nil {
					t.Fatal("replayed delivery request")
				}
				defer r.Body.Close()
				raw, err := io.ReadAll(r.Body)
				defer clear(raw)
				end, ok := r.Context().Deadline()
				if r.Method != http.MethodPost || r.URL.String() != origin+"/internal/local-trial/v1/read" ||
					r.GetBody != nil || len(r.Header) != 1 || r.Header.Get("Content-Type") != "application/json" ||
					err != nil || !bytes.Equal(raw, query) || !ok || time.Until(end) > trialReadBudget {
					t.Fatal("unexpected replay, credential, payload or destination")
				}
				if mode == "lost" {
					return nil, io.ErrUnexpectedEOF
				}
				reply.Request = r
				switch mode {
				case "redirect", "preserve-post":
					reply.StatusCode = http.StatusFound
					if mode == "preserve-post" {
						reply.StatusCode = http.StatusTemporaryRedirect
					}
					reply.Header.Set("Location", "https://other.example.invalid/")
				default:
					reply.Header.Set(mode, "synthetic")
				}
				return reply, nil
			})
			got, err := client.DeliverLocalTrial(ctx, req, now)
			if mode == "cancelled" || mode == "expired" {
				requireEmptyDeliveryRPC(t, got, err, enrollment.ErrDenied)
				if calls != 0 {
					t.Fatal("issued request without a live caller")
				}
				return
			}
			requireEmptyDeliveryRPC(t, got, err, enrollment.ErrUnavailable)
			if calls != 1 {
				t.Fatal("unexpected request count")
			}
		})
	}
}

func deliveryTLSReply(t *testing.T, query []byte, result enrollment.LocalTrialDeliveryResult) (*http.Response, *deliveryFixtureBody) {
	t.Helper()
	header := deliveryFixtureJSON(t, trialReplyHeader(result, identity.Hash(query)))
	defer clear(header)
	frame := deliveryFixtureFrame(header, result.Candidate)
	t.Cleanup(func() { clear(frame) })
	return deliveryFixtureResponse(frame, len(frame))
}

type deliveryTLSBody struct {
	io.Reader
	close func() error
}

func (b deliveryTLSBody) Close() error { return b.close() }

func TestLocalTrialDeliveryTransportRevokesAfterBodyClose(t *testing.T) {
	pki := newRouteActivationPKI(t)
	for _, mode := range []string{"ok", "cancel", "close-error", "expired"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				req, result := deliveryFixture(t, time.Now())
				defer clear(result.Candidate)
				now := time.UnixMilli(result.UntilMs - 1000)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				client := deliveryTLSClient(t, "https://reader.example.invalid", pki.roots, pki.client, pki.serverPin)
				query := deliveryFixtureJSON(t, trialQuery(req))
				defer clear(query)
				reply, body := deliveryTLSReply(t, query, result)
				calls, closes := 0, 0
				reply.Body = deliveryTLSBody{body, func() error {
					closes++
					if len(body.writes) != 3 || !bytes.Equal(body.writes[2], result.Candidate) {
						t.Fatal("test did not reach a complete read before close")
					}
					switch mode {
					case "cancel":
						cancel()
					case "close-error":
						return io.ErrClosedPipe
					case "expired":
						// Only the returned authority expires. Both the RPC and query are still live.
						time.Sleep(time.Second)
					}
					return nil
				}}
				client.client.Transport = preparationReplyFunc(func(r *http.Request) (*http.Response, error) {
					calls++
					defer r.Body.Close()
					raw, err := io.ReadAll(r.Body)
					defer clear(raw)
					if err != nil || calls != 1 || !bytes.Equal(raw, query) {
						t.Fatal("unexpected read or retry")
					}
					reply.Request = r
					return reply, nil
				})
				got, err := client.DeliverLocalTrial(ctx, req, now)
				defer clear(got.Candidate)
				if calls != 1 || closes != 1 {
					t.Fatal("delivery did not close exactly one response")
				}
				if mode == "ok" {
					if err != nil || !bytes.Equal(got.Candidate, result.Candidate) {
						t.Fatal("valid response lost")
					}
					return
				}
				requireEmptyDeliveryRPC(t, got, err, enrollment.ErrUnavailable)
				if !bytes.Equal(body.writes[2], make([]byte, len(result.Candidate))) {
					t.Fatal("revoked client bytes not cleared")
				}
			})
		})
	}
}
