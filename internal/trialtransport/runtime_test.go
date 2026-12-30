package trialtransport

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestTrialRuntimeClockBoundsAndCancellation(t *testing.T) {
	at := time.UnixMilli(1)
	calls := 0
	var during func()
	clock := Clock(func() time.Time {
		calls++
		if during != nil {
			during()
		}
		return at
	})
	check := func(ctx context.Context, valid bool) {
		t.Helper()
		value, err := clock(ctx)
		if valid && (err != nil || !value.Equal(at)) || !valid && (err != identity.ErrInvalid || !value.IsZero()) {
			t.Fatal("unexpected clock acceptance or error")
		}
	}
	if v, err := Clock(nil)(t.Context()); !v.IsZero() || err != identity.ErrInvalid {
		t.Fatal("nil source accepted")
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	check(nil, false)
	check(canceled, false)
	if calls != 0 {
		t.Fatal("read an unavailable clock")
	}
	at = at.Add(-time.Nanosecond)
	check(t.Context(), false)
	at = time.UnixMilli(1)
	check(t.Context(), true)
	at = time.UnixMilli(10)
	check(t.Context(), true)
	at = time.UnixMilli(8)
	check(t.Context(), false)
	at = time.UnixMilli(9)
	check(t.Context(), false)
	at = time.UnixMilli(11)
	interrupted, stop := context.WithCancel(t.Context())
	defer stop()
	during = stop
	check(interrupted, false)
	during = nil
	at = time.UnixMilli(10)
	check(t.Context(), true)
	at = time.UnixMilli((1<<53 - 1) - 900_000)
	check(t.Context(), true)
	at = at.Add(time.Nanosecond)
	check(t.Context(), false)
}

func TestTrialRuntimePrivateListenRequiresCanonicalLiteral(t *testing.T) {
	private := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), 443).String()
	for _, address := range []string{"127.0.0.1:1", "[::1]:65535", private, "[fd00::1]:443"} {
		if !PrivateListen(address) {
			t.Fatal("private IP literal rejected")
		}
	}
	for _, address := range []string{"", "localhost:443", ":443", "127.0.0.1", "127.0.0.1:0", "127.0.0.1:0443",
		"0.0.0.0:443", "[::]:443", "192.0.2.1:443", "[::ffff:127.0.0.1]:443", "[::1%lo]:443", "[fd00:0::1]:443"} {
		if PrivateListen(address) {
			t.Fatal("unbounded, public or ambiguous bind accepted")
		}
	}
}

const runtimeAddress = "127.0.0.1:18443"

func runtimeServer(t *testing.T) *http.Server {
	t.Helper()
	f := newTrialTLSFiles(t, x509.ExtKeyUsageServerAuth, nil)
	roots, pair, err := ServerTLS(t.Context(), f.read, f.paths[0], f.paths[1], f.paths[2], f.now, sha256.Sum256([]byte("synthetic client")))
	if err != nil {
		t.Fatal("server fixture", err)
	}
	return &http.Server{
		Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("unexpected request") }),
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair},
			ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, SessionTicketsDisabled: true,
			VerifyConnection: func(tls.ConnectionState) error { return identity.ErrInvalid },
		},
	}
}

func TestTrialRuntimeRejectsIncompleteMTLSBeforeBind(t *testing.T) {
	server := runtimeServer(t)
	listen := func(context.Context, string, string) (net.Listener, error) {
		t.Error("bound a socket before all startup checks")
		return nil, nil
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if ServePrivate(nil, runtimeAddress, server, listen) != identity.ErrInvalid ||
		ServePrivate(canceled, runtimeAddress, server, listen) != identity.ErrInvalid ||
		ServePrivate(t.Context(), "0.0.0.0:443", server, listen) != identity.ErrInvalid ||
		ServePrivate(t.Context(), runtimeAddress, nil, listen) != identity.ErrInvalid ||
		ServePrivate(t.Context(), runtimeAddress, server, nil) != identity.ErrInvalid {
		t.Fatal("invalid startup accepted")
	}
	for name, damage := range map[string]func(*http.Server){
		"nil-handler":       func(s *http.Server) { s.Handler = nil },
		"typed-nil":         func(s *http.Server) { s.Handler = http.HandlerFunc(nil) },
		"default-mux":       func(s *http.Server) { s.Handler = http.DefaultServeMux },
		"no-tls":            func(s *http.Server) { s.TLSConfig = nil },
		"old-tls":           func(s *http.Server) { s.TLSConfig.MinVersion = tls.VersionTLS12 },
		"no-client":         func(s *http.Server) { s.TLSConfig.ClientAuth = tls.NoClientCert },
		"optional-client":   func(s *http.Server) { s.TLSConfig.ClientAuth = tls.VerifyClientCertIfGiven },
		"unverified-client": func(s *http.Server) { s.TLSConfig.ClientAuth = tls.RequireAnyClientCert },
		"no-client-roots":   func(s *http.Server) { s.TLSConfig.ClientCAs = nil },
		"empty-roots":       func(s *http.Server) { s.TLSConfig.ClientCAs = x509.NewCertPool() },
		"no-pin":            func(s *http.Server) { s.TLSConfig.VerifyConnection = nil },
		"tickets":           func(s *http.Server) { s.TLSConfig.SessionTicketsDisabled = false },
		"dynamic-tls": func(s *http.Server) {
			s.TLSConfig.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) { return nil, nil }
		},
		"dynamic-key": func(s *http.Server) {
			s.TLSConfig.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return nil, nil }
		},
		"no-identity": func(s *http.Server) { s.TLSConfig.Certificates = nil },
		"bad-der":     func(s *http.Server) { s.TLSConfig.Certificates[0].Certificate = [][]byte{{1}} },
		"missing-key": func(s *http.Server) { s.TLSConfig.Certificates[0].PrivateKey = nil },
		"wrong-key": func(s *http.Server) {
			s.TLSConfig.Certificates[0].PrivateKey = server.TLSConfig.Certificates[0].PrivateKey
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := runtimeServer(t)
			damage(s)
			if err := ServePrivate(t.Context(), runtimeAddress, s, listen); err != identity.ErrInvalid {
				t.Fatal("invalid mTLS setup accepted")
			}
		})
	}
}

// No socket or TLS client is needed to exercise listener ownership.
type runtimeListener struct {
	addr          net.Addr
	calls, closes atomic.Int32
	closed        chan struct{}
	onAccept      func()
}

func newRuntimeListener() *runtimeListener {
	return &runtimeListener{addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 18443}, closed: make(chan struct{})}
}

func (l *runtimeListener) Addr() net.Addr { return l.addr }
func (l *runtimeListener) Close() error {
	if l.closes.Add(1) == 1 {
		close(l.closed)
	}
	return nil
}
func (l *runtimeListener) Accept() (net.Conn, error) {
	l.calls.Add(1)
	if l.onAccept != nil {
		l.onAccept()
		return nil, net.ErrClosed
	}
	return nil, errors.New("synthetic accept failure")
}

func TestTrialRuntimeRejectsInvalidOrLateListener(t *testing.T) {
	for _, name := range []string{"typed-nil", "nil", "partial", "canceled", "missing-address", "changed-address", "wrong-network", "changed-server", "accept-error"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			server, l := runtimeServer(t), newRuntimeListener()
			var expectedAccepts int32
			expectedCloses := int32(1)
			binds := 0
			err := ServePrivate(ctx, runtimeAddress, server, func(bind context.Context, network, address string) (net.Listener, error) {
				binds++
				if deadline, ok := bind.Deadline(); !ok || time.Until(deadline) > 2*time.Second || bind.Err() != nil || network != "tcp" || address != runtimeAddress {
					t.Fatal("unexpected bind parameters")
				}
				switch name {
				case "typed-nil":
					expectedCloses = 0
					return (*runtimeListener)(nil), nil
				case "nil":
					expectedCloses = 0
					return nil, nil
				case "partial":
					return l, errors.New("synthetic bind failure")
				case "canceled":
					cancel()
				case "missing-address":
					l.addr = (*net.TCPAddr)(nil)
				case "changed-address":
					l.addr.(*net.TCPAddr).Port++
				case "wrong-network":
					l.addr = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 18443}
				case "changed-server":
					server.TLSConfig.ClientAuth = tls.NoClientCert
				case "accept-error":
					expectedAccepts = 1
				}
				return l, nil
			})
			if err != identity.ErrInvalid || binds != 1 || l.calls.Load() != expectedAccepts || l.closes.Load() != expectedCloses {
				t.Fatal("unexpected bind, accept, error disclosure or listener ownership")
			}
		})
	}
}

func TestTrialRuntimeClosesOwnedListenerOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	server, l := runtimeServer(t), newRuntimeListener()
	l.onAccept = func() {
		cancel()
		select {
		case <-l.closed:
		case <-time.After(5 * time.Second):
			t.Error("shutdown did not unblock accept")
		}
	}
	err := ServePrivate(ctx, runtimeAddress, server, func(context.Context, string, string) (net.Listener, error) { return l, nil })
	if err != nil || l.calls.Load() != 1 || l.closes.Load() != 1 || server.BaseContext(l) != ctx ||
		server.ErrorLog == nil || server.ErrorLog.Writer() != io.Discard {
		t.Fatal("unexpected shutdown, logging or request context")
	}
}
