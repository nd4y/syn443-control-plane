package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/trialnode"
)

func TestLocalTrialReaderStartupCommandIsExplicitAndRedacted(t *testing.T) {
	const unavailable = "trial_reader_unavailable\n"
	missing := filepath.Join(t.TempDir(), "synthetic-private-reader")
	for _, test := range []struct {
		name          string
		args          []string
		path          string
		code, lookups int
		output        string
	}{
		{"disabled", nil, "", 0, 1, ""},
		{"unknown-argument", []string{missing}, "", 2, 0, unavailable},
		{"missing-file", nil, missing, 1, 1, unavailable},
		{"noncanonical", nil, "relative-reader", 1, 1, unavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			lookups := 0
			getenv := func(key string) string {
				lookups++
				if key != "SYN443_LOCAL_TRIAL_DELIVERY_FILE" {
					t.Fatal("reader consulted an unrelated environment setting")
				}
				return test.path
			}
			var out bytes.Buffer
			if code := command(t.Context(), test.args, getenv, &out); code != test.code || out.String() != test.output || lookups != test.lookups {
				t.Fatal("wrong reader exit, output or environment access")
			}
		})
	}
	if err := runReader(t.Context(), func(string) string { return "" }, nil, nil, nil, nil); err != nil {
		t.Fatal("disabled command required startup dependencies")
	}
}

func TestLocalTrialReaderStartupStopsBeforeOpenOnInvalidInput(t *testing.T) {
	f := newReaderFixture(t)
	for _, mode := range []string{"canceled", "missing-environment", "missing-read", "missing-clock", "missing-opener", "missing-listen", "invalid-time", "wrong-purpose", "canceled-read"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			getenv := func(string) string { return f.path }
			now := func() time.Time { return f.now }
			reads := 0
			read := func(p string, limit int64) ([]byte, error) {
				reads++
				raw, err := enrollment.PrivateFile(p, limit)
				if mode == "canceled-read" && p == f.cfg.ControlFile {
					cancel()
				}
				return raw, err
			}
			open := func(context.Context, *trialnode.Installation, catalog.RuntimeConfig, func(context.Context) (time.Time, error)) (*http.Server, func(), error) {
				t.Fatal("opened before validating inputs")
				return nil, nil, nil
			}
			listen := func(context.Context, string, string) (net.Listener, error) {
				t.Fatal("bound before validating inputs")
				return nil, nil
			}
			switch mode {
			case "canceled":
				cancel()
			case "missing-environment":
				getenv = nil
			case "missing-read":
				read = nil
			case "missing-clock":
				now = nil
			case "missing-opener":
				open = nil
			case "missing-listen":
				listen = nil
			case "invalid-time":
				now = func() time.Time { return time.Time{} }
			case "wrong-purpose":
				bad := f.cfg
				bad.Purpose = "config"
				readerFixtureJSON(t, f.path, bad)
				defer readerFixtureJSON(t, f.path, f.cfg)
			}
			err := runReader(ctx, getenv, read, now, open, listen)
			if err != identity.ErrInvalid {
				t.Fatal("invalid input did not fail closed")
			}
			switch mode {
			case "wrong-purpose":
				if reads != 1 {
					t.Fatal("unexpected dependent file read")
				}
			case "canceled-read":
				if ctx.Err() == nil {
					t.Fatal("cancellation path not reached")
				}
			default:
				if reads != 0 {
					t.Fatal("unnecessary input read")
				}
			}
		})
	}
}

// The opener owns its database checks. Supply an otherwise usable TLS server
// so a missed post-open check is observable at the bind boundary.
func readerStartupServer(i *trialnode.Installation) *http.Server {
	return &http.Server{
		Handler: http.NotFoundHandler(),
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{i.Server},
			ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: i.ClientRoots, SessionTicketsDisabled: true,
			VerifyConnection: func(tls.ConnectionState) error { return identity.ErrInvalid },
		},
	}
}

func TestLocalTrialReaderStartupRechecksTrustBeforeListening(t *testing.T) {
	f := newReaderFixture(t)
	for _, mode := range []string{"partial-error", "missing-server", "missing-release", "canceled", "expired", "clock-rollback", "revoked-epoch", "incomplete-mtls"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			at := f.now
			opens, releases := 0, 0
			open := func(start context.Context, i *trialnode.Installation, c catalog.RuntimeConfig, clock func(context.Context) (time.Time, error)) (*http.Server, func(), error) {
				opens++
				if i.Publisher.Database != f.runtime.Database || c.Database != f.control.Database || c.EncryptionKey != f.runtime.Configuration.SourceEncryptionKey {
					t.Fatal("opener received the wrong connection or source key")
				}
				if got, err := clock(start); err != nil || !got.Equal(f.now) {
					t.Fatal("opener clock unavailable")
				}
				server := readerStartupServer(i)
				release := func() { releases++ }
				switch mode {
				case "partial-error":
					return server, release, errors.New("synthetic private failure")
				case "missing-server":
					return nil, release, nil
				case "missing-release":
					return server, nil, nil
				case "canceled":
					cancel()
				case "expired":
					at = i.Server.Leaf.NotAfter
				case "clock-rollback":
					at = at.Add(-time.Millisecond)
				case "revoked-epoch":
					readerFixtureWrite(t, f.runtime.SupportStatusEpochFile, []byte("0\n"))
				case "incomplete-mtls":
					server.TLSConfig.ClientAuth = tls.NoClientCert
				}
				return server, release, nil
			}
			if mode == "revoked-epoch" {
				defer readerFixtureWrite(t, f.runtime.SupportStatusEpochFile, []byte("7\n"))
			}
			listen := func(context.Context, string, string) (net.Listener, error) {
				t.Fatal("invalid startup reached bind")
				return nil, nil
			}
			err := runReader(ctx, func(string) string { return f.path }, enrollment.PrivateFile, func() time.Time { return at }, open, listen)
			expected := 1
			if mode == "missing-release" {
				expected = 0
			}
			if err != identity.ErrInvalid || opens != 1 || releases != expected {
				t.Fatal("invalid late startup or wrong release count")
			}
		})
	}
}

type readerStartupListener struct {
	addr                      net.Addr
	closed                    chan struct{}
	accepts, returned, closes atomic.Int32
	onAccept                  func()
}

func (l *readerStartupListener) Addr() net.Addr { return l.addr }
func (l *readerStartupListener) Close() error {
	if l.closes.Add(1) == 1 {
		close(l.closed)
	}
	return nil
}
func (l *readerStartupListener) Accept() (net.Conn, error) {
	l.accepts.Add(1)
	defer l.returned.Add(1)
	if l.onAccept != nil {
		l.onAccept()
	}
	return nil, net.ErrClosed
}

func TestLocalTrialReaderStartupReleasesAfterListenerShutdown(t *testing.T) {
	f := newReaderFixture(t)
	for _, mode := range []string{"partial-bind", "late-bind", "accept-error", "graceful-stop"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			l := &readerStartupListener{addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 29943}, closed: make(chan struct{})}
			if mode == "graceful-stop" {
				l.onAccept = func() {
					cancel()
					select {
					case <-l.closed:
					case <-time.After(5 * time.Second):
						t.Error("server shutdown did not close the listener")
					}
				}
			}
			opens, binds, releases := 0, 0, 0
			var startup context.Context
			var server *http.Server
			at := f.now
			open := func(start context.Context, i *trialnode.Installation, _ catalog.RuntimeConfig, _ func(context.Context) (time.Time, error)) (*http.Server, func(), error) {
				opens++
				startup = start
				if _, bounded := start.Deadline(); !bounded || start.Err() != nil {
					t.Fatal("unbounded or canceled startup")
				}
				at = i.Server.Leaf.NotAfter.Add(-time.Millisecond)
				server = readerStartupServer(i)
				return server, func() {
					if l.closes.Load() != 1 || l.returned.Load() != l.accepts.Load() {
						t.Error("released before listener shutdown")
					}
					releases++
				}, nil
			}
			listen := func(bind context.Context, network, address string) (net.Listener, error) {
				binds++
				if _, bounded := bind.Deadline(); !bounded || bind.Err() != nil || opens != 1 || releases != 0 ||
					startup.Err() == nil || network != "tcp" || address != f.cfg.Node.Listen || address != l.addr.String() {
					t.Fatal("incorrect bind order, lifetime or address")
				}
				switch mode {
				case "partial-bind":
					return l, errors.New("synthetic bind failure")
				case "late-bind":
					cancel()
				}
				return l, nil
			}
			err := runReader(ctx, func(string) string { return f.path }, enrollment.PrivateFile, func() time.Time { return at }, open, listen)
			if opens != 1 || binds != 1 || releases != 1 || l.closes.Load() != 1 {
				t.Fatal("startup retried or lost resource ownership")
			}
			var expectedAccepts int32
			if mode == "accept-error" || mode == "graceful-stop" {
				expectedAccepts = 1
			}
			if l.accepts.Load() != expectedAccepts {
				t.Fatal("unexpected accept count")
			}
			if mode == "graceful-stop" {
				if err != nil || ctx.Err() == nil || server.BaseContext == nil || server.BaseContext(l) != ctx {
					t.Fatal("wrong service context or shutdown status")
				}
			} else if err != identity.ErrInvalid {
				t.Fatal("listener failure not normalized")
			}
		})
	}
}
