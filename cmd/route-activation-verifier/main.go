package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
)

var errUnavailable = errors.New("route_activation_unavailable")

// This clock never updates identity_clock. The SQL adapter separately rejects
// a durable floor ahead of this process, and every operation advances deadlines.
func ownedClock(now func() time.Time) enrollment.RouteDiagnosticActivationClock {
	var mu sync.Mutex
	var last time.Time
	return func(ctx context.Context) (time.Time, error) {
		if ctx == nil || ctx.Err() != nil || now == nil {
			return time.Time{}, errUnavailable
		}
		mu.Lock()
		defer mu.Unlock()
		at := now()
		if ctx.Err() != nil || at.Before(time.UnixMilli(1)) || at.After(time.UnixMilli(contract.MaxInteger-900000)) || !last.IsZero() && at.UnixMilli() < last.UnixMilli() {
			return time.Time{}, errUnavailable
		}
		last = at
		return at, nil
	}
}

type runtime struct {
	verifier  deviceprovisioning.RouteDiagnosticActivationVerifier
	inspector deviceprovisioning.RouteDiagnosticActivationInspector
	close     func() error
}
type factory func(context.Context, *prepared, enrollment.RouteDiagnosticActivationClock) (runtime, error)
type listenerFactory func(context.Context, string, string) (net.Listener, error)

func openStore(ctx context.Context, p *prepared) (*enrollment.Store, error) {
	if p == nil || ctx == nil || ctx.Err() != nil {
		return nil, errUnavailable
	}
	store, err := enrollment.OpenStore(enrollment.Config{Database: strings.TrimSpace(string(p.dsn)), EncryptionKey: base64.StdEncoding.EncodeToString(p.key)})
	if err != nil {
		return nil, errUnavailable
	}
	if err = store.RuntimeRole(ctx, false); err != nil {
		store.DB.Close()
		return nil, errUnavailable
	}
	return store, nil
}

func openRuntime(ctx context.Context, p *prepared, clock enrollment.RouteDiagnosticActivationClock) (runtime, error) {
	store, err := openStore(ctx, p)
	if err != nil {
		return runtime{}, errUnavailable
	}
	verifier, err := enrollment.NewStoredRouteDiagnosticActivationVerifier(ctx, store, p.head, clock, p.roots)
	if err != nil {
		store.DB.Close()
		return runtime{}, errUnavailable
	}
	return runtime{verifier: verifier, inspector: verifier, close: store.DB.Close}, nil
}

func run(ctx context.Context, path string, read func(string, int64) ([]byte, error), now func() time.Time, open factory, listen listenerFactory) error {
	// An absent dedicated opt-in exits without reading files or opening sockets.
	if path == "" {
		return nil
	}
	if ctx == nil || ctx.Err() != nil || now == nil || open == nil || listen == nil {
		return errUnavailable
	}
	clock := ownedClock(now)
	check, cancel := context.WithTimeout(ctx, 5*time.Second)
	at, err := clock(check)
	if err != nil {
		cancel()
		return errUnavailable
	}
	p, err := load(check, path, read, at)
	if err != nil {
		cancel()
		return errUnavailable
	}
	defer p.clear()
	boundedClock := func(ctx context.Context) (time.Time, error) {
		at, err := clock(ctx)
		if err != nil || at.Before(p.certificate.Leaf.NotBefore) || !at.Before(p.certificate.Leaf.NotAfter) {
			return time.Time{}, errUnavailable
		}
		return at, nil
	}
	resources, err := open(check, p, boundedClock)
	p.clear()
	late := check.Err() != nil
	cancel()
	if resources.close != nil {
		defer resources.close()
	}
	if err != nil || late || resources.verifier == nil || resources.close == nil || ctx.Err() != nil {
		return errUnavailable
	}
	var server *http.Server
	if p.controlPin == ([sha256.Size]byte{}) {
		server, err = deviceprovisioning.NewRouteDiagnosticActivationServer(resources.verifier, boundedClock, p.clientRoots, p.certificate, p.pins[:]...)
	} else {
		server, err = deviceprovisioning.NewRouteDiagnosticActivationPurposeServer(resources.verifier, resources.inspector, boundedClock, p.clientRoots, p.certificate, p.controlPin, p.pins[:]...)
	}
	if err != nil {
		return errUnavailable
	}
	return servePrivate(ctx, p.listen, server, listen)
}

func servePrivate(ctx context.Context, address string, server *http.Server, listen listenerFactory) error {
	// The existing handler exposes only its closed internal method; TLS request
	// errors, client identifiers and panic details are not emitted to stdout/logs.
	server.ErrorLog = log.New(io.Discard, "", 0)
	server.BaseContext = func(net.Listener) context.Context { return ctx }
	bind, cancel := context.WithTimeout(ctx, 2*time.Second)
	listener, err := listen(bind, "tcp", address)
	late := bind.Err() != nil
	cancel()
	if err != nil || late {
		if listener != nil {
			listener.Close()
		}
		return errUnavailable
	}
	if listener == nil {
		return errUnavailable
	}
	defer listener.Close()
	if listener.Addr().String() != address || !privateListen(listener.Addr().String()) {
		return errUnavailable
	}
	if ctx.Err() != nil {
		return errUnavailable
	}
	return serve(ctx, server, listener)
}

func serve(ctx context.Context, server *http.Server, listener net.Listener) error {
	finished := make(chan error, 1)
	go func() { finished <- server.ServeTLS(listener, "", "") }()
	select {
	case err := <-finished:
		_ = server.Close()
		if errors.Is(err, http.ErrServerClosed) && ctx.Err() != nil {
			return nil
		}
		return errUnavailable
	case <-ctx.Done():
		stop, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = server.Shutdown(stop)
		cancel()
		_ = server.Close()
		// Close synchronously unblocks the owned ServeTLS call. No background
		// shutdown goroutine survives a bind/serve error or normal process exit.
		<-finished
		return nil
	}
}

func selectStartupConfiguration(getenv func(string) string) (path string, baseline bool, err error) {
	if getenv == nil {
		return "", false, errUnavailable
	}
	routePath, baselinePath := getenv(configEnvironment), getenv(baselineConfigEnvironment)
	if routePath != "" && baselinePath != "" {
		return "", false, errUnavailable
	}
	if baselinePath != "" {
		return baselinePath, true, nil
	}
	return routePath, false, nil
}

func command(ctx context.Context, args []string, getenv func(string) string, out io.Writer) int {
	if len(args) != 0 || getenv == nil {
		fmt.Fprintln(out, "route_activation_unavailable")
		return 2
	}
	listen := (&net.ListenConfig{}).Listen
	path, baseline, err := selectStartupConfiguration(getenv)
	if err != nil {
		fmt.Fprintln(out, "route_activation_unavailable")
		return 1
	}
	if baseline {
		err = runBaseline(ctx, path, enrollment.PrivateFile, time.Now, openBaselineRuntime, listen)
	} else {
		err = run(ctx, path, enrollment.PrivateFile, time.Now, openRuntime, listen)
	}
	if err != nil {
		fmt.Fprintln(out, "route_activation_unavailable")
		return 1
	}
	return 0
}
func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := command(ctx, os.Args[1:], os.Getenv, os.Stderr)
	stop()
	os.Exit(code)
}
