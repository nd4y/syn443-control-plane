package trialtransport

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"sync"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

// Clock rejects backwards millisecond readings within this process. Persistent
// time floors and individual operation deadlines remain the caller's checks.
func Clock(now func() time.Time) func(context.Context) (time.Time, error) {
	var mu sync.Mutex
	var lastMs int64
	return func(ctx context.Context) (time.Time, error) {
		if nilRuntimeValue(ctx) || ctx.Err() != nil || now == nil {
			return time.Time{}, identity.ErrInvalid
		}
		mu.Lock()
		defer mu.Unlock()
		if ctx.Err() != nil {
			return time.Time{}, identity.ErrInvalid
		}
		at := now()
		if ctx.Err() != nil || at.Before(time.UnixMilli(1)) || at.After(time.UnixMilli(supportstatus.MaxInteger-900_000)) || at.UnixMilli() < lastMs {
			return time.Time{}, identity.ErrInvalid
		}
		lastMs = at.UnixMilli()
		return at, nil
	}
}

// PrivateListen accepts a canonical loopback or private IP literal with a fixed port.
func PrivateListen(address string) bool {
	addr, err := netip.ParseAddrPort(address)
	return err == nil && addr.Port() != 0 && addr.String() == address && addr.Addr().Zone() == "" && !addr.Addr().Is4In6() &&
		(addr.Addr().IsLoopback() || addr.Addr().IsPrivate())
}

func nilRuntimeValue(value any) bool {
	v := reflect.ValueOf(value)
	switch v.Kind() {
	case reflect.Invalid:
		return true
	case reflect.Chan, reflect.Func, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	}
	return false
}

// Only serve the static, pinned mTLS configuration supplied by an endpoint
// constructor. Neither a default HTTP mux nor a client-selected TLS config is valid.
func privateServer(server *http.Server) bool {
	if server == nil || nilRuntimeValue(server.Handler) || server.Handler == http.DefaultServeMux {
		return false
	}
	c := server.TLSConfig
	if c == nil || c.MinVersion != tls.VersionTLS13 || c.MaxVersion != 0 && c.MaxVersion != tls.VersionTLS13 ||
		c.ClientAuth != tls.RequireAndVerifyClientCert || c.ClientCAs == nil || c.ClientCAs.Equal(x509.NewCertPool()) ||
		c.VerifyConnection == nil || !c.SessionTicketsDisabled || c.InsecureSkipVerify ||
		c.GetConfigForClient != nil || c.GetCertificate != nil || len(c.NameToCertificate) != 0 || len(c.Certificates) != 1 {
		return false
	}
	pair := c.Certificates[0]
	signer, ok := pair.PrivateKey.(crypto.Signer)
	if !ok || nilRuntimeValue(signer) || len(pair.Certificate) == 0 {
		return false
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || leaf.IsCA || pair.Leaf != nil && !bytes.Equal(leaf.Raw, pair.Leaf.Raw) {
		return false
	}
	key, err := x509.MarshalPKIXPublicKey(signer.Public())
	return err == nil && bytes.Equal(key, leaf.RawSubjectPublicKeyInfo)
}

// ServePrivate owns the listener, including late and failed binds. Only ServeTLS
// can accept connections, and no TLS or handler error details are logged.
func ServePrivate(ctx context.Context, address string, server *http.Server, listen func(context.Context, string, string) (net.Listener, error)) error {
	if nilRuntimeValue(ctx) || ctx.Err() != nil || listen == nil || !PrivateListen(address) || !privateServer(server) {
		return identity.ErrInvalid
	}
	server.ErrorLog = log.New(io.Discard, "", 0)
	server.BaseContext = func(net.Listener) context.Context { return ctx }
	bind, cancel := context.WithTimeout(ctx, 2*time.Second)
	if bind.Err() != nil {
		cancel()
		return identity.ErrInvalid
	}
	listener, err := listen(bind, "tcp", address)
	late := bind.Err() != nil
	cancel()
	if nilRuntimeValue(listener) {
		return identity.ErrInvalid
	}
	owned := &ownedListener{Listener: listener}
	defer owned.Close()
	if err != nil || late {
		return identity.ErrInvalid
	}
	actual := listener.Addr()
	if nilRuntimeValue(actual) || actual.Network() != "tcp" || actual.String() != address || !privateServer(server) || ctx.Err() != nil {
		return identity.ErrInvalid
	}
	finished := make(chan error, 1)
	go func() { finished <- server.ServeTLS(owned, "", "") }()
	select {
	case err := <-finished:
		_ = server.Close()
		if errors.Is(err, http.ErrServerClosed) && ctx.Err() != nil {
			return nil
		}
		return identity.ErrInvalid
	case <-ctx.Done():
		stop, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = server.Shutdown(stop)
		cancel()
		_ = server.Close()
		<-finished
		return nil
	}
}

// ServeTLS may close its listener itself or fail during initial setup.
type ownedListener struct {
	net.Listener
	once sync.Once
	err  error
}

func (l *ownedListener) Close() error {
	l.once.Do(func() { l.err = l.Listener.Close() })
	return l.err
}
