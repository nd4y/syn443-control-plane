package main

import (
	"context"
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/feedcache"
)

// No file means no listener. Its only public route must be explicitly mapped
// by the owner at the HTTPS gateway, without forwarding cookies or query data.
func startFeeds(ctx context.Context, key string, stop context.CancelFunc) (func(), error) {
	file := os.Getenv("SYN443_LOCAL_FEEDS_FILE")
	if file == "" {
		return func() {}, nil
	}
	data, err := enrollment.PrivateFile(file, (256<<10)+128)
	if err != nil {
		return nil, feedcache.ErrInvalid
	}
	service, err := feedcache.Open(key, data)
	clear(data)
	if err != nil {
		return nil, feedcache.ErrInvalid
	}
	cert, keyFile := os.Getenv("SYN443_LOCAL_FEEDS_CERT"), os.Getenv("SYN443_LOCAL_FEEDS_TLS_KEY")
	keyData, err := enrollment.PrivateFile(keyFile, 8192)
	if err != nil {
		return nil, feedcache.ErrInvalid
	}
	pem, err := os.ReadFile(cert)
	if err != nil || len(pem) > 64<<10 {
		clear(keyData)
		return nil, feedcache.ErrInvalid
	}
	pair, err := tls.X509KeyPair(pem, keyData)
	clear(keyData)
	if err != nil {
		return nil, feedcache.ErrInvalid
	}
	address := os.Getenv("SYN443_LOCAL_FEEDS_LISTEN")
	host, _, err := net.SplitHostPort(address)
	if err != nil || !net.ParseIP(host).IsLoopback() {
		return nil, feedcache.ErrInvalid
	}
	socket, err := net.Listen("tcp", address)
	if err != nil {
		return nil, feedcache.ErrInvalid
	}
	server := &http.Server{
		Handler: service, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second,
		WriteTimeout: 18 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8192,
		BaseContext: func(net.Listener) context.Context { return ctx },
		ErrorLog:    log.New(io.Discard, "", 0),
		TLSConfig:   &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}},
	}
	go func() {
		if err := server.ServeTLS(socket, "", ""); err != nil && err != http.ErrServerClosed {
			stop()
		}
	}()
	return func() { _ = server.Close() }, nil
}

// The private document arrives over stdin. The command never writes its
// plaintext to disk or supplies it in the process argument list.
func sealFeeds(key string, in io.Reader, out io.Writer) error {
	raw, err := io.ReadAll(io.LimitReader(in, (256<<10)+1))
	defer clear(raw)
	if err != nil {
		return feedcache.ErrInvalid
	}
	sealed, err := feedcache.Seal(key, raw)
	if err != nil {
		return err
	}
	n, err := out.Write(sealed)
	if err != nil || n != len(sealed) {
		return feedcache.ErrInvalid
	}
	return nil
}
