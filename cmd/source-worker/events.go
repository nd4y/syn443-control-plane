package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
)

// Only the explicit receiver process opens this listener. It cannot replace
// the normal scheduler, drain jobs or accept configuration publications.
func sourceEventListener(ctx context.Context, store *catalog.Store) (*http.Server, net.Listener, error) {
	file := os.Getenv("SYN443_SOURCE_EVENTS_FILE")
	if file == "" {
		return nil, nil, catalog.ErrInvalid
	}
	config, err := enrollment.PrivateFile(file, 65536)
	if err != nil {
		return nil, nil, catalog.ErrInvalid
	}
	service, err := store.NewSourceWebhook(config)
	clear(config)
	if err != nil {
		return nil, nil, catalog.ErrInvalid
	}
	return sourceTLSListener(ctx, service, "SYN443_SOURCE_EVENTS")
}

func receiveSourceEvents(ctx context.Context, store *catalog.Store) error {
	server, socket, err := sourceEventListener(ctx, store)
	if err != nil {
		return err
	}
	defer socket.Close()
	cancel := context.AfterFunc(ctx, func() { _ = server.Close() })
	defer cancel()
	err = server.ServeTLS(socket, "", "")
	if ctx.Err() != nil && errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
