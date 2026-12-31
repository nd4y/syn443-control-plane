package main

import (
	"context"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/trialnode"
	"github.com/nd4y/syn443-control-plane/internal/trialtransport"
)

type readerConfig struct {
	SchemaVersion int              `json:"schemaVersion"`
	Purpose       string           `json:"purpose"`
	ControlFile   string           `json:"controlFile"`
	Node          trialnode.Config `json:"node"`
}

type readerControl struct {
	Database string `json:"database"`
}

func (readerConfig) String() string      { return "TrialReaderConfig([redacted])" }
func (c readerConfig) GoString() string  { return c.String() }
func (readerControl) String() string     { return "TrialReaderControl([redacted])" }
func (c readerControl) GoString() string { return c.String() }

// Compare effective pgx destinations, including every fallback. A second
// transport mode for the same endpoint does not authorize another address.
func readerDatabase(dsn, role string) (*pgx.ConnConfig, error) {
	if len(dsn) == 0 || len(dsn) > 4096 || strings.IndexByte(dsn, 0) >= 0 {
		return nil, identity.ErrInvalid
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || cfg.User != role || cfg.Host == "" || cfg.Port == 0 || cfg.Database == "" {
		return nil, identity.ErrInvalid
	}
	for _, other := range cfg.Fallbacks {
		if other == nil || other.Host != cfg.Host || other.Port != cfg.Port {
			return nil, identity.ErrInvalid
		}
	}
	return cfg, nil
}

func loadReader(ctx context.Context, path string, now time.Time, read func(string, int64) ([]byte, error)) (*trialnode.Installation, catalog.RuntimeConfig, error) {
	var zero catalog.RuntimeConfig
	raw, err := trialtransport.Read(ctx, read, path, 32768)
	if err != nil {
		return nil, zero, identity.ErrInvalid
	}
	var cfg readerConfig
	err = identity.Decode(raw, &cfg, true)
	clear(raw)
	if err != nil || cfg.SchemaVersion != 1 || cfg.Purpose != "delivery" || !trialtransport.Paths(path, cfg.ControlFile) {
		return nil, zero, identity.ErrInvalid
	}
	// Check the control path against the node's TLS, publisher and epoch paths
	// before opening it as a database credential.
	node, err := trialnode.Load(ctx, cfg.Node, now, read, path, cfg.ControlFile)
	if err != nil {
		return nil, zero, identity.ErrInvalid
	}
	pub, err := readerDatabase(node.Publisher.Database, "syn443_identity_publisher")
	if err != nil {
		return nil, zero, identity.ErrInvalid
	}
	raw, err = trialtransport.Read(ctx, read, cfg.ControlFile, 8192)
	if err != nil {
		return nil, zero, identity.ErrInvalid
	}
	var input readerControl
	err = identity.Decode(raw, &input, true)
	clear(raw)
	if err != nil {
		return nil, zero, identity.ErrInvalid
	}
	control, err := readerDatabase(input.Database, "syn443_control_api")
	if err != nil || control.Host != pub.Host || control.Port != pub.Port || control.Database != pub.Database || ctx.Err() != nil {
		return nil, zero, identity.ErrInvalid
	}
	// Match the publisher loader's TLS requirements. OpenStore is lazy.
	// The actual SQL sessions and grants are checked separately at startup.
	out := catalog.RuntimeConfig{Database: input.Database, EncryptionKey: node.Publisher.Configuration.SourceEncryptionKey}
	store, err := catalog.OpenStore(out)
	if err != nil {
		return nil, zero, identity.ErrInvalid
	}
	if store.DB.Close() != nil || ctx.Err() != nil {
		return nil, zero, identity.ErrInvalid
	}
	return node, out, nil
}
