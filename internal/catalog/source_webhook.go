package catalog

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

// Source events can schedule an existing server download. All target and
// access decisions remain local. The owner pins one provider verification
// key per source revision in a separate, optional process file.
type sourceWebhookConfig struct {
	Version  int                    `json:"version"`
	Audience string                 `json:"audience"`
	Sources  []sourceWebhookBinding `json:"sources"`
}

type sourceWebhookBinding struct {
	SourceID           string `json:"sourceId"`
	Owner              string `json:"owner"`
	Revision           int64  `json:"revision"`
	MinIntervalSeconds int64  `json:"minIntervalSeconds"`
	PublicKey          string `json:"publicKey"`
}

type sourceWebhookEvent struct {
	Type     string `json:"type"`
	Audience string `json:"audience"`
	SourceID string `json:"sourceId"`
	Revision int64  `json:"revision"`
	Nonce    string `json:"nonce"`
	IssuedAt int64  `json:"issuedAt"`
}

const (
	sourceWebhookPath = "/v1/source-events"
	sourceWebhookType = "syn443.source.refresh.v1"
	sourceWebhookSize = 1024
)

var errWebhookLimited = errors.New("source_webhook_limited")

func webhookBytes(encoded string, size int) []byte {
	encoding := base64.RawURLEncoding.Strict()
	if len(encoded) != encoding.EncodedLen(size) {
		return nil
	}
	raw, err := encoding.DecodeString(encoded)
	if err != nil || len(raw) != size || encoding.EncodeToString(raw) != encoded || bytes.Equal(raw, make([]byte, size)) {
		return nil
	}
	return raw
}

func (e sourceWebhookEvent) fresh(now int64) bool {
	return e.IssuedAt > 0 && e.IssuedAt <= now && now-e.IssuedAt <= 90
}

// NewSourceWebhook is only used on the source worker's separate loopback
// TLS listener. The callback never accepts an administrator or device token.
func (s *Store) NewSourceWebhook(raw []byte) (http.Handler, error) {
	if s == nil || s.DB == nil {
		return nil, ErrInvalid
	}
	return newSourceWebhook(raw, time.Now, s.queueSourceWebhook)
}

func newSourceWebhook(raw []byte, now func() time.Time, submit func(context.Context, sourceWebhookBinding, sourceWebhookEvent, []byte) error) (http.Handler, error) {
	var cfg sourceWebhookConfig
	if now == nil || submit == nil || len(raw) > 65536 || identity.Decode(raw, &cfg, true) != nil ||
		cfg.Version != 1 || len(cfg.Audience) < 16 || len(cfg.Audience) > 64 || !identifier.MatchString(cfg.Audience) ||
		len(cfg.Sources) < 1 || len(cfg.Sources) > 128 {
		return nil, ErrInvalid
	}
	type route struct {
		binding sourceWebhookBinding
		key     ed25519.PublicKey
	}
	routes := make(map[string]route, len(cfg.Sources))
	for _, binding := range cfg.Sources {
		key := webhookBytes(binding.PublicKey, ed25519.PublicKeySize)
		_, duplicate := routes[binding.SourceID]
		if duplicate || key == nil || !sourceIdentifier.MatchString(binding.SourceID) || !identifier.MatchString(binding.Owner) ||
			binding.Revision < 1 || binding.Revision > 9007199254740991 ||
			binding.MinIntervalSeconds < 60 || binding.MinIntervalSeconds > 86400 {
			return nil, ErrInvalid
		}
		routes[binding.SourceID] = route{binding, key}
	}
	// The catalog pool is shared with scheduling and claims. A callback
	// receipt may occupy at most one DB connection at a time per worker.
	slots := make(chan struct{}, 1)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Length", "0")
		if r.Method != http.MethodPost || r.TLS == nil || r.URL.Path != sourceWebhookPath ||
			r.URL.RawPath != "" || r.URL.ForceQuery || r.URL.RawQuery != "" ||
			r.URL.Fragment != "" || r.URL.User != nil || r.ContentLength > sourceWebhookSize ||
			len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" ||
			len(r.Header.Values("X-SYN443-Signature")) != 1 || len(r.Header.Values("Authorization")) != 0 ||
			len(r.Header.Values("Cookie")) != 0 || len(r.Header.Values("Content-Encoding")) != 0 ||
			len(r.Trailer) != 0 || len(r.Header.Values("Trailer")) != 0 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		signature := webhookBytes(r.Header.Get("X-SYN443-Signature"), ed25519.SignatureSize)
		if signature == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, sourceWebhookSize))
		defer clear(body)
		var event sourceWebhookEvent
		if err != nil || len(r.Trailer) != 0 || identity.Decode(body, &event, true) != nil ||
			event.Type != sourceWebhookType || event.Audience != cfg.Audience ||
			webhookBytes(event.Nonce, 16) == nil || !event.fresh(now().Unix()) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		target, ok := routes[event.SourceID]
		if !ok || target.binding.Revision != event.Revision || !ed25519.Verify(target.key, body, signature) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		switch submit(ctx, target.binding, event, body) {
		case nil:
			w.WriteHeader(http.StatusAccepted)
		case ErrConflict:
			w.WriteHeader(http.StatusConflict)
		case errWebhookLimited:
			w.WriteHeader(http.StatusTooManyRequests)
		case ErrDenied, ErrInvalid:
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}), nil
}
