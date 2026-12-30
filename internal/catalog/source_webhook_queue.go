package catalog

import (
	"context"
	"database/sql"
	"time"
)

const sourceWebhookActor = "source-webhook"

// queueSourceWebhook accepts only events authenticated by newSourceWebhook.
// Serialize with manual refresh, source edits and the scheduler. Job identity,
// the audit record and the periodic deadline commit together, before any I/O
// to the external provider.
func (s *Store) queueSourceWebhook(ctx context.Context, binding sourceWebhookBinding, event sourceWebhookEvent, body []byte) error {
	return s.queueSourceWebhookAt(ctx, binding, event, body, time.Now)
}

func (s *Store) queueSourceWebhookAt(ctx context.Context, binding sourceWebhookBinding, event sourceWebhookEvent, body []byte, clock func() time.Time) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return ErrUnavailable
	}
	defer tx.Rollback()
	source, err := s.readSource(ctx, tx, binding.SourceID, true)
	if err != nil {
		return err
	}
	if source.Mode != "server" || !source.Enabled || source.Owner != binding.Owner ||
		source.ID != event.SourceID || source.Revision != binding.Revision || source.Revision != event.Revision ||
		binding.MinIntervalSeconds < 60 || binding.MinIntervalSeconds > source.RefreshSeconds ||
		(source.AccessState != "unknown" && source.AccessState != "allowed") {
		return ErrDenied
	}

	// Jobs can share a creation second. Their IDs do not order cancellations
	// or completion. Check the latest activity without holding the clock row.
	var busy bool
	var last int64
	err = tx.QueryRowContext(ctx, `SELECT
		EXISTS(SELECT 1 FROM catalog_jobs WHERE source_id=$1 AND phase IN ('queued','running')),
		COALESCE((SELECT MAX(updated_at) FROM catalog_jobs WHERE source_id=$1),0)`,
		source.ID).Scan(&busy, &last)
	if err != nil {
		return ErrUnavailable
	}

	// Recheck freshness after waiting for the source row. Use the same
	// monotonic catalog clock as the normal scheduling path.
	const advanceClock = `UPDATE catalog_clock SET second=GREATEST(second,$1)
		WHERE id=true AND current_user='syn443_source_worker' RETURNING second`
	var now int64
	err = tx.QueryRowContext(ctx, advanceClock, clock().Unix()).Scan(&now)
	if err == sql.ErrNoRows {
		return ErrDenied
	}
	if err != nil {
		return ErrUnavailable
	}
	// The statement above can itself block on the clock row. Check the
	// elapsed wall time once more while holding both locks.
	if observed := clock().Unix(); observed > now {
		if err := tx.QueryRowContext(ctx, advanceClock, observed).Scan(&now); err != nil {
			return ErrUnavailable
		}
	}
	if !event.fresh(now) || source.ValidUntil <= now {
		return ErrDenied
	}

	// Keep the nonce out of storage. The stable private correlation survives
	// worker restarts and key rotation. Reusing it for different bytes fails.
	request := s.hash([]byte("catalog/source-event/id/v1\x00"), []byte(source.ID), []byte{0}, []byte(event.Nonce))
	digest := s.hash([]byte("catalog/source-event/content/v1\x00"), body)
	var priorID, priorHash string
	var revision int64
	err = tx.QueryRowContext(ctx, `SELECT source_id,source_revision,body_hash FROM catalog_jobs
		WHERE actor=$1 AND request_id=$2`, sourceWebhookActor, request).Scan(&priorID, &revision, &priorHash)
	if err == nil {
		if priorID != source.ID || revision != source.Revision || priorHash != digest {
			return ErrConflict
		}
		return tx.Commit()
	}
	if err != sql.ErrNoRows {
		return ErrUnavailable
	}

	if busy {
		return ErrConflict
	}
	// A deferred replay of a previously premature event cannot become valid
	// just by waiting. The signed issue time must itself respect the floor.
	if max(source.LastSync, last) > event.IssuedAt-binding.MinIntervalSeconds {
		return errWebhookLimited
	}
	if _, err = s.enqueue(ctx, tx, source, sourceWebhookActor, request, digest, nil, now); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE catalog_sources SET next_sync=$2 WHERE id=$1`,
		source.ID, nextSourceSync(source, now)); err != nil {
		return ErrUnavailable
	}
	if err = audit(ctx, tx, "", "source.webhook", source.ID, request, "", "", "queued", now); err != nil {
		return ErrUnavailable
	}
	return tx.Commit()
}
