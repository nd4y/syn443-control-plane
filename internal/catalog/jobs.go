package catalog

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"slices"
	"strconv"
	"time"
)

// A stable per-source offset spreads periodic refreshes after replica restarts.
// Both offsets only add time, preserving the provider's configured minimum.
func syncOffset(key string, upper int64) int64 {
	sum := sha256.Sum256([]byte(key))
	return int64(binary.BigEndian.Uint32(sum[:4])) % (upper + 1)
}

func nextSourceSync(source Source, now int64) int64 {
	return min(source.ValidUntil, now+source.RefreshSeconds+syncOffset(source.ID, source.RefreshSeconds/10))
}

func jobRetryDelay(job Job) int64 {
	base := int64(5) << (job.Attempts - 1)
	return min(3600, base+syncOffset(job.ID, base/5))
}

// Queue returns the same job after a lost reply. Updating source definitions
// cancels older jobs; a new request cannot revive their stale lease.
func (s *Store) Queue(ctx context.Context, actor Actor, id string, expectedRevision int64, request string, raw []byte, now time.Time) (Job, error) {
	var result Job
	if !sourceIdentifier.MatchString(id) || expectedRevision < 1 || !identifier.MatchString(request) || len(raw) > 10*1024*1024 {
		return result, ErrInvalid
	}
	tx, e := s.DB.BeginTx(ctx, nil)
	if e != nil {
		return result, ErrUnavailable
	}
	defer tx.Rollback()
	source, e := s.readSource(ctx, tx, id, true)
	if e != nil {
		return result, e
	}
	if e = authorize(ctx, tx, actor, "sources.sync", "user", source.Owner, now.Unix(), false); e != nil {
		return result, e
	}
	if !source.Enabled || source.ValidUntil <= now.Unix() {
		return result, ErrDenied
	}
	if source.Mode == "manual" && len(raw) == 0 || source.Mode != "manual" && len(raw) != 0 {
		return result, ErrInvalid
	}
	if source.Mode == "device" && (!s.DeviceFetchEnabled || source.FetchDeviceID == "" || !slices.Contains(source.NetworkModes, "wifi")) {
		return result, ErrDenied
	}
	hash := s.hash([]byte(id+"\x00"+strconv.FormatInt(expectedRevision, 10)+"\x00"), raw)
	var receipt Job
	var previousHash, reason string
	var attempts int
	e = tx.QueryRowContext(ctx, `SELECT id,source_id,source_revision,kind,phase,deadline,body_hash,attempts,reason
		FROM catalog_jobs WHERE actor=$1 AND request_id=$2`, actor.ID, request).
		Scan(&receipt.ID, &receipt.SourceID, &receipt.SourceRevision, &receipt.Kind, &receipt.Phase, &receipt.Deadline, &previousHash, &attempts, &reason)
	if e == nil {
		if previousHash != hash || receipt.SourceID != id || receipt.SourceRevision != expectedRevision {
			return Job{}, ErrConflict
		}
		// Keep the original deadline and the current phase. Only a current
		// reader of this owner may also see the job's progress and outcome.
		if e = authorize(ctx, tx, actor, "sources.read", "user", source.Owner, now.Unix(), false); e == nil {
			receipt.Attempts = attempts
			receipt.Reason = reason
		} else if e != ErrDenied {
			return Job{}, e
		}
		if e = tx.Commit(); e != nil {
			return Job{}, ErrUnavailable
		}
		return receipt, nil
	}
	if e != sql.ErrNoRows {
		return result, ErrUnavailable
	}
	if source.Revision != expectedRevision {
		return result, ErrConflict
	}
	var active int
	if e = tx.QueryRowContext(ctx, `SELECT count(*) FROM catalog_jobs WHERE source_id=$1 AND phase IN('queued','running')`, id).Scan(&active); e != nil {
		return result, ErrUnavailable
	}
	if active != 0 {
		return result, ErrConflict
	}
	job, e := s.enqueue(ctx, tx, source, actor.ID, request, hash, raw, now.Unix())
	if e != nil {
		return result, e
	}
	if e = audit(ctx, tx, actor.ID, "source.sync", id, request, "", "", "queued", now.Unix()); e != nil {
		return result, ErrUnavailable
	}
	return job, tx.Commit()
}
func (s *Store) enqueue(ctx context.Context, tx *sql.Tx, source Source, actor, request, hash string, raw []byte, now int64) (Job, error) {
	id, e := random()
	if e != nil {
		return Job{}, e
	}
	kind := source.Mode
	if kind == "server" {
		kind = "fetch"
	}
	var payload []byte
	if len(raw) > 0 {
		payload, e = s.seal(raw, "catalog-job/v1/"+id)
		if e != nil {
			return Job{}, e
		}
	}
	var resourceRevision int64
	if source.Mode == "resource" {
		var enabled bool
		if e = tx.QueryRowContext(ctx, `SELECT revision,enabled FROM catalog_resources WHERE id=$1 FOR SHARE`, source.ResourceID).Scan(&resourceRevision, &enabled); e != nil {
			return Job{}, ErrUnavailable
		}
		if !enabled {
			return Job{}, ErrDenied
		}
	}
	_, e = tx.ExecContext(ctx, `INSERT INTO catalog_jobs(id,source_id,source_revision,kind,request_id,actor,body_hash,phase,not_before,deadline,payload,created_at,updated_at,base_snapshot,resource_revision) VALUES($1,$2,$3,$4,$5,$6,$7,'queued',$8,$9,$10,$8,$8,$11,$12)`, id, source.ID, source.Revision, kind, request, actor, hash, now, now+900, payload, source.ActiveSnapshot, resourceRevision)
	if e != nil {
		return Job{}, ErrUnavailable
	}
	return Job{ID: id, SourceID: source.ID, SourceRevision: source.Revision, Kind: kind, Phase: "queued", Deadline: now + 900, BaseSnapshot: source.ActiveSnapshot, ResourceRevision: resourceRevision}, nil
}

// ErrSkippedSources means the transaction committed only verified jobs.
// Kept separate from transaction failures so the worker can still drain jobs.
var ErrSkippedSources = errors.New("catalog_skipped_unreadable_sources")

type schedulePosition struct {
	next int64
	id   string
}

// Schedule's source row locks and the unique active-job index prevent replica
// duplication. It schedules work, never performs provider I/O in a transaction.
func (s *Store) Schedule(ctx context.Context, now time.Time) (int, error) {
	tx, e := s.DB.BeginTx(ctx, nil)
	if e != nil {
		return 0, ErrUnavailable
	}
	defer tx.Rollback()
	// A full page of damaged rows must not hide all later work. Keep only
	// a bounded position in this process. No invalid record is ever rewritten.
	var start *schedulePosition
	if s.scheduleAfter != nil {
		start = s.scheduleAfter.Load()
	}
	var after schedulePosition
	if start != nil {
		after = *start
	}
	rows, e := tx.QueryContext(ctx, `SELECT id,next_sync FROM catalog_sources s WHERE enabled AND valid_until>$1
 AND (NOT $3::boolean OR (s.next_sync,s.id)>($4::bigint,$5::text))
 AND (mode='server' AND next_sync<=$1 OR mode='device' AND $2 AND fetch_device_id<>'' AND fetch_modes ? 'wifi' AND next_sync<=$1
 OR mode='resource' AND EXISTS(SELECT 1 FROM catalog_resources r WHERE r.id=s.resource_id AND r.enabled AND (s.next_sync<=$1 OR s.last_resource_revision<>r.revision)))
 AND NOT EXISTS(SELECT 1 FROM catalog_jobs j WHERE j.source_id=s.id AND j.phase IN('queued','running'))
 ORDER BY next_sync,id LIMIT 16 FOR UPDATE OF s SKIP LOCKED`, now.Unix(), s.DeviceFetchEnabled, start != nil, after.next, after.id)
	if e != nil {
		return 0, ErrUnavailable
	}
	var page []schedulePosition
	for rows.Next() {
		var pos schedulePosition
		if rows.Scan(&pos.id, &pos.next) != nil {
			rows.Close()
			return 0, ErrUnavailable
		}
		page = append(page, pos)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return 0, ErrUnavailable
	}
	count := 0
	for _, pos := range page {
		id := pos.id
		source, e := s.readSourceRecord(ctx, tx, id, false)
		if e == errStoredSource {
			continue
		}
		if e != nil {
			return 0, e
		}
		request, e := random()
		if e != nil {
			return 0, e
		}
		if _, e = s.enqueue(ctx, tx, source, "source-scheduler", request, "scheduled", nil, now.Unix()); e != nil {
			return 0, e
		}
		if _, e = tx.ExecContext(ctx, `UPDATE catalog_sources SET next_sync=$2 WHERE id=$1`, id, nextSourceSync(source, now.Unix())); e != nil {
			return 0, ErrUnavailable
		}
		count++
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	skipped := count != len(page)
	if s.scheduleAfter != nil {
		var next *schedulePosition
		if skipped && len(page) == 16 {
			last := page[len(page)-1]
			next = &last
		}
		s.scheduleAfter.CompareAndSwap(start, next)
	}
	if skipped {
		return count, ErrSkippedSources
	}
	return count, nil
}

// An interrupted fetch preserves its attempt and the original absolute deadline.
// A completed, expired, operator-cancelled or reclaimed job belongs to another state.
func (s *Store) releaseInterrupted(ctx context.Context, job Job, now time.Time) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE catalog_jobs
		SET phase='queued',reason='worker_stopped',lease='',lease_until=0,
		    not_before=GREATEST(not_before,$3),updated_at=$3
		WHERE id=$1 AND lease=$2 AND phase='running' AND lease_until>$3 AND deadline>$3`,
		job.ID, job.Lease, now.Unix())
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

type claimPosition struct {
	ready, created int64
	id             string
}

func (s *Store) Claim(ctx context.Context, now time.Time) (Job, error) {
	var job Job
	lease, e := random()
	if e != nil {
		return job, e
	}
	tx, e := s.DB.BeginTx(ctx, nil)
	if e != nil {
		return job, ErrUnavailable
	}
	defer tx.Rollback()
	if _, e = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('catalog/claim-budget/v1',0))`); e != nil {
		return job, ErrUnavailable
	}
	// Bounded migration cleanup of terminal inputs written by older workers.
	// SKIP LOCKED avoids blocking live work; replay identities/receipts remain.
	if _, e = tx.ExecContext(ctx, `WITH retired AS (SELECT id FROM catalog_jobs WHERE payload IS NOT NULL AND phase IN('succeeded','failed','cancelled','dead_letter') ORDER BY updated_at,id LIMIT 32 FOR UPDATE SKIP LOCKED) UPDATE catalog_jobs j SET payload=NULL,lease='',lease_until=0 FROM retired r WHERE j.id=r.id`); e != nil {
		return job, ErrUnavailable
	}
	// Bound expiry work under the shared claim lock and skip rows already
	// locked by a concurrent source update.
	if _, e = tx.ExecContext(ctx, `WITH expired AS (
	  SELECT id FROM catalog_jobs WHERE phase IN('queued','running') AND (deadline<=$1 OR attempts>=8 AND lease_until<=$1
	    OR kind='device' AND payload IS NULL AND device_attempts>=8 AND lease_until<=$1)
	  ORDER BY deadline,id LIMIT 32 FOR UPDATE SKIP LOCKED
	 ) UPDATE catalog_jobs j SET phase='dead_letter',reason='deadline_or_retry_limit',updated_at=$1 FROM expired e WHERE j.id=e.id`, now.Unix()); e != nil {
		return job, ErrUnavailable
	}
	var running int
	if e = tx.QueryRowContext(ctx, `SELECT count(*) FROM catalog_jobs WHERE phase='running' AND lease_until>$1`, now.Unix()).Scan(&running); e != nil {
		return job, ErrUnavailable
	}
	if running >= 8 {
		return job, tx.Commit()
	}
	// A worker with the wrong key must not spend the attempts of healthy jobs.
	// Keep the normal single-row claim fast and inspect at most eight unreadable
	// records under the budget lock. A later claim resumes past a full bad page.
	// JobInput still rechecks current authority and the lease before provider I/O.
	var start *claimPosition
	if s.claimAfter != nil {
		start = s.claimAfter.Load()
	}
	var after claimPosition
	if start != nil {
		after = *start
	}
	const maxCandidates = 8
	for i := 0; i < maxCandidates; i++ {
		var next claimPosition
		e = tx.QueryRowContext(ctx, `SELECT id,source_id,source_revision,kind,phase,attempts,deadline,COALESCE(base_snapshot,''),resource_revision,not_before,created_at
 FROM catalog_jobs
 WHERE (NOT $2::boolean OR (not_before,created_at,id)>($3::bigint,$4::bigint,$5::text))
 AND (phase='queued' OR phase='running' AND lease_until<=$1) AND (kind<>'device' OR payload IS NOT NULL) AND not_before<=$1 AND deadline>$1 AND attempts<8
 ORDER BY not_before,created_at,id LIMIT 1 FOR UPDATE SKIP LOCKED`, now.Unix(), start != nil || i > 0, after.ready, after.created, after.id).
			Scan(&job.ID, &job.SourceID, &job.SourceRevision, &job.Kind, &job.Phase, &job.Attempts, &job.Deadline, &job.BaseSnapshot, &job.ResourceRevision, &next.ready, &next.created)
		if e == sql.ErrNoRows {
			if tx.Commit() != nil {
				return Job{}, ErrUnavailable
			}
			if s.claimAfter != nil {
				s.claimAfter.CompareAndSwap(start, nil)
			}
			if i > 0 {
				return Job{}, ErrUnavailable
			}
			return Job{}, nil
		}
		if e != nil {
			return Job{}, ErrUnavailable
		}
		// Never acquire a source lock after a job lock. This is only a readability
		// check on the committed record, not an authorization or a lease.
		_, e = s.readSourceRecord(ctx, tx, job.SourceID, false)
		if e == nil {
			break
		}
		if e != errStoredSource {
			return Job{}, ErrUnavailable
		}
		next.id = job.ID
		if i == maxCandidates-1 {
			if tx.Commit() == nil && s.claimAfter != nil {
				s.claimAfter.CompareAndSwap(start, &next)
			}
			return Job{}, ErrUnavailable
		}
		after = next
	}
	job.Phase = "running"
	job.Attempts++
	job.Lease = lease
	job.LeaseUntil = min(now.Unix()+60, job.Deadline)
	_, e = tx.ExecContext(ctx, `UPDATE catalog_jobs SET phase='running',attempts=$2,lease=$3,lease_until=$4,updated_at=$5 WHERE id=$1`, job.ID, job.Attempts, lease, job.LeaseUntil, now.Unix())
	if e != nil {
		return Job{}, ErrUnavailable
	}
	if tx.Commit() != nil {
		return Job{}, ErrUnavailable
	}
	if s.claimAfter != nil && start != nil {
		s.claimAfter.CompareAndSwap(start, nil)
	}
	return job, nil
}
func jobCurrent(ctx context.Context, tx *sql.Tx, job Job, now int64) error {
	var phase, lease, sourceID, kind, base string
	var until, deadline, revision, resourceRevision int64
	var attempts int
	e := tx.QueryRowContext(ctx, `SELECT phase,lease,lease_until,deadline,source_revision,source_id,kind,attempts,COALESCE(base_snapshot,''),resource_revision FROM catalog_jobs WHERE id=$1 FOR UPDATE`, job.ID).Scan(&phase, &lease, &until, &deadline, &revision, &sourceID, &kind, &attempts, &base, &resourceRevision)
	if e != nil {
		return ErrUnavailable
	}
	if phase != "running" || lease != job.Lease || lease == "" || until <= now || deadline <= now || revision != job.SourceRevision || sourceID != job.SourceID || kind != job.Kind || attempts != job.Attempts || job.Attempts < 1 || job.Attempts > 8 || base != job.BaseSnapshot || resourceRevision != job.ResourceRevision {
		return ErrStale
	}
	return nil
}
func (s *Store) JobInput(ctx context.Context, job Job, now time.Time) (Source, []byte, []byte, []byte, error) {
	tx, e := s.DB.BeginTx(ctx, nil)
	if e != nil {
		return Source{}, nil, nil, nil, ErrUnavailable
	}
	defer tx.Rollback()
	source, e := s.readSource(ctx, tx, job.SourceID, true)
	if e != nil {
		return Source{}, nil, nil, nil, e
	}
	if source.Revision != job.SourceRevision || source.ActiveSnapshot != job.BaseSnapshot || !source.Enabled || source.ValidUntil <= now.Unix() {
		return Source{}, nil, nil, nil, ErrStale
	}
	if e = jobCurrent(ctx, tx, job, now.Unix()); e != nil {
		return Source{}, nil, nil, nil, e
	}
	if e = resourceCurrent(ctx, tx, job, source); e != nil {
		return Source{}, nil, nil, nil, e
	}
	var salt, secret, payload []byte
	if e = tx.QueryRowContext(ctx, `SELECT salt,CASE WHEN mode='device' THEN NULL ELSE secrets END FROM catalog_sources WHERE id=$1`, source.ID).Scan(&salt, &secret); e != nil {
		return Source{}, nil, nil, nil, ErrUnavailable
	}
	if len(secret) > 0 {
		secret, e = s.open(secret, aad("source-secret", source.ID, source.Revision))
		if e != nil {
			return Source{}, nil, nil, nil, e
		}
	}
	if e = tx.QueryRowContext(ctx, `SELECT payload FROM catalog_jobs WHERE id=$1`, job.ID).Scan(&payload); e != nil {
		return Source{}, nil, nil, nil, ErrUnavailable
	}
	if len(payload) > 0 {
		payload, e = s.open(payload, "catalog-job/v1/"+job.ID)
		if e != nil {
			return Source{}, nil, nil, nil, e
		}
	}
	return source, salt, secret, payload, tx.Commit()
}
func (s *Store) Cancel(ctx context.Context, actor Actor, id, request string, now time.Time) error {
	if !identifier.MatchString(id) || !identifier.MatchString(request) {
		return ErrInvalid
	}
	tx, e := s.DB.BeginTx(ctx, nil)
	if e != nil {
		return ErrUnavailable
	}
	defer tx.Rollback()
	var sourceID string
	if e = tx.QueryRowContext(ctx, `SELECT source_id FROM catalog_jobs WHERE id=$1`, id).Scan(&sourceID); e != nil {
		return ErrDenied
	}
	source, e := s.readSource(ctx, tx, sourceID, true)
	if e != nil {
		return e
	}
	if e = authorize(ctx, tx, actor, "sources.sync", "user", source.Owner, now.Unix(), false); e != nil {
		return e
	}
	_, e = tx.ExecContext(ctx, `UPDATE catalog_jobs SET phase='cancelled',reason='cancelled_by_actor',updated_at=$2 WHERE id=$1 AND phase IN('queued','running')`, id, now.Unix())
	if e != nil {
		return ErrUnavailable
	}
	if e = audit(ctx, tx, actor.ID, "job.cancel", id, request, "", "", "cancelled", now.Unix()); e != nil {
		return ErrUnavailable
	}
	return tx.Commit()
}
func (s *Store) Fail(ctx context.Context, job Job, reason string, permanent bool, now time.Time) error {
	allowed := map[string]bool{"subscription_fetch_unavailable": true, "subscription_tls_failed": true, "subscription_access_denied": true, "subscription_access_revoked": true, "subscription_expired": true, "quota_exhausted": true, "subscription_empty_response": true, "subscription_size_limit": true, "subscription_invalid": true, "subscription_unsupported": true, "subscription_ambiguous": true, "resource_unavailable": true, "resource_denied": true}
	if !allowed[reason] {
		reason = "subscription_fetch_unavailable"
	}
	tx, e := s.DB.BeginTx(ctx, nil)
	if e != nil {
		return ErrUnavailable
	}
	defer tx.Rollback()
	source, e := s.readSource(ctx, tx, job.SourceID, true)
	if e != nil {
		return e
	}
	if source.Revision != job.SourceRevision {
		return ErrStale
	}
	if e = jobCurrent(ctx, tx, job, now.Unix()); e != nil {
		return e
	}
	if e = resourceCurrent(ctx, tx, job, source); e != nil {
		return e
	}
	phase := "queued"
	delay := jobRetryDelay(job)
	if permanent {
		phase = "failed"
	}
	state := "refresh_error"
	access := source.AccessState
	if reason == "subscription_access_revoked" || reason == "resource_denied" {
		state = "revoked"
		access = "revoked"
	}
	if reason == "subscription_expired" {
		state = "expired"
		access = "expired"
	}
	if reason == "quota_exhausted" {
		state = "quota_exhausted"
		access = "quota_exhausted"
	}
	if reason == "subscription_access_denied" || reason == "subscription_empty_response" || reason == "subscription_invalid" || reason == "subscription_unsupported" || reason == "subscription_ambiguous" || reason == "subscription_size_limit" {
		// An unreadable response has no profiles to approve. Keep its
		// terminal job and audit outcome as the quarantine receipt. Never
		// retry under the same receipt or change either snapshot pointer.
		phase = "failed"
		state = "quarantined"
	}
	// A review may promote another snapshot without changing the source revision.
	// A failure of the retired input cannot quarantine or reschedule that new head.
	// Authoritative denial applies to the source under the still-current credentials.
	denied := state == "revoked" || state == "expired" || state == "quota_exhausted"
	if denied {
		phase = "failed"
	} else if source.ActiveSnapshot != job.BaseSnapshot {
		return ErrStale
	}
	_, e = tx.ExecContext(ctx, `UPDATE catalog_jobs SET phase=$2,reason=$3,lease='',lease_until=0,not_before=$4,updated_at=$5 WHERE id=$1`, job.ID, phase, reason, now.Unix()+delay, now.Unix())
	if e != nil {
		return ErrUnavailable
	}
	// A confirmed denial retires the right to approve a previous candidate
	// and use validators for its predecessor. Keep both snapshots for history.
	_, e = tx.ExecContext(ctx, `UPDATE catalog_sources SET state=$2,last_sync=$3,next_sync=$4,last_resource_revision=$5,access_state=$6,
 candidate_snapshot=CASE WHEN $7 THEN NULL ELSE candidate_snapshot END,
 fetch_cache=CASE WHEN $7 THEN NULL ELSE fetch_cache END WHERE id=$1`, source.ID, state, now.Unix(), nextSourceSync(source, now.Unix()), job.ResourceRevision, access, denied)
	if e != nil {
		return ErrUnavailable
	}
	if e = audit(ctx, tx, "", "source.sync", source.ID, job.ID, "", "", reason, now.Unix()); e != nil {
		return ErrUnavailable
	}
	return tx.Commit()
}
