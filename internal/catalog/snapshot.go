package catalog

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/subscriptions"
)

// Only the stored snapshot distinguishes a date supplied in this response
// from a retained access limit. Public snapshots still use subscriptions.Quota.
type snapshotQuota struct {
	subscriptions.Quota
	ProviderExpiry bool `json:"providerExpiry,omitempty"`
}

func (s *Store) readSnapshot(ctx context.Context, tx *sql.Tx, source, id string) (Snapshot, []subscriptions.Profile, error) {
	var result Snapshot
	var protected, quota []byte
	e := tx.QueryRowContext(ctx, `SELECT id,source_id,source_revision,content_hash,observed_at,valid_until,count,state,reason,profiles,quota,resource_revision FROM catalog_snapshots WHERE source_id=$1 AND id=$2`, source, id).Scan(&result.ID, &result.SourceID, &result.SourceRevision, &result.Hash, &result.ObservedAt, &result.ValidUntil, &result.Count, &result.State, &result.Reason, &protected, &quota, &result.ResourceRevision)
	if e == sql.ErrNoRows {
		return result, nil, ErrDenied
	}
	if e != nil {
		return result, nil, ErrUnavailable
	}
	raw, e := s.open(protected, aad("snapshot", source+"/"+id, result.SourceRevision))
	defer clear(raw)
	if e != nil || s.hash(raw) != result.Hash {
		return Snapshot{}, nil, ErrUnavailable
	}
	var profiles []StoredProfile
	if json.Unmarshal(raw, &profiles) != nil || len(profiles) != result.Count || len(profiles) > subscriptions.MaxProfiles || json.Unmarshal(quota, &result.Quota) != nil {
		return Snapshot{}, nil, ErrUnavailable
	}
	values := make([]subscriptions.Profile, 0, len(profiles))
	for _, p := range profiles {
		values = append(values, subscriptions.Profile{ID: p.ID, Name: p.Name, Kind: p.Kind, Outbound: p.Outbound})
	}
	return result, values, nil
}
func verifyProfileIDs(source string, salt []byte, profiles []subscriptions.Profile) error {
	if len(salt) != 32 {
		return ErrUnavailable
	}
	for _, p := range profiles {
		raw, _ := json.Marshal(map[string]any{"outbounds": []json.RawMessage{p.Outbound}})
		checked, e := subscriptions.Import(source, salt, "singbox", raw)
		if e != nil || len(checked) != 1 || checked[0].ID != p.ID || checked[0].Kind != p.Kind {
			return ErrInvalid
		}
	}
	return nil
}

func (s *Store) activeFetchCache(protected []byte, source Source) (subscriptions.Cache, error) {
	var cache subscriptions.Cache
	if len(protected) == 0 || source.ActiveSnapshot == "" || source.AccessState != "allowed" {
		return cache, nil
	}
	raw, err := s.open(protected, aad("active-fetch-cache", source.ID+"/"+source.ActiveSnapshot, source.Revision))
	if err != nil {
		// Legacy validators were sealed only to the source revision. They
		// may belong to a quarantined candidate, so force an unconditional read.
		if legacy, legacyErr := s.open(protected, aad("fetch-cache", source.ID, source.Revision)); legacyErr == nil {
			clear(legacy)
			return cache, nil
		}
		return cache, ErrUnavailable
	}
	defer clear(raw)
	if json.Unmarshal(raw, &cache) != nil {
		return subscriptions.Cache{}, ErrUnavailable
	}
	return cache, nil
}

// currentFetchCache is called with the source locked. The only reusable body
// is the accepted, encrypted profile snapshot. A historical head is still
// useful for comparing removals and enforcing quota, never as a cache hit.
func (s *Store) currentFetchCache(ctx context.Context, tx *sql.Tx, source Source) (subscriptions.Cache, bool, error) {
	if !source.Enabled || source.AccessState != "allowed" || source.ActiveSnapshot == "" {
		return subscriptions.Cache{}, false, nil
	}
	var protected []byte
	err := tx.QueryRowContext(ctx, `SELECT s.fetch_cache FROM catalog_sources s
 JOIN catalog_snapshots a ON a.source_id=s.id AND a.id=s.active_snapshot AND a.source_revision=s.revision
 WHERE s.id=$1 AND s.revision=$2 AND s.active_snapshot=$3 AND a.state='active'`,
		source.ID, source.Revision, source.ActiveSnapshot).Scan(&protected)
	if err == sql.ErrNoRows {
		return subscriptions.Cache{}, false, nil
	}
	if err != nil {
		return subscriptions.Cache{}, false, ErrUnavailable
	}
	cache, err := s.activeFetchCache(protected, source)
	return cache, err == nil, err
}

// SyncCache exposes protected working data only to the isolated source worker.
// It is not an inventory/export endpoint and does not extend its lease.
func (s *Store) SyncCache(ctx context.Context, job Job, now time.Time) (subscriptions.Cache, Snapshot, []subscriptions.Profile, error) {
	return s.syncCache(ctx, job, now, true)
}

func (s *Store) syncCache(ctx context.Context, job Job, now time.Time, withProfiles bool) (subscriptions.Cache, Snapshot, []subscriptions.Profile, error) {
	var cache subscriptions.Cache
	tx, e := s.DB.BeginTx(ctx, nil)
	if e != nil {
		return cache, Snapshot{}, nil, ErrUnavailable
	}
	defer tx.Rollback()
	source, e := s.readSource(ctx, tx, job.SourceID, true)
	if e != nil {
		return cache, Snapshot{}, nil, e
	}
	if source.Revision != job.SourceRevision || source.ActiveSnapshot != job.BaseSnapshot || !source.Enabled || source.ValidUntil <= now.Unix() {
		return cache, Snapshot{}, nil, ErrStale
	}
	if e = jobCurrent(ctx, tx, job, now.Unix()); e != nil {
		return cache, Snapshot{}, nil, e
	}
	if e = resourceCurrent(ctx, tx, job, source); e != nil {
		return cache, Snapshot{}, nil, e
	}
	cache, eligible, e := s.currentFetchCache(ctx, tx, source)
	if e != nil {
		return subscriptions.Cache{}, Snapshot{}, nil, e
	}
	var previous Snapshot
	var profiles []subscriptions.Profile
	if withProfiles && eligible {
		previous, profiles, e = s.readSnapshot(ctx, tx, source.ID, source.ActiveSnapshot)
		if e != nil {
			return subscriptions.Cache{}, Snapshot{}, nil, e
		}
	}
	if e = tx.Commit(); e != nil {
		return subscriptions.Cache{}, Snapshot{}, nil, ErrUnavailable
	}
	return cache, previous, profiles, nil
}

func (s *Store) sealProfiles(result *Snapshot, salt []byte, profiles []subscriptions.Profile) ([]byte, error) {
	if err := verifyProfileIDs(result.SourceID, salt, profiles); err != nil {
		return nil, err
	}
	raw, err := protectedProfiles(profiles)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	result.Count = len(profiles)
	result.Hash = s.hash(raw)
	return s.seal(raw, aad("snapshot", result.SourceID+"/"+result.ID, result.SourceRevision))
}

// Complete validates new input before taking the final source and job locks.
func (s *Store) Complete(ctx context.Context, job Job, profiles []subscriptions.Profile, quota subscriptions.Quota, cache subscriptions.Cache, now time.Time) (Snapshot, error) {
	return s.complete(ctx, job, profiles, quota, cache, nil, now)
}

// For a server 304, sent contains the validators of the original request.
// The provider may return different validators for the next request.
func (s *Store) complete(ctx context.Context, job Job, profiles []subscriptions.Profile, quota subscriptions.Quota, cache subscriptions.Cache, sent *subscriptions.Cache, now time.Time) (Snapshot, error) {
	source, salt, _, _, e := s.JobInput(ctx, job, now)
	if e != nil {
		return Snapshot{}, e
	}
	if sent != nil && (source.Mode != "server" || job.Kind != "fetch" || len(profiles) != 0 || *sent == (subscriptions.Cache{})) {
		return Snapshot{}, subscriptions.ErrInvalid
	}
	id, e := random()
	if e != nil {
		return Snapshot{}, e
	}
	result := Snapshot{ID: id, SourceID: source.ID, SourceRevision: source.Revision, ObservedAt: now.Unix(), State: "candidate", Quota: quota, ResourceRevision: job.ResourceRevision}
	var protected []byte
	if sent == nil {
		protected, e = s.sealProfiles(&result, salt, profiles)
		if e != nil {
			return Snapshot{}, e
		}
	}
	cacheRaw, _ := json.Marshal(cache)
	protectedCache, e := s.seal(cacheRaw, aad("active-fetch-cache", source.ID+"/"+result.ID, source.Revision))
	clear(cacheRaw)
	if e != nil {
		return Snapshot{}, e
	}
	tx, e := s.DB.BeginTx(ctx, nil)
	if e != nil {
		return Snapshot{}, ErrUnavailable
	}
	defer tx.Rollback()
	current, e := s.readSource(ctx, tx, source.ID, true)
	if e != nil {
		return Snapshot{}, e
	}
	if current.Revision != job.SourceRevision || current.ActiveSnapshot != job.BaseSnapshot || !current.Enabled || current.ValidUntil <= now.Unix() {
		return Snapshot{}, ErrStale
	}
	if e = jobCurrent(ctx, tx, job, now.Unix()); e != nil {
		return Snapshot{}, e
	}
	if e = resourceCurrent(ctx, tx, job, current); e != nil {
		return Snapshot{}, e
	}
	if sent != nil {
		bound, eligible, err := s.currentFetchCache(ctx, tx, current)
		if err != nil {
			return Snapshot{}, err
		}
		if !eligible || bound != *sent {
			return Snapshot{}, ErrStale
		}
	}
	// A missing header may preserve a prior limit, never establish recovery
	// from a more recent confirmed denial. Validate before inheriting metadata.
	if current.AccessState == "quota_exhausted" && !quota.Known ||
		current.AccessState == "expired" && quota.ExpiresAt <= now.Unix() {
		return Snapshot{}, subscriptions.ErrInvalid
	}
	var previous []subscriptions.Profile
	if current.ActiveSnapshot != "" {
		old, values, e := s.readSnapshot(ctx, tx, source.ID, current.ActiveSnapshot)
		if e != nil {
			return Snapshot{}, e
		}
		previous = values
		if sent != nil {
			// Recheck the cached profiles under the current parser and bind
			// exactly this content to the new observation and quota.
			profiles = values
			protected, e = s.sealProfiles(&result, salt, profiles)
			if e != nil {
				return Snapshot{}, e
			}
			if result.Hash != old.Hash {
				return Snapshot{}, ErrUnavailable
			}
		}
		pending := current.CandidateSnapshot != "" && current.CandidateSnapshot != current.ActiveSnapshot
		missingQuota := !quota.Known && old.Quota.Known
		missingExpiry := quota.ExpiresAt == 0 && old.Quota.ExpiresAt > 0
		if current.AccessState == "unknown" && pending && quota.ExpiresAt == 0 && old.Quota.ExpiresAt == 0 {
			// The first confirmed deadline may belong to a recovery candidate
			// while the previous, denied head had no recorded expiry.
			var rawQuota []byte
			var candidate subscriptions.Quota
			if err := tx.QueryRowContext(ctx, `SELECT quota FROM catalog_snapshots WHERE source_id=$1 AND id=$2`,
				source.ID, current.CandidateSnapshot).Scan(&rawQuota); err != nil || json.Unmarshal(rawQuota, &candidate) != nil {
				return Snapshot{}, ErrUnavailable
			}
			if candidate.ExpiresAt > 0 {
				return Snapshot{}, subscriptions.ErrInvalid
			}
		}
		if missingQuota || missingExpiry {
			// Inheriting the predecessor's deadline must not replace a
			// pending review or retire it when the predecessor expires.
			if current.AccessState == "unknown" || pending && missingExpiry {
				return Snapshot{}, subscriptions.ErrInvalid
			}
			if missingQuota {
				result.Quota = old.Quota
			} else {
				// Fresh counters do not renew a confirmed deadline, even on
				// a conditional refresh or an explicit zero expiry.
				result.Quota.ExpiresAt = old.Quota.ExpiresAt
			}
		}
	}
	result.ValidUntil = min(current.ValidUntil, now.Unix()+current.MaxStaleSeconds)
	if result.Quota.ExpiresAt > 0 {
		result.ValidUntil = min(result.ValidUntil, result.Quota.ExpiresAt)
	}
	if result.ValidUntil <= now.Unix() {
		return Snapshot{}, subscriptions.ErrExpired
	}
	refs, pending, e := publishedReferences(ctx, tx, source.ID)
	if e != nil {
		return Snapshot{}, e
	}
	if pending {
		for _, active := range previous {
			refs[active.ID] = true
		}
	}
	promotion, e := subscriptions.Assess(previous, profiles, refs)
	if e != nil {
		return Snapshot{}, e
	}
	result.Reason = promotion.Reason
	result.State = "quarantined"
	if promotion.Allowed {
		result.State = "active"
	}
	if result.Quota.Known && result.Quota.Limit > 0 && result.Quota.Used >= result.Quota.Limit {
		result.State = "quarantined"
		result.Reason = "quota_exhausted"
	}
	// Use the original response even for a 304. Inheritance above can keep
	// an older deadline across a credential change without confirming it.
	quotaRaw, _ := json.Marshal(snapshotQuota{
		Quota:          result.Quota,
		ProviderExpiry: source.Mode != "manual" && quota.Known && quota.ObservedAt > 0 && quota.ExpiresAt > 0 && quota.ExpiresAt == result.Quota.ExpiresAt,
	})
	_, e = tx.ExecContext(ctx, `INSERT INTO catalog_snapshots(id,source_id,source_revision,content_hash,observed_at,valid_until,count,profiles,state,reason,quota,resource_revision) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, result.ID, result.SourceID, result.SourceRevision, result.Hash, result.ObservedAt, result.ValidUntil, result.Count, protected, result.State, result.Reason, quotaRaw, result.ResourceRevision)
	if e != nil {
		return Snapshot{}, ErrUnavailable
	}
	state := "quarantined"
	access := current.AccessState
	active := current.ActiveSnapshot
	if result.State == "active" {
		state = "active"
		access = "allowed"
		active = result.ID
		if current.ActiveSnapshot != "" {
			if _, e = tx.ExecContext(ctx, `UPDATE catalog_snapshots SET state='superseded' WHERE id=$1`, current.ActiveSnapshot); e != nil {
				return Snapshot{}, ErrUnavailable
			}
		}
	}
	if result.Reason == "quota_exhausted" {
		state = "quota_exhausted"
		access = "quota_exhausted"
	} else if result.State == "quarantined" && access != "allowed" && current.Mode != "manual" {
		// The full fresh provider response is eligible for review. The old
		// head is still ineligible for selection and conditional requests.
		access = "unknown"
	}
	var activeValue any
	if active != "" {
		activeValue = active
	}
	_, e = tx.ExecContext(ctx, `UPDATE catalog_sources SET active_snapshot=$2,candidate_snapshot=$3,state=$4,last_sync=$5,next_sync=$6,
 fetch_cache=CASE WHEN $4='active' THEN $7 WHEN $4='quota_exhausted' THEN NULL ELSE fetch_cache END,
 last_resource_revision=$8,access_state=$9 WHERE id=$1`, source.ID, activeValue, result.ID, state, now.Unix(), nextSourceSync(source, now.Unix()), protectedCache, job.ResourceRevision, access)
	if e != nil {
		return Snapshot{}, ErrUnavailable
	}
	_, e = tx.ExecContext(ctx, `UPDATE catalog_jobs SET phase='succeeded',reason=$2,lease='',lease_until=0,updated_at=$3,payload=NULL WHERE id=$1`, job.ID, result.Reason, now.Unix())
	if e != nil {
		return Snapshot{}, ErrUnavailable
	}
	_, e = tx.ExecContext(ctx, `INSERT INTO catalog_outbox(id,event_version,kind,source_id,snapshot_id,created_at) VALUES($1,1,$2,$3,$4,$5)`, result.ID, "source."+result.State, source.ID, result.ID, now.Unix())
	if e != nil {
		return Snapshot{}, ErrUnavailable
	}
	if e = audit(ctx, tx, "", "source.snapshot", source.ID, job.ID, "", result.Hash, result.State, now.Unix()); e != nil {
		return Snapshot{}, ErrUnavailable
	}
	return result, tx.Commit()
}

func (s *Store) Abandon(ctx context.Context, job Job, now time.Time) error {
	_, e := s.DB.ExecContext(ctx, `UPDATE catalog_jobs SET phase='cancelled',reason='stale_inputs',lease='',lease_until=0,updated_at=$3 WHERE id=$1 AND lease=$2 AND phase='running'`, job.ID, job.Lease, now.Unix())
	if e != nil {
		return ErrUnavailable
	}
	return nil
}
