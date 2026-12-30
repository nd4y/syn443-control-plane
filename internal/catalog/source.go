package catalog

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"
)

// Only the scheduler can distinguish a single unreadable source from a
// database failure. Other readers still receive the same opaque error.
var errStoredSource = errors.New("catalog_source_unreadable")

// The provider is part of the encrypted source record and read responses.
// It is never client input: keep Source and the hash of source.put unchanged.
type sourceRecord struct {
	Source
	ProviderType string `json:"providerType"`
}

func sourceWithProvider(s Source) sourceRecord {
	var provider string
	switch s.Mode {
	case "manual":
		provider = "subscription.manual"
	case "server", "device":
		provider = "subscription.url"
	case "resource":
		// PutSource checks the locked resource kind before writing this record.
		if s.ResourceID == "" || s.ExternalUserID == "" {
			return sourceRecord{}
		}
		provider = "panel.remnawave"
	}
	if s.Mode != "resource" && (s.ResourceID != "" || s.ExternalUserID != "") {
		return sourceRecord{}
	}
	return sourceRecord{Source: s, ProviderType: provider}
}

// A legacy spec lacks providerType. Only that absence is accepted: null,
// an empty value and an inconsistent type all reject the encrypted record.
func decodeSourceRecord(raw []byte, out *Source) error {
	var spec struct {
		Source
		ProviderType json.RawMessage `json:"providerType"`
	}
	if json.Unmarshal(raw, &spec) != nil {
		return errStoredSource
	}
	want := sourceWithProvider(spec.Source).ProviderType
	var stored string
	if want == "" || spec.ProviderType != nil && (json.Unmarshal(spec.ProviderType, &stored) != nil || stored != want) {
		return errStoredSource
	}
	*out = spec.Source
	return nil
}

func (s *Store) readSource(ctx context.Context, tx *sql.Tx, id string, lock bool) (Source, error) {
	source, err := s.readSourceRecord(ctx, tx, id, lock)
	if err == errStoredSource {
		return Source{}, ErrUnavailable
	}
	return source, err
}

func (s *Store) readSourceRecord(ctx context.Context, tx *sql.Tx, id string, lock bool) (Source, error) {
	var source Source
	var raw []byte
	var revision int64
	var active, candidate, resource sql.NullString
	var state, owner, mode, access, fetchDevice string
	var enabled bool
	var last, next, valid, refresh, stale, lastResource int64
	query := `SELECT spec,revision,active_snapshot,candidate_snapshot,state,last_sync,next_sync,owner,mode,resource_id,enabled,valid_until,refresh_seconds,max_stale_seconds,last_resource_revision,access_state,fetch_device_id FROM catalog_sources WHERE id=$1`
	if lock {
		query += " FOR UPDATE"
	}
	e := tx.QueryRowContext(ctx, query, id).Scan(&raw, &revision, &active, &candidate, &state, &last, &next, &owner, &mode, &resource, &enabled, &valid, &refresh, &stale, &lastResource, &access, &fetchDevice)
	if e == sql.ErrNoRows {
		return source, ErrDenied
	}
	if e != nil {
		return source, ErrUnavailable
	}
	raw, e = s.open(raw, aad("source", id, revision))
	if e != nil || decodeSourceRecord(raw, &source) != nil || source.ID != id || source.Revision != revision || source.Owner != owner || source.Mode != mode || source.ResourceID != resource.String || source.Enabled != enabled || source.ValidUntil != valid || source.RefreshSeconds != refresh || source.MaxStaleSeconds != stale || source.FetchDeviceID != fetchDevice {
		return Source{}, errStoredSource
	}
	source.ActiveSnapshot = active.String
	source.CandidateSnapshot = candidate.String
	source.State = state
	source.LastSync = last
	source.NextSync = next
	source.LastResourceRevision = lastResource
	source.AccessState = access
	return source, nil
}

// SourceDetail adds read-only metadata without changing the stored source.
type SourceDetail struct {
	sourceRecord
	ResourceDisabled  bool                   `json:"resourceDisabled"`
	RouteDependencies SourceReferencePreview `json:"routeDependencies"`
}

func (s *Store) GetSource(ctx context.Context, actor Actor, id string, now time.Time) (Source, error) {
	detail, err := s.GetSourceDetail(ctx, actor, id, now)
	return detail.Source, err
}

// GetSourceDetail returns the authorized, operator-bound retirement review
// and its dependency summary from the same snapshot as the source status.
func (s *Store) GetSourceDetail(ctx context.Context, actor Actor, id string, now time.Time) (SourceDetail, error) {
	tx, e := s.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
	if e != nil {
		return SourceDetail{}, ErrUnavailable
	}
	defer tx.Rollback()
	source, e := s.readSource(ctx, tx, id, false)
	if e != nil {
		return SourceDetail{}, e
	}
	if e = authorize(ctx, tx, actor, "sources.read", "user", source.Owner, now.Unix(), false); e != nil {
		return SourceDetail{}, e
	}
	source, resourceDisabled, _, e := sourceReadStatus(ctx, tx, source, now, true)
	if e != nil {
		return SourceDetail{}, e
	}
	impact, e := s.reviewedReferences(ctx, tx, actor, source, resourceDisabled)
	if e != nil {
		return SourceDetail{}, e
	}
	return SourceDetail{sourceRecord: sourceWithProvider(source), ResourceDisabled: resourceDisabled, RouteDependencies: impact}, tx.Commit()
}
func sourceStatus(ctx context.Context, tx *sql.Tx, source Source, now time.Time) (Source, error) {
	source, _, _, err := sourceReadStatus(ctx, tx, source, now, false)
	return source, err
}

// Only source.get needs the panel flag when the source itself is disabled.
// A higher-priority source state must not hide a stopped panel from the editor.
func sourceReadStatus(ctx context.Context, tx *sql.Tx, source Source, now time.Time, detail bool) (Source, bool, int64, error) {
	var e error
	// Zero means the displayed state has no future time boundary.
	var changesAt int64
	if !source.Enabled {
		source.State = "disabled"
	} else if source.AccessState == "revoked" || source.AccessState == "expired" || source.AccessState == "quota_exhausted" {
		source.State = source.AccessState
	} else if source.ValidUntil <= now.Unix() {
		source.State = "expired"
	} else {
		changesAt = source.ValidUntil
	}
	if changesAt > 0 && source.ActiveSnapshot != "" {
		snapshot := source.ActiveSnapshot
		if (source.AccessState == "allowed" || source.AccessState == "unknown") && source.State == "quarantined" &&
			source.CandidateSnapshot != "" && source.CandidateSnapshot != source.ActiveSnapshot {
			// A previous quota can expire naturally without an explicit denial.
			// Show the deadline of the snapshot under review. The signer still
			// checks the actual active snapshot independently.
			snapshot = source.CandidateSnapshot
		}
		var until int64
		var quotaRaw []byte
		if e = tx.QueryRowContext(ctx, `SELECT valid_until,quota FROM catalog_snapshots WHERE source_id=$1 AND id=$2`, source.ID, snapshot).Scan(&until, &quotaRaw); e != nil {
			return Source{}, false, 0, ErrUnavailable
		}
		var quota struct {
			ExpiresAt int64 `json:"expiresAt"`
		}
		if json.Unmarshal(quotaRaw, &quota) != nil {
			return Source{}, false, 0, ErrUnavailable
		}
		if quota.ExpiresAt > 0 && quota.ExpiresAt <= now.Unix() {
			source.State = "expired"
			changesAt = 0
		} else {
			if quota.ExpiresAt > 0 {
				changesAt = min(changesAt, quota.ExpiresAt)
			}
			if until <= now.Unix() {
				source.State = "stale"
			} else {
				changesAt = min(changesAt, until)
			}
		}
	}
	if source.Mode == "resource" && (source.Enabled || detail) {
		var enabled bool
		var revision int64
		if e = tx.QueryRowContext(ctx, `SELECT enabled,revision FROM catalog_resources WHERE id=$1`, source.ResourceID).Scan(&enabled, &revision); e != nil {
			return Source{}, false, 0, ErrUnavailable
		}
		if source.Enabled && !enabled && source.State != "revoked" && source.State != "expired" && source.State != "quota_exhausted" {
			source.State = "resource_disabled"
		} else if revision != source.LastResourceRevision && source.State == "active" {
			source.State = "refresh_pending"
		}
		return source, !enabled, changesAt, nil
	}
	return source, false, changesAt, nil
}

// PutSource uses expected revision, live authority and one immutable operation
// identity. Neither an endpoint change nor a failed fetch extends an old lease.
func (s *Store) PutSource(ctx context.Context, actor Actor, source Source, secret SecretPatch, request string, now time.Time) (Source, error) {
	return s.PutReviewedSource(ctx, actor, source, secret, "", request, now)
}

// PutReviewedSource consumes the source.get review only for a transition
// from enabled to disabled, even if the last read showed no dependencies.
func (s *Store) PutReviewedSource(ctx context.Context, actor Actor, source Source, secret SecretPatch, impactHash, request string, now time.Time) (Source, error) {
	started := time.Now()
	if impactHash != "" && (!validImpactHash(impactHash) || source.Enabled || source.Revision == 0) {
		return Source{}, ErrInvalid
	}
	if source.Validate(now) != nil || !identifier.MatchString(request) || source.State != "" || source.ActiveSnapshot != "" || source.CandidateSnapshot != "" || source.LastSync != 0 || source.NextSync != 0 || source.LastResourceRevision != 0 || source.AccessState != "" {
		return Source{}, ErrInvalid
	}
	body, _ := json.Marshal(struct {
		Source     Source
		Secret     SecretPatch
		ImpactHash string `json:"ImpactHash,omitempty"`
	}{source, secret, impactHash})
	hash := s.hash(body)
	tx, e := s.DB.BeginTx(ctx, nil)
	if e != nil {
		return Source{}, ErrUnavailable
	}
	defer tx.Rollback()
	grantUntil := actor.SessionUntil
	requireGrant := func(action, kind, id string, sensitive bool) error {
		until, err := lockedGrantUntil(ctx, tx, actor, action, kind, id, now.Unix(), sensitive)
		grantUntil = min(grantUntil, until)
		return err
	}
	if e = requireGrant("sources.write", "user", source.Owner, secret.Operation != "keep"); e != nil {
		return Source{}, e
	}
	if source.Mode == "device" {
		if e = requireGrant("sources.receive", "device", source.FetchDeviceID, false); e != nil {
			return Source{}, e
		}
	}
	if source.Mode == "resource" {
		if e = requireGrant("resources.bind", "resource", source.ResourceID, false); e != nil {
			return Source{}, e
		}
	}
	if impactHash != "" {
		if e = requireGrant("sources.read", "user", source.Owner, false); e != nil {
			return Source{}, e
		}
	}
	// Keep the expiry of every locked row. The durable clock may move on
	// another connection while this transaction waits for the source, its
	// current assignments, a job or an earlier request with the same ID.
	finish := func(stateUntil int64, extension bool) error {
		var floor int64
		if err := tx.QueryRowContext(ctx, `SELECT second FROM catalog_clock WHERE id=true`).Scan(&floor); err != nil {
			return ErrUnavailable
		}
		at := max(floor, now.Add(time.Since(started)).Unix())
		switch {
		case at >= grantUntil:
			return ErrDenied
		case secret.Operation != "keep" && at >= actor.MFAUntil:
			return ErrReauthentication
		case extension && at >= actor.MFAUntil:
			return ErrDenied
		case stateUntil > 0 && at >= stateUntil:
			return ErrConflict
		case source.Enabled && source.ValidUntil <= at:
			return ErrConflict
		}
		return tx.Commit()
	}
	if _, e = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "catalog-owner/"+source.Owner); e != nil {
		return Source{}, ErrUnavailable
	}
	// Serialize same actor/request before observing a lost-reply receipt.
	if _, e = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, actor.ID+"/"+request); e != nil {
		return Source{}, ErrUnavailable
	}
	prior, receiptUntil, e := s.priorOperationUntil(ctx, tx, actor.ID, request, "source.put", source.ID, hash, now.Unix())
	if e != nil {
		return Source{}, e
	}
	if prior != nil {
		var value Source
		if json.Unmarshal(prior, &value) != nil {
			return Source{}, ErrUnavailable
		}
		if e = finish(receiptUntil, false); e != nil {
			return Source{}, e
		}
		return value, nil
	}
	old, e := s.readSource(ctx, tx, source.ID, true)
	exists := e == nil
	if e != nil && e != ErrDenied {
		return Source{}, e
	}
	var previousSecret, sourceSalt []byte
	extendsLease := exists && (source.ValidUntil > old.ValidUntil || source.MaxStaleSeconds > old.MaxStaleSeconds)
	if exists {
		if old.Owner != source.Owner || old.Mode != source.Mode || old.ResourceID != source.ResourceID || old.ExternalUserID != source.ExternalUserID || old.Revision != source.Revision || old.FetchDeviceID != "" && old.FetchDeviceID != source.FetchDeviceID {
			return Source{}, ErrConflict
		}
		if extendsLease && actor.MFAUntil <= now.Unix() {
			return Source{}, ErrDenied
		}
		var protected []byte
		if e = tx.QueryRowContext(ctx, `SELECT secrets,salt FROM catalog_sources WHERE id=$1`, source.ID).Scan(&protected, &sourceSalt); e != nil {
			return Source{}, ErrUnavailable
		}
		if len(protected) > 0 {
			previousSecret, e = s.open(protected, aad("source-secret", source.ID, old.Revision))
			if e != nil {
				return Source{}, e
			}
		}
	} else {
		if source.Revision != 0 {
			return Source{}, ErrConflict
		}
		var count int
		if e = tx.QueryRowContext(ctx, `SELECT count(*) FROM catalog_sources WHERE owner=$1`, source.Owner).Scan(&count); e != nil {
			return Source{}, ErrUnavailable
		}
		if count >= 32 {
			return Source{}, ErrQuota
		}
		sourceSalt = make([]byte, 32)
		if _, e = rand.Read(sourceSalt); e != nil {
			return Source{}, ErrUnavailable
		}
	}
	if source.Mode == "resource" {
		var enabled bool
		var kind string
		if e = tx.QueryRowContext(ctx, `SELECT enabled,provider_type FROM catalog_resources WHERE id=$1 FOR SHARE`, source.ResourceID).Scan(&enabled, &kind); e != nil || kind != "panel.remnawave" {
			return Source{}, ErrDenied
		}
		if !enabled {
			// A stopped panel permits only retirement of the locked binding.
			// The form may shorten the lease and reorder its unique network modes.
			if !exists || !old.Enabled || source.Enabled || extendsLease || secret.Operation != "keep" ||
				source.Name != old.Name || source.Format != old.Format || source.RefreshSeconds != old.RefreshSeconds ||
				len(source.NetworkModes) != len(old.NetworkModes) {
				return Source{}, ErrDenied
			}
			for _, mode := range source.NetworkModes {
				if !slices.Contains(old.NetworkModes, mode) {
					return Source{}, ErrDenied
				}
			}
		}
	}
	nextSecret, e := secret.Apply(previousSecret)
	if e != nil {
		return Source{}, e
	}
	fetches := source.Mode == "server" || source.Mode == "device"
	if len(nextSecret) == 0 {
		if fetches && source.Enabled {
			return Source{}, ErrInvalid
		}
	} else if !fetches {
		return Source{}, ErrInvalid
	} else if _, e = ReadFetchCredential(nextSecret); e != nil {
		return Source{}, e
	}
	var reviewUntil int64
	if exists && old.Enabled && !source.Enabled {
		if reviewUntil, e = s.verifyRetirement(ctx, tx, actor, old, impactHash, now); e != nil {
			return Source{}, e
		}
	} else if impactHash != "" {
		return Source{}, ErrInvalid
	}
	source.Revision++
	source.State = "pending"
	source.ActiveSnapshot = old.ActiveSnapshot
	if source.Mode == "device" && old.FetchDeviceID == "" {
		source.ActiveSnapshot = ""
	}
	source.NextSync = now.Unix()
	source.LastSync = old.LastSync
	source.LastResourceRevision = old.LastResourceRevision
	if !source.Enabled {
		source.State = "disabled"
	}
	raw, _ := json.Marshal(sourceWithProvider(source))
	protected, e := s.seal(raw, aad("source", source.ID, source.Revision))
	if e != nil {
		return Source{}, e
	}
	var protectedSecret []byte
	if len(nextSecret) > 0 {
		protectedSecret, e = s.seal(nextSecret, aad("source-secret", source.ID, source.Revision))
		if e != nil {
			return Source{}, e
		}
	}
	var resource any
	if source.ResourceID != "" {
		resource = source.ResourceID
	}
	fetchModes, _ := json.Marshal(source.NetworkModes)
	if exists {
		_, e = tx.ExecContext(ctx, `UPDATE catalog_sources SET revision=$2,spec=$3,secrets=$4,enabled=$5,valid_until=$6,refresh_seconds=$7,max_stale_seconds=$8,candidate_snapshot=NULL,fetch_cache=NULL,state=$9,next_sync=$10,fetch_device_id=$11,active_snapshot=NULLIF($12,''),fetch_modes=$13::jsonb WHERE id=$1`, source.ID, source.Revision, protected, protectedSecret, source.Enabled, source.ValidUntil, source.RefreshSeconds, source.MaxStaleSeconds, source.State, source.NextSync, source.FetchDeviceID, source.ActiveSnapshot, string(fetchModes))
		if e == nil {
			_, e = tx.ExecContext(ctx, `UPDATE catalog_jobs SET phase='cancelled',reason='source_changed',updated_at=$2 WHERE source_id=$1 AND phase IN('queued','running')`, source.ID, now.Unix())
		}
	} else {
		_, e = tx.ExecContext(ctx, `INSERT INTO catalog_sources(id,owner,revision,spec,secrets,salt,mode,resource_id,enabled,valid_until,refresh_seconds,max_stale_seconds,state,next_sync,fetch_device_id,fetch_modes) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16::jsonb)`, source.ID, source.Owner, source.Revision, protected, protectedSecret, sourceSalt, source.Mode, resource, source.Enabled, source.ValidUntil, source.RefreshSeconds, source.MaxStaleSeconds, source.State, source.NextSync, source.FetchDeviceID, string(fetchModes))
	}
	if e != nil {
		return Source{}, ErrUnavailable
	}
	if e = s.recordOperation(ctx, tx, actor.ID, request, "source.put", source.ID, hash, source, now.Unix()); e != nil {
		return Source{}, ErrUnavailable
	}
	if e = audit(ctx, tx, actor.ID, "source.put", source.ID, request, "", s.hash(protected), "saved", now.Unix()); e != nil {
		return Source{}, ErrUnavailable
	}
	if e = finish(reviewUntil, extendsLease); e != nil {
		return Source{}, e
	}
	return source, nil
}
