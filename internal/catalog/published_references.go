package catalog

import (
	"context"
	"crypto/hmac"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/subscriptions"
)

// A NULL profile means an earlier configuration has not yet been indexed.
// Until the publisher reads that committed plan, preserve the current source's
// existing profiles when assessing a removal.
func publishedReferences(ctx context.Context, tx *sql.Tx, source string) (map[string]bool, bool, error) {
	rows, err := tx.QueryContext(ctx, `SELECT profile_id FROM catalog_dependencies WHERE source_id=$1
		UNION SELECT profile_id FROM catalog_published_references WHERE source_id=$1 OR source_id IS NULL`, source)
	if err != nil {
		return nil, false, ErrUnavailable
	}
	defer rows.Close()
	refs := map[string]bool{}
	var pending bool
	for rows.Next() {
		var id sql.NullString
		if err = rows.Scan(&id); err != nil {
			return nil, false, ErrUnavailable
		}
		if id.Valid {
			refs[id.String] = true
		} else {
			pending = true
		}
	}
	if rows.Err() != nil {
		return nil, false, ErrUnavailable
	}
	return refs, pending, nil
}

// A source administrator may see its profile identifiers but no recipient
// names, unrelated sources, or mutable configuration bodies. Incomplete
// indicates that one or both counts can be lower bounds.
type SourceReferencePreview struct {
	ImpactHash          string   `json:"impactHash,omitempty"`
	ProfileIDs          []string `json:"profileIds"`
	Incomplete          bool     `json:"incomplete"`
	PublishedReferences int64    `json:"publishedReferences"`
	LayerReferences     int64    `json:"layerReferences"`
}

func sourceReferencePreview(ctx context.Context, tx *sql.Tx, source string) (SourceReferencePreview, error) {
	result := SourceReferencePreview{ProfileIDs: []string{}}
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM catalog_published_references WHERE source_id IS NULL)
		OR EXISTS(SELECT FROM catalog_assigned_layer_references WHERE source_id IS NULL)`).Scan(&result.Incomplete); err != nil {
		return SourceReferencePreview{}, ErrUnavailable
	}
	// The repeatable-read source detail transaction gives both queries one snapshot.
	// Retain the independent catalog records. They lack the layer kind needed
	// to match them reliably to a version from a published configuration.
	rows, err := tx.QueryContext(ctx, `SELECT profile_id COLLATE "C",
		count(*) FILTER (WHERE published), count(*) FILTER (WHERE NOT published)
		FROM (
			SELECT profile_id, false AS published FROM catalog_dependencies WHERE source_id=$1
			UNION ALL
			SELECT profile_id, false FROM catalog_assigned_layer_references WHERE source_id=$1
			UNION ALL
			SELECT profile_id, true FROM catalog_published_references WHERE source_id=$1
		) AS refs GROUP BY 1 ORDER BY 1 LIMIT $2`, source, subscriptions.MaxProfiles+1)
	if err != nil {
		return SourceReferencePreview{}, ErrUnavailable
	}
	defer rows.Close()
	const maxExactCount int64 = 1<<53 - 1
	for rows.Next() {
		var id string
		var published, layers int64
		if rows.Scan(&id, &published, &layers) != nil || !identifier.MatchString(id) ||
			len(result.ProfileIDs) >= subscriptions.MaxProfiles ||
			published < 0 || published > maxExactCount-result.PublishedReferences ||
			layers < 0 || layers > maxExactCount-result.LayerReferences {
			return SourceReferencePreview{}, ErrUnavailable
		}
		result.ProfileIDs = append(result.ProfileIDs, id)
		result.PublishedReferences += published
		result.LayerReferences += layers
	}
	if rows.Err() != nil {
		return SourceReferencePreview{}, ErrUnavailable
	}
	return result, nil
}

// SourceMembershipLock identifies one composition shared by the publisher
// and its recovery path. It grants no catalog or configuration read access.
const SourceMembershipLock = "source-membership/v1/"

func validImpactHash(value string) bool {
	if len(value) != 43 {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return err == nil && len(raw) == 32
}

// The reader uses one repeatable snapshot. The writer takes the source,
// resource and membership locks before reading the same projection again.
func (s *Store) reviewedReferences(ctx context.Context, tx *sql.Tx, actor Actor, source Source, disabled bool) (SourceReferencePreview, error) {
	preview, err := sourceReferencePreview(ctx, tx, source.ID)
	if err != nil {
		return SourceReferencePreview{}, err
	}
	var pending bool
	var managed, legacy []byte
	err = tx.QueryRowContext(ctx, `SELECT
		EXISTS (SELECT FROM catalog_source_membership WHERE source_id IS NULL),
		(SELECT membership FROM catalog_source_membership WHERE source_id=$1),
		(SELECT sha256(string_agg(entry,''::bytea ORDER BY entry)) FROM (
			SELECT sha256(convert_to(jsonb_build_array(owner,layer_id,layer_revision,profile_id)::text,'UTF8')) AS entry
			FROM catalog_dependencies WHERE source_id=$1
		) old_refs)`, source.ID).Scan(&pending, &managed, &legacy)
	if err != nil {
		return SourceReferencePreview{}, ErrUnavailable
	}
	if pending {
		preview.Incomplete = true
		return preview, nil
	}
	// The catalog API only receives the combined digest of managed recipients.
	// Bind the public review to the operator, state, source and exact set.
	body, err := json.Marshal(struct {
		Actor, Source, State string
		Revision             int64
		ResourceDisabled     bool
		Preview              SourceReferencePreview
		Managed, Legacy      []byte
	}{actor.ID, source.ID, source.State, source.Revision, disabled, preview, managed, legacy})
	if err != nil {
		return SourceReferencePreview{}, ErrUnavailable
	}
	preview.ImpactHash = s.hash([]byte("source-retirement/v1\x00"), body)
	return preview, nil
}

func (s *Store) verifyRetirement(ctx context.Context, tx *sql.Tx, actor Actor, old Source, expected string, now time.Time) (int64, error) {
	if expected == "" {
		return 0, ErrConflict
	}
	// The current source was read FOR UPDATE. New legacy rows need a key
	// share through their foreign key. Protect the existing rows as well.
	if _, err := tx.ExecContext(ctx, `SELECT profile_id FROM catalog_dependencies WHERE source_id=$1 FOR SHARE`, old.ID); err != nil {
		return 0, ErrUnavailable
	}
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, SourceMembershipLock+old.ID); err != nil {
		return 0, ErrUnavailable
	}
	current, disabled, changesAt, err := sourceReadStatus(ctx, tx, old, now, true)
	if err != nil {
		return 0, err
	}
	impact, err := s.reviewedReferences(ctx, tx, actor, current, disabled)
	if err != nil {
		return 0, err
	}
	if !hmac.Equal([]byte(impact.ImpactHash), []byte(expected)) {
		return 0, ErrConflict
	}
	return changesAt, nil
}
