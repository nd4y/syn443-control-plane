package catalog

import (
	"context"
	"database/sql"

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
