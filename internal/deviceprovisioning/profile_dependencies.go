package deviceprovisioning

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

// The caller owns the current configuration head lock. Even an empty effective
// graph must mark the revision as indexed, so it is distinct from a legacy head.
func replaceProfileReferences(ctx context.Context, tx *sql.Tx, device string, revision int64, refs []catalog.ProfileReference, origins []layerProfileReference) error {
	if len(origins) < len(refs) || len(refs) == 0 && len(origins) > 0 {
		return enrollment.ErrDenied
	}
	// Publication and legacy recovery replace one committed projection. Hold
	// shared locks for both sides, including the last removal. A retirement
	// checks the same source exclusively under its catalog row lock.
	ids := make([]string, 0, len(refs))
	for _, ref := range refs {
		ids = append(ids, ref.SourceID)
	}
	names, err := json.Marshal(ids)
	if err != nil {
		return enrollment.ErrDenied
	}
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended($3 || source_id,0))
		FROM (SELECT source_id FROM managed_configuration_profile_refs WHERE device=$1
			UNION SELECT jsonb_array_elements_text($2::jsonb)) affected ORDER BY source_id`, device, string(names), catalog.SourceMembershipLock); err != nil {
		return enrollment.ErrUnavailable
	}
	// The parent delete also removes this device's previous layer origins.
	if _, err := tx.ExecContext(ctx, `DELETE FROM managed_configuration_profile_refs WHERE device=$1`, device); err != nil {
		return enrollment.ErrUnavailable
	}
	if len(refs) > 0 {
		insert := func(query string, values any, count int) error {
			raw, err := json.Marshal(values)
			if err != nil {
				return enrollment.ErrDenied
			}
			result, err := tx.ExecContext(ctx, query, device, string(raw))
			if err != nil {
				return enrollment.ErrUnavailable
			}
			if n, err := result.RowsAffected(); err != nil || n != int64(count) {
				return enrollment.ErrConflict
			}
			return nil
		}
		if err := insert(`INSERT INTO managed_configuration_profile_refs(device,source_id,profile_id)
			SELECT $1,r."sourceId",r."profileId" FROM jsonb_to_recordset($2::jsonb) AS r("sourceId" text,"profileId" text)`, refs, len(refs)); err != nil {
			return err
		}
		if err := insert(`INSERT INTO managed_configuration_layer_profile_refs(device,source_id,profile_id,kind,id,revision)
			SELECT $1,r."sourceId",r."profileId",r.kind,r."layerId",r.revision FROM jsonb_to_recordset($2::jsonb)
			AS r("sourceId" text,"profileId" text,kind text,"layerId" text,revision bigint)`, origins, len(origins)); err != nil {
			return err
		}
	}
	r, err := tx.ExecContext(ctx, `UPDATE managed_configuration_heads SET indexed_profile_revision=revision,indexed_layer_revision=revision,profile_retry_after_ms=0 WHERE device=$1 AND revision=$2`, device, revision)
	if err != nil {
		return enrollment.ErrUnavailable
	}
	if n, err := r.RowsAffected(); err != nil || n != 1 {
		return enrollment.ErrConflict
	}
	return nil
}

// Recover the source/profile identities and origins from one previously committed
// proposal. This does not issue a grant, renew a lease or replay a publication.
func (p *ConfigurationPublisher) recoverProfileReferences(ctx context.Context, now time.Time) error {
	tx, err := p.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	var device, hash, previewID, actor, ticket string
	var revision, issued int64
	var protected []byte
	err = tx.QueryRowContext(ctx, `SELECT h.device,h.revision,h.body_hash,v.preview,v.actor,p.ticket,p.issued_at_ms,p.body
		FROM managed_configuration_heads h JOIN managed_configuration_versions v ON (v.device,v.revision,v.body_hash)=(h.device,h.revision,h.body_hash)
		JOIN managed_configuration_previews p ON (p.id,p.actor,p.body_hash)=(v.preview,v.actor,v.body_hash)
		WHERE (h.indexed_profile_revision<>h.revision OR h.indexed_layer_revision<>h.revision) AND h.profile_retry_after_ms<=$1
		ORDER BY h.profile_retry_after_ms,h.device LIMIT 1 FOR UPDATE OF h SKIP LOCKED`, now.UnixMilli()).
		Scan(&device, &revision, &hash, &previewID, &actor, &ticket, &issued, &protected)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return enrollment.ErrUnavailable
	}
	raw, err := p.Store.Open(protected, layerProposalAAD(previewID))
	auth, verification := configuration.VerifyPreview(ctx, ticket, p.Roots, p.Origin, actor, time.UnixMilli(issued))
	var proposal LayerProposal
	var refs []catalog.ProfileReference
	var origins []layerProfileReference
	if err == nil && verification == nil && auth.IssuedAtMs == issued && auth.DraftHash == hash && configurationHash(raw) == hash && identity.DecodeConfiguration(raw, &proposal) == nil {
		refs, origins, err = storedProfileReferences(ctx, proposal.Bundles, auth.Recipients, device, revision)
	}
	if err != nil || refs == nil {
		// Keep the conservative fence and let other devices recover first.
		if _, err = tx.ExecContext(ctx, `UPDATE managed_configuration_heads SET profile_retry_after_ms=$2 WHERE device=$1`, device, now.Add(15*time.Minute).UnixMilli()); err != nil {
			return enrollment.ErrUnavailable
		}
		if err = tx.Commit(); err != nil {
			return enrollment.ErrUnavailable
		}
		return enrollment.ErrDenied
	}
	if err = replaceProfileReferences(ctx, tx, device, revision, refs, origins); err != nil {
		return err
	}
	return tx.Commit()
}
