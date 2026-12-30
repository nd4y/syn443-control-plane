package deviceprovisioning

import (
	"context"
	"database/sql"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

type localTrialDestination struct {
	id      string
	untilMs int64
	ready   bool
}

func (localTrialDestination) String() string     { return "LocalTrialDestination([redacted])" }
func (v localTrialDestination) GoString() string { return v.String() }

func localTrialRouteRequest(req enrollment.LocalTrialDeliveryRequest, now time.Time) bool {
	if now.Before(time.UnixMilli(1)) || !now.Before(time.UnixMilli(localtrial.MaxInteger-240000)) ||
		req.UntilMs <= now.UnixMilli() || req.UntilMs > localtrial.MaxInteger ||
		len(req.TargetDevice) < 24 || !localTrialMetadataDevice.MatchString(req.TargetDevice) || !localTrialMetadataContent.MatchString(req.BaselineContentHash) ||
		req.SecurityEpoch < 1 || req.SecurityEpoch > localtrial.MaxInteger || req.SessionGeneration < 0 || req.SessionGeneration > localtrial.MaxInteger ||
		req.BaselinePolicyRevision < 1 || req.BaselinePolicyRevision > localtrial.MaxInteger ||
		req.BaselineActivationGeneration < 1 || req.BaselineActivationGeneration > localtrial.MaxInteger {
		return false
	}
	for _, digest := range []string{req.WitnessID, req.TrialID, req.Owner, req.KeyThumbprint, req.GrantHash,
		req.ServiceAuthority, req.BaselineEnvelopeHash, req.AdminIntentHash} {
		if len(digest) != 43 || !archiveAdmissionDigest(digest) {
			return false
		}
	}
	return true
}

// resolveLocalTrial is only a locator for Enrollment's already committed v2
// witness. Control cannot read the private witness, projection or permit. The
// selected publisher must independently check the full request and custody.
func (c *ConfigurationControl) resolveLocalTrial(ctx context.Context, req enrollment.LocalTrialDeliveryRequest, now time.Time) (localTrialDestination, error) {
	var zero localTrialDestination
	started := time.Now()
	if c == nil || !c.localTrialPreflight.matches(c) || ctx == nil || ctx.Err() != nil || !localTrialRouteRequest(req, now) {
		return zero, enrollment.ErrDenied
	}
	owner := c.localTrialPreflight
	ctx, cancel := context.WithTimeout(ctx, time.Duration(min(req.UntilMs-now.UnixMilli(), 5000))*time.Millisecond)
	defer cancel()
	current := func() time.Time { return now.Add(time.Since(started)) }
	live := func(until int64) bool {
		epoch, err := localtrial.AdmissionEpoch(ctx, owner.admission.head)
		return err == nil && epoch == req.SecurityEpoch && ctx.Err() == nil && current().UnixMilli() < until &&
			c.localTrialPreflight == owner && owner.matches(c)
	}
	if !live(req.UntilMs) {
		return zero, enrollment.ErrDenied
	}
	// The existing live fence takes FOR SHARE locks, so a PostgreSQL READ
	// ONLY transaction cannot run it. No statement here writes business data.
	tx, err := owner.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	anchor := current()
	var actor, request string
	// Count before filtering by actor or target. Even identical duplicates
	// are ambiguous. A second check below also covers the reverse mapping.
	err = tx.QueryRowContext(ctx, `WITH candidates AS (
 SELECT actor,request_id FROM public.catalog_audit
 WHERE action='configuration.local-trial.v1' AND before_hash=$1 LIMIT 2
)
SELECT actor,request_id FROM candidates WHERE (SELECT count(*) FROM candidates)=1
 AND octet_length(actor)=43 AND octet_length(request_id) BETWEEN 24 AND 128`, req.WitnessID).Scan(&actor, &request)
	if err == sql.ErrNoRows {
		return zero, enrollment.ErrDenied
	}
	if err != nil {
		return zero, localTrialSQLFailure(err)
	}
	if !archiveAdmissionDigest(actor) || !localTrialMetadataRequest.MatchString(request) {
		return zero, enrollment.ErrDenied
	}
	id := identity.Hash([]byte(localtrial.Action + "\x00" + actor + "\x00" + request))
	stages, err := localTrialRouteAudits(ctx, tx, req, actor, request, id)
	if err != nil {
		return zero, err
	}
	// Also verifies the unique immutable lineage, current witness and exact
	// ACL incarnation. Release its locks before the independent head reread.
	var cutoff int64
	err = tx.QueryRowContext(ctx, `SELECT public.managed_local_trial_admission_fence($1,$2,$3,$4)`,
		id, actor, req.SecurityEpoch, anchor.UnixMilli()).Scan(&cutoff)
	if err != nil {
		return zero, localTrialSQLFailure(err)
	}
	until := min(req.UntilMs, cutoff)
	if cutoff > localtrial.MaxInteger || ctx.Err() != nil || current().UnixMilli() >= until {
		return zero, enrollment.ErrDenied
	}
	if tx.Commit() != nil {
		return zero, enrollment.ErrUnavailable
	}
	if !live(until) {
		return zero, enrollment.ErrDenied
	}
	return localTrialDestination{id: id, untilMs: until, ready: stages.permit != ""}, nil
}

type trialAuditState struct{ approval, permit string }

func (trialAuditState) String() string     { return "trialAuditState([redacted])" }
func (v trialAuditState) GoString() string { return v.String() }

// Read all committed stages in one statement. The definer records the database
// owner as service_actor. An ordinary catalog insert cannot attest a stage.
func localTrialRouteAudits(ctx context.Context, tx *sql.Tx, req enrollment.LocalTrialDeliveryRequest, actor, request, id string) (trialAuditState, error) {
	rows, err := tx.QueryContext(ctx, `SELECT action,
 CASE WHEN octet_length(before_hash)=43 THEN before_hash ELSE '' END,
 CASE WHEN octet_length(after_hash)=43 THEN after_hash ELSE '' END,
 id>0 AND target=$5 AND service_actor=(SELECT pg_get_userbyid(datdba) FROM pg_catalog.pg_database WHERE datname=current_database())
 AND CASE action
  WHEN 'configuration.local-trial.witness' THEN actor=$6 AND outcome='accepted'
  WHEN 'configuration.local-trial.v1' THEN actor=$2 AND request_id=$3 AND outcome='accepted'
  WHEN 'configuration.local-trial.retain' THEN actor=$2 AND outcome='retained'
  WHEN 'configuration.local-trial.approve' THEN actor=$2 AND outcome='approved'
  WHEN 'configuration.local-trial.project' THEN actor=$2 AND outcome='projected'
  WHEN 'configuration.local-trial.issue' THEN actor=$2 AND outcome='issued'
  ELSE false END
 FROM public.catalog_audit
 WHERE (action='configuration.local-trial.witness' AND request_id=$1)
 OR (action='configuration.local-trial.v1' AND (before_hash=$1 OR (actor=$2 AND request_id=$3)))
 OR (request_id=$4 AND action IN ('configuration.local-trial.retain','configuration.local-trial.approve',
  'configuration.local-trial.project','configuration.local-trial.issue')) LIMIT 7`,
		req.WitnessID, actor, request, id, req.TargetDevice, req.Owner)
	if err != nil {
		return trialAuditState{}, localTrialSQLFailure(err)
	}
	defer rows.Close()
	type link struct{ before, after string }
	seen := make(map[string]link, 6)
	for rows.Next() {
		var action string
		var hashes link
		var valid bool
		if err = rows.Scan(&action, &hashes.before, &hashes.after, &valid); err != nil {
			return trialAuditState{}, localTrialSQLFailure(err)
		}
		if _, duplicate := seen[action]; duplicate || !valid || !archiveAdmissionDigest(hashes.before) || !archiveAdmissionDigest(hashes.after) {
			return trialAuditState{}, enrollment.ErrDenied
		}
		seen[action] = hashes
	}
	if err = rows.Err(); err != nil {
		return trialAuditState{}, localTrialSQLFailure(err)
	}
	if seen["configuration.local-trial.witness"].before != req.BaselineEnvelopeHash || seen[localtrial.Action].before != req.WitnessID {
		return trialAuditState{}, enrollment.ErrDenied
	}
	if len(seen) == 2 {
		return trialAuditState{}, nil
	}
	// CONFIG commits retention, approval and projection together. Both
	// projection and POLICY issuance refer to the same approval compact.
	_, retained := seen["configuration.local-trial.retain"]
	approval, approved := seen["configuration.local-trial.approve"]
	projection, projected := seen["configuration.local-trial.project"]
	permit, issued := seen["configuration.local-trial.issue"]
	if !retained || !approved || !projected || projection.before != approval.after || (issued && permit.before != approval.after) {
		return trialAuditState{}, enrollment.ErrDenied
	}
	return trialAuditState{approval: approval.after, permit: permit.after}, nil
}
