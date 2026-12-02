package deviceprovisioning

import (
	"context"
	"database/sql"
	"regexp"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

// Private current SQL evidence, not an authenticated receipt, signed baseline,
// CONFIG admission capability, trial duration or delivery permission. No raw
// subject/session/token, encrypted payload, preview or publication is returned.
type localTrialAdmissionMetadata struct {
	admission, actor, request, bodyHash, intentHash                               string
	witness, trial, preview, previewHash, receiptHash, lineageHash                string
	owner, device, key, grant, envelopeHash, contentHash                          string
	incarnation, until, admittedUntil, requestedAt, acceptedAt, principalUntil    int64
	sessionGeneration, baselineRevision, activationGeneration, epoch, policyEpoch int64
	policyFloor, accountFloor, deviceFloor, baselineNotBefore, baselineOffline    int64
}

func (localTrialAdmissionMetadata) String() string     { return "LocalTrialAdmissionMetadata([redacted])" }
func (m localTrialAdmissionMetadata) GoString() string { return m.String() }

var localTrialMetadataDevice = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)
var localTrialMetadataContent = regexp.MustCompile(`^[0-9a-f]{64}$`)
var localTrialMetadataRequest = regexp.MustCompile(`^[A-Za-z0-9_-]{24,128}$`)

func (m localTrialAdmissionMetadata) valid(id string, epoch int64, now time.Time) bool {
	if now.Before(time.UnixMilli(1)) || !now.Before(time.UnixMilli(localtrial.MaxInteger-15000)) || m.admission != id || m.epoch != epoch {
		return false
	}
	for _, value := range []string{m.admission, m.actor, m.bodyHash, m.intentHash, m.witness, m.trial, m.previewHash, m.receiptHash, m.lineageHash, m.owner, m.key, m.grant, m.envelopeHash} {
		if !archiveAdmissionDigest(value) {
			return false
		}
	}
	if !localTrialMetadataRequest.MatchString(m.request) || !localTrialMetadataRequest.MatchString(m.preview) ||
		!localTrialMetadataDevice.MatchString(m.device) || !localTrialMetadataContent.MatchString(m.contentHash) {
		return false
	}
	for _, value := range []int64{m.incarnation, m.until, m.admittedUntil, m.requestedAt, m.acceptedAt, m.principalUntil, m.baselineRevision, m.activationGeneration, m.epoch, m.accountFloor, m.deviceFloor, m.baselineNotBefore, m.baselineOffline} {
		if value < 1 || value > localtrial.MaxInteger {
			return false
		}
	}
	if m.sessionGeneration < 0 || m.sessionGeneration > localtrial.MaxInteger || m.policyEpoch < 0 || m.policyEpoch > localtrial.MaxInteger ||
		m.policyFloor < 0 || m.policyFloor > m.baselineRevision || m.acceptedAt%1000 != 0 ||
		m.acceptedAt > m.requestedAt || m.requestedAt > now.UnixMilli() || m.until <= now.UnixMilli() || m.until > m.admittedUntil ||
		m.admittedUntil > m.principalUntil || m.principalUntil-m.acceptedAt > 180000 || m.admittedUntil-m.requestedAt > 180000 ||
		m.baselineNotBefore > m.requestedAt || m.admittedUntil > m.baselineOffline {
		return false
	}
	return m.admission == identity.Hash([]byte(localtrial.Action+"\x00"+m.actor+"\x00"+m.request))
}

// The caller owns the existing transaction, the independently observed epoch
// and one trusted monotonic anchor taken immediately after BEGIN. Repeated
// calls in this transaction reuse that anchor, never renew it after a wait.
// Do not perform network I/O or acquire incompatible locks while it is open.
func lockLocalTrialAdmissionMetadata(ctx context.Context, tx *sql.Tx, id string, epoch int64, anchor time.Time) (localTrialAdmissionMetadata, error) {
	zero := localTrialAdmissionMetadata{}
	if ctx == nil || ctx.Err() != nil || tx == nil || !archiveAdmissionDigest(id) || epoch < 1 || epoch > localtrial.MaxInteger ||
		anchor.Before(time.UnixMilli(1)) || !anchor.Before(time.UnixMilli(localtrial.MaxInteger-15000)) {
		return zero, enrollment.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var m localTrialAdmissionMetadata
	err := tx.QueryRowContext(ctx, `SELECT * FROM public.managed_local_trial_admission_metadata($1,$2,$3)`, id, epoch, anchor.UnixMilli()).Scan(
		&m.admission, &m.actor, &m.request, &m.bodyHash, &m.intentHash, &m.witness, &m.trial, &m.preview, &m.previewHash, &m.receiptHash, &m.lineageHash,
		&m.owner, &m.device, &m.key, &m.grant, &m.envelopeHash, &m.contentHash, &m.incarnation, &m.until, &m.admittedUntil, &m.requestedAt, &m.acceptedAt, &m.principalUntil,
		&m.sessionGeneration, &m.baselineRevision, &m.activationGeneration, &m.epoch, &m.policyEpoch, &m.policyFloor, &m.accountFloor, &m.deviceFloor, &m.baselineNotBefore, &m.baselineOffline)
	if err != nil || ctx.Err() != nil || !m.valid(id, epoch, anchor) {
		return zero, enrollment.ErrDenied
	}
	return m, nil
}

// Independently callable bounded read, without an encryption key or installer.
// A consumer must compare this snapshot to the separately reopened first proof
// and independently verified Enrollment baseline, then lock the same exact
// metadata again within its own authorization transaction. This does not wire
// LocalTrialConfigAuthority or grant a signer any authority.
func readLocalTrialAdmissionMetadata(ctx context.Context, db *sql.DB, head supportstatusauthority.EpochHead, id string, now time.Time) (localTrialAdmissionMetadata, error) {
	zero := localTrialAdmissionMetadata{}
	if ctx == nil || ctx.Err() != nil || db == nil || !archiveAdmissionDigest(id) || now.Before(time.UnixMilli(1)) || !now.Before(time.UnixMilli(localtrial.MaxInteger-15000)) {
		return zero, enrollment.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	started := time.Now()
	current := func() time.Time { return now.Add(time.Since(started)) }
	epoch, err := localtrial.AdmissionEpoch(ctx, head)
	if err != nil {
		return zero, enrollment.ErrUnavailable
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return zero, enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	anchor := current()
	m, err := lockLocalTrialAdmissionMetadata(ctx, tx, id, epoch, anchor)
	if err != nil || !m.valid(id, epoch, current()) || ctx.Err() != nil {
		return zero, enrollment.ErrDenied
	}
	if tx.Commit() != nil {
		return zero, enrollment.ErrUnavailable
	}
	after, err := localtrial.AdmissionEpoch(ctx, head)
	if err != nil || after != epoch || ctx.Err() != nil || !m.valid(id, epoch, current()) {
		return zero, enrollment.ErrDenied
	}
	return m, nil
}

// Read current metadata after the independent OIDC/DPoP check, with no
// database transaction held across authentication. The returned snapshot is
// evidence for CONFIG's final same-transaction fence. It carries no receipt
// and conveys no authority to sign, run, or deliver a trial.
func readAuthenticatedLocalTrialAdmission(ctx context.Context, store *enrollment.Store, verifier invitation.Verifier,
	head supportstatusauthority.EpochHead, origin, acr, id string, now time.Time) (localTrialAdmissionMetadata, error) {
	zero := localTrialAdmissionMetadata{}
	if ctx == nil || ctx.Err() != nil || store == nil {
		return zero, enrollment.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	started := time.Now()
	current := func() time.Time { return now.Add(time.Since(started)) }
	proof, err := readLocalTrialOriginalProof(ctx, store, verifier, head, origin, acr, id, current())
	if err != nil {
		return zero, err
	}
	metadata, err := readLocalTrialAdmissionMetadata(ctx, store.DB, head, id, current())
	if err != nil {
		return zero, err
	}
	if ctx.Err() != nil || !metadata.valid(id, proof.epoch, current()) || !metadata.matchesOriginalProof(proof) {
		return zero, enrollment.ErrDenied
	}
	return metadata, nil
}

func (m localTrialAdmissionMetadata) matchesOriginalProof(proof verifiedLocalTrialProof) bool {
	scope, b := proof.scope, proof.binding
	request := scope.request
	return m.admission == scope.id && m.admission == b.admission &&
		m.actor == scope.actor && m.request == scope.requestID &&
		m.bodyHash == scope.bodyHash && m.intentHash == scope.intentHash &&
		m.witness == request.WitnessID && m.trial == request.TrialID &&
		m.preview == request.PreviewID && m.previewHash == request.PreviewHash &&
		m.receiptHash == b.digest && m.acceptedAt == b.acceptedAt &&
		m.principalUntil == scope.until && m.principalUntil == b.principalEnd &&
		m.epoch == proof.epoch && m.until == proof.until
}
