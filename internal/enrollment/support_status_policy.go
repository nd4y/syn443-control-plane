package enrollment

import (
	"context"
	"crypto/ecdsa"
	"database/sql"
	"errors"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

// VerifySupportStatusPolicy validates the policy scope of a declared snapshot;
// it is not independent evidence that a device's engine is active or inactive.
// Call only inside WithDeviceSession, with its current authority and transaction,
// before acquiring support-command locks. The caller retains all original
// operator/command/permit/consent checks and must carry the returned deadline
// into DeviceResult. This helper opens no transaction and writes no observation.
// An inactive snapshot needs no policy, publication or activation lookup.
func (s *Store) VerifySupportStatusPolicy(ctx context.Context, tx *sql.Tx, authority DeviceAuthority,
	snapshot supportstatus.Snapshot, roots map[string]*ecdsa.PublicKey, now time.Time) (int64, error) {
	if snapshot.Validate() != nil {
		return 0, identity.ErrInvalid
	}
	if s == nil || ctx == nil || tx == nil || !authority.Binding.Active ||
		!idPattern.MatchString(authority.Binding.Owner) || !idPattern.MatchString(authority.Binding.Device) ||
		!overlayDigest(authority.Binding.Jkt) || !overlayDigest(authority.GrantHash) ||
		now.Before(time.UnixMilli(1)) || now.After(time.UnixMilli(supportstatus.MaxInteger)) ||
		authority.AccountUntilMs > supportstatus.MaxInteger || authority.AccountUntilMs <= now.UnixMilli() {
		return 0, ErrDenied
	}
	if ctx.Err() != nil {
		return 0, ErrUnavailable
	}
	if !snapshot.EngineActive {
		return authority.AccountUntilMs, nil
	}
	current, err := s.loadActiveSupportPolicy(ctx, tx, authority, snapshot.PolicyRevision, roots, now)
	return current.until, err
}

type verifiedActiveSupportPolicy struct {
	envelope             string
	payload              policy.Payload
	until                int64
	activationGeneration int64
}

func (s *Store) loadActiveSupportPolicy(ctx context.Context, tx *sql.Tx, authority DeviceAuthority,
	revision int64, roots map[string]*ecdsa.PublicKey, now time.Time) (verifiedActiveSupportPolicy, error) {
	if s.box == nil {
		return verifiedActiveSupportPolicy{}, ErrDenied
	}
	started := time.Now()
	current := func() time.Time { return now.Add(time.Since(started)) }
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var encrypted []byte
	var offline, reported, generation, active, received int64
	var envelopeHash, outcome string
	maxCiphertext := policy.MaxBundle + s.box.NonceSize() + s.box.Overhead()
	err := tx.QueryRowContext(ctx, `SELECT CASE WHEN octet_length(d.publication) BETWEEN 1 AND $6 THEN d.publication ELSE NULL END,
	 d.offline_until,r.policy_revision,r.envelope_hash,r.activation_generation,r.outcome,r.active_policy_revision,r.received_at_ms
	 FROM identity_devices d JOIN identity_policy_activation r ON r.device=d.id
	 WHERE d.id=$1 AND d.owner=$2 AND d.jkt=$3 AND d.active AND d.approved
	 AND d.publication_grant_hash=$4 AND d.revision=$5 FOR SHARE OF d,r`,
		authority.Binding.Device, authority.Binding.Owner, authority.Binding.Jkt, authority.GrantHash,
		revision, maxCiphertext).Scan(&encrypted, &offline, &reported, &envelopeHash, &generation, &outcome, &active, &received)
	defer clear(encrypted)
	if errors.Is(err, sql.ErrNoRows) {
		return verifiedActiveSupportPolicy{}, ErrDenied
	}
	if err != nil {
		return verifiedActiveSupportPolicy{}, ErrUnavailable
	}
	if len(encrypted) == 0 || offline < 1 || offline > supportstatus.MaxInteger/1000 ||
		reported != revision || active != revision ||
		(outcome != "committed" && outcome != "degraded") || generation < 1 || generation > supportstatus.MaxInteger ||
		received < 1 || received > current().UnixMilli() {
		return verifiedActiveSupportPolicy{}, ErrDenied
	}
	envelope, err := s.Open(encrypted, "publication/v1/"+authority.Binding.Device+"/"+formatInt(revision))
	if err != nil {
		return verifiedActiveSupportPolicy{}, ErrUnavailable
	}
	defer clear(envelope)
	if identity.Hash(envelope) != envelopeHash {
		return verifiedActiveSupportPolicy{}, ErrDenied
	}
	signedEnvelope := string(envelope)
	published, err := policy.VerifyBound(signedEnvelope, roots, authority.Binding.Device, authority.Binding.Jkt, current())
	if err != nil || published.Operation != "configure" || published.Revision != revision ||
		offline != published.OfflineUntilMs/1000 || received < published.NotBeforeMs {
		return verifiedActiveSupportPolicy{}, ErrDenied
	}
	until := min(authority.AccountUntilMs, published.OfflineUntilMs, offline*1000)
	if ctx.Err() != nil || until <= current().UnixMilli() {
		return verifiedActiveSupportPolicy{}, ErrDenied
	}
	return verifiedActiveSupportPolicy{envelope: signedEnvelope, payload: published, until: until, activationGeneration: generation}, nil
}
