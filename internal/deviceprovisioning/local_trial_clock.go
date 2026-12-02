package deviceprovisioning

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"fmt"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

//go:embed local_trial_clock.sql
var localTrialClockSchema string

// This private storage port is not LocalTrialConfigAuthority. Its consumer must
// authenticate the original proof, verify the independent signed baseline and
// installed bootstrap, and revalidate authority before approval/delivery.
// There is deliberately no default duration policy or production caller.
type localTrialClockPolicy struct {
	version, trialMs, reserveMs int64
	hash                        string
}

func (localTrialClockPolicy) String() string     { return "LocalTrialClockPolicy([private])" }
func (p localTrialClockPolicy) GoString() string { return p.String() }

func (p localTrialClockPolicy) bytes() ([]byte, error) {
	if p.version < 1 || p.version > localtrial.MaxInteger || p.trialMs < localtrial.MinTrialMs || p.trialMs > localtrial.MaxTrialMs ||
		p.reserveMs < localtrial.MinReserveMs || p.reserveMs > localtrial.MaxReserveMs || p.trialMs%1000 != 0 || p.reserveMs%1000 != 0 {
		return nil, enrollment.ErrDenied
	}
	raw := []byte(fmt.Sprintf(`{"reserveMs":%d,"trialMs":%d,"version":%d}`, p.reserveMs, p.trialMs, p.version))
	if identity.Hash(raw) != p.hash {
		return nil, enrollment.ErrDenied
	}
	return raw, nil
}

type localTrialClockPlan struct {
	created, trialUntil, restoreUntil, trialAuthority, accountUntil, offlineUntil int64
	policyHash, snapshotHash                                                      string
}

func (localTrialClockPlan) String() string     { return "LocalTrialClockPlan([private])" }
func (p localTrialClockPlan) GoString() string { return p.String() }

// Exact private snapshot, including the original receipt/lineage and all live
// holder fences. No caller-supplied durations can alter this original origin.
func localTrialClockSnapshot(m localTrialAdmissionMetadata) []byte {
	raw, _ := json.Marshal([]any{m.admission, m.actor, m.request, m.bodyHash, m.intentHash, m.witness, m.trial, m.preview, m.previewHash, m.receiptHash, m.lineageHash,
		m.owner, m.device, m.key, m.grant, m.envelopeHash, m.contentHash, m.incarnation, m.until, m.admittedUntil, m.requestedAt, m.acceptedAt, m.principalUntil,
		m.sessionGeneration, m.baselineRevision, m.activationGeneration, m.epoch, m.policyEpoch, m.policyFloor, m.accountFloor, m.deviceFloor, m.baselineNotBefore, m.baselineOffline})
	return raw
}

func (p localTrialClockPlan) matches(m localTrialAdmissionMetadata, policy localTrialClockPolicy, raw []byte, now time.Time) bool {
	return p.created == m.requestedAt && p.trialUntil == p.created+policy.trialMs && p.restoreUntil == p.trialUntil+policy.reserveMs &&
		p.restoreUntil <= localtrial.MaxInteger && p.created <= now.UnixMilli() && now.UnixMilli() < p.trialUntil &&
		p.trialUntil < p.trialAuthority && p.trialAuthority == m.until && p.accountUntil > p.restoreUntil && p.accountUntil <= localtrial.MaxInteger &&
		p.offlineUntil == m.baselineOffline && p.offlineUntil > p.restoreUntil && p.policyHash == policy.hash && p.snapshotHash == identity.Hash(raw)
}

// The caller supplies its own transaction and trusted anchor sampled after
// BEGIN. No external I/O occurs here, no transaction is committed, and no SHARE
// lock is upgraded. The SQL function rechecks elapsed time after unique-insert
// contention. Callers still own rollback and a final authority fence at commit.
func retainLocalTrialClockPlan(ctx context.Context, tx *sql.Tx, m localTrialAdmissionMetadata, policy localTrialClockPolicy, anchor time.Time) (localTrialClockPlan, error) {
	zero := localTrialClockPlan{}
	if ctx == nil || ctx.Err() != nil || tx == nil || !m.valid(m.admission, m.epoch, anchor) || m.requestedAt > localtrial.MaxInteger-localtrial.MaxTrialMs-localtrial.MaxReserveMs {
		return zero, enrollment.ErrDenied
	}
	rawPolicy, err := policy.bytes()
	if err != nil {
		return zero, err
	}
	raw := localTrialClockSnapshot(m)
	defer clear(raw)
	defer clear(rawPolicy)
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var p localTrialClockPlan
	err = tx.QueryRowContext(ctx, `SELECT * FROM public.managed_local_trial_clock_first($1,$2,$3,$4,$5)`, raw, rawPolicy, policy.hash, m.epoch, anchor.UnixMilli()).Scan(
		&p.created, &p.trialUntil, &p.restoreUntil, &p.trialAuthority, &p.accountUntil, &p.offlineUntil, &p.policyHash, &p.snapshotHash)
	if err != nil || ctx.Err() != nil || !p.matches(m, policy, raw, anchor) {
		return zero, enrollment.ErrDenied
	}
	return p, nil
}
