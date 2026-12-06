package enrollment

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"database/sql"
	"encoding/json"
	"math/big"
	"net/http"
	"regexp"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

// Match the POLICY signer/verifier key-ID syntax, not enrollment entity IDs.
var localTrialPolicyKeyID = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

type localTrialWitnessRuntime struct {
	head      supportstatusauthority.EpochHead
	roots     map[string]*ecdsa.PublicKey
	bootstrap bool
}
type localTrialWitnessView struct {
	SchemaVersion int    `json:"schemaVersion"`
	WitnessID     string `json:"witnessId"`
	ExpiresAtMs   int64  `json:"expiresAtMs"`
}

func (localTrialWitnessView) String() string     { return "LocalTrialWitness([redacted])" }
func (v localTrialWitnessView) GoString() string { return v.String() }

// InstallLocalTrialWitness is a pre-serve, single-use opt-in on the existing
// restricted enrollment Store. It adds no CONFIG/POLICY consumer or delivery.
// No startup caller is supplied. The external head must be independently owned.
func (a *API) InstallLocalTrialWitness(ctx context.Context, head supportstatusauthority.EpochHead) error {
	return a.installLocalTrialWitness(ctx, head, false)
}

// InstallLocalTrialBootstrapWitness additionally admits signed v2 assertions against
// the explicitly upgraded registry. Neither installer is called at startup.
func (a *API) InstallLocalTrialBootstrapWitness(ctx context.Context, head supportstatusauthority.EpochHead) error {
	return a.installLocalTrialWitness(ctx, head, true)
}

func (a *API) installLocalTrialWitness(ctx context.Context, head supportstatusauthority.EpochHead, bootstrap bool) error {
	if a == nil || a.Store == nil || a.Store.telemetryOnly || a.Clock == nil || a.localTrialWitness != nil || head == nil || len(a.Roots) < 1 || len(a.Roots) > 8 {
		return ErrDenied
	}
	roots := make(map[string]*ecdsa.PublicKey, len(a.Roots))
	for id, key := range a.Roots {
		if !localTrialPolicyKeyID.MatchString(id) || key == nil || key.Curve != elliptic.P256() || key.X == nil || key.Y == nil || !key.Curve.IsOnCurve(key.X, key.Y) {
			return ErrDenied
		}
		roots[id] = &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).Set(key.X), Y: new(big.Int).Set(key.Y)}
	}
	if a.Store.RuntimeRole(ctx, false) != nil || localtrial.AdmissionPreflight(ctx, a.Store.DB, true) != nil {
		return ErrDenied
	}
	if _, err := localtrial.AdmissionEpoch(ctx, head); err != nil {
		return ErrDenied
	}
	if bootstrap && localTrialBootstrapWitnessPreflight(ctx, a.Store.DB) != nil {
		return ErrDenied
	}
	a.localTrialWitness = &localTrialWitnessRuntime{head: head, roots: roots, bootstrap: bootstrap}
	return nil
}

// witnessRequestedAtMs uses the same anchor precision as the database clock.
// Quantizing the absolute observation independently can carry an extra
// millisecond from the fractional anchor into requestedAtMs.
func witnessRequestedAtMs(anchor, observed time.Time) (int64, error) {
	if observed.Before(anchor) {
		return 0, ErrDenied
	}
	return anchor.UnixMilli() + observed.Sub(anchor).Milliseconds(), nil
}

func (d *localTrialWitnessRuntime) record(ctx context.Context, tx *sql.Tx, a DeviceAuthority, w localTrialDeviceWitness,
	proof identity.Proof, epoch int64, now time.Time) (localTrialWitnessView, error) {
	domain := "syn443.local-trial-witness/v1"
	if w.input.SchemaVersion == 2 {
		domain = "syn443.local-trial-witness/v2"
	}
	requestedAtMs, err := witnessRequestedAtMs(a.transactionAnchor, now)
	if err != nil {
		return localTrialWitnessView{}, err
	}
	id := identity.Hash([]byte(domain + "\x00" + w.bodyHash + "\x00" + a.Binding.Session))
	q := map[string]any{"id": id, "trialId": w.input.TrialID, "device": w.input.TargetDevice, "owner": w.owner, "key": w.keyThumbprint,
		"grant": w.grantHash, "session": w.session, "generation": w.sessionGeneration, "bodyHash": w.bodyHash, "intentHash": w.input.AdminIntentHash,
		"revision": w.input.BaselinePolicyRevision, "envelopeHash": w.input.BaselineEnvelopeHash, "activationGeneration": w.input.BaselineActivationGeneration,
		"contentHash": w.baselineContentHash, "baselineNotBeforeMs": w.baselineNotBeforeMs, "baselineOfflineUntilMs": w.baselineOfflineUntilMs,
		"securityEpoch": epoch, "policyEpoch": w.policyEpoch, "revocationFloor": w.policyFloor, "requestedAtMs": requestedAtMs, "untilMs": w.untilMs}
	raw, err := json.Marshal(q)
	if err != nil || len(raw) > 4096 {
		return localTrialWitnessView{}, ErrDenied
	}
	defer clear(raw)
	v := localTrialWitnessView{SchemaVersion: w.input.SchemaVersion}
	err = tx.QueryRowContext(ctx, `SELECT * FROM public.managed_local_trial_witness_record($1,$2,$3)`, raw, proof.Claims.Jti, a.transactionAnchor.UnixMilli()).Scan(&v.WitnessID, &v.ExpiresAtMs)
	if err != nil {
		return localTrialWitnessView{}, localTrialAdmissionError(err)
	}
	if v.WitnessID != id || v.ExpiresAtMs <= now.UnixMilli() || v.ExpiresAtMs > w.untilMs {
		return localTrialWitnessView{}, ErrDenied
	}
	if w.input.SchemaVersion == 2 {
		if err := checkLocalTrialBootstrapWitness(ctx, tx, w.bootstrap, id, epoch, a.transactionAnchor, true); err != nil {
			return localTrialWitnessView{}, err
		}
	}
	return v, nil
}

func (a *API) serveLocalTrialWitness(ctx context.Context, w http.ResponseWriter, r *http.Request, token string, raw []byte, now time.Time) {
	started := time.Now()
	current := func() time.Time { return now.Add(time.Since(started)) }
	d := a.localTrialWitness
	witness, err := a.Store.captureLocalTrialDeviceWitnessRecorded(ctx, a.Origin, token, r.Header.Get("DPoP"), raw, d.roots, current(), d)
	if err != nil {
		failure(w, err)
		return
	}
	// A second transaction follows durable audit. Revocation may legitimately
	// withhold this response while retaining the first immutable witness.
	tx, err := a.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		failure(w, ErrUnavailable)
		return
	}
	defer tx.Rollback()
	anchor := current()
	var until int64
	err = tx.QueryRowContext(ctx, `SELECT public.managed_local_trial_witness_fence($1,$2,$3,$4,$5)`,
		witness.view.WitnessID, witness.input.TargetDevice, witness.session, witness.securityEpoch, anchor.UnixMilli()).Scan(&until)
	if err == nil && witness.input.SchemaVersion == 2 {
		err = checkLocalTrialBootstrapWitness(ctx, tx, witness.bootstrap, witness.view.WitnessID, witness.securityEpoch, anchor, false)
	}
	if err != nil || until <= current().UnixMilli() || witness.view.ExpiresAtMs <= current().UnixMilli() || tx.Commit() != nil {
		failure(w, ErrUnavailable)
		return
	}
	epoch, err := localtrial.AdmissionEpoch(ctx, d.head)
	if err != nil || epoch != witness.securityEpoch || current().UnixMilli() >= min(until, witness.view.ExpiresAtMs) || ctx.Err() != nil {
		failure(w, ErrUnavailable)
		return
	}
	response, _ := json.Marshal(witness.view)
	deadline := time.Now().Add(time.Duration(min(until, witness.view.ExpiresAtMs)-current().UnixMilli()) * time.Millisecond)
	if end, ok := ctx.Deadline(); ok && end.Before(deadline) {
		deadline = end
	}
	if !deadline.After(time.Now()) || http.NewResponseController(w).SetWriteDeadline(deadline) != nil {
		failure(w, ErrUnavailable)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(response)
}

// Only closed PostgreSQL codes leave this boundary; never database text.
func localTrialAdmissionError(err error) error {
	type sqlState interface{ SQLState() string }
	if e, ok := err.(sqlState); ok {
		switch e.SQLState() {
		case "42501":
			return ErrDenied
		case "23505":
			return ErrConflict
		}
	}
	return ErrUnavailable
}
