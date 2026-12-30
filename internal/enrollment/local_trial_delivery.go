package enrollment

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"database/sql"
	"encoding/base64"
	"math/big"
	"net/http"
	"reflect"
	"strconv"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

const localTrialDeviceDeliveryPath = "/v1/device/local-trial/delivery"

// TrialReaderReady checks the local prerequisites for opening stored material.
// The caller must still check the database role and the authenticated record.
func (s *Store) TrialReaderReady(db *sql.DB) bool {
	return s != nil && db != nil && s.DB == db && s.box != nil && !s.telemetryOnly
}

// LocalTrialDeliveryRequest is a post-commit projection from the existing
// v2 witness. It never contains a token, session identifier or user credential.
type LocalTrialDeliveryRequest struct {
	WitnessID, TrialID, TargetDevice, Owner, KeyThumbprint, GrantHash                               string `json:"-"`
	ServiceAuthority, BaselineEnvelopeHash, BaselineContentHash, AdminIntentHash                    string `json:"-"`
	SecurityEpoch, SessionGeneration, BaselinePolicyRevision, BaselineActivationGeneration, UntilMs int64  `json:"-"`
}

func (LocalTrialDeliveryRequest) String() string     { return "LocalTrialDeliveryRequest([redacted])" }
func (v LocalTrialDeliveryRequest) GoString() string { return v.String() }

type LocalTrialDeliveryResult struct {
	Review    LocalTrialDeliveryReview `json:"-"`
	Candidate []byte                   `json:"-"`
	Permit    string                   `json:"-"`
	Trial     localtrial.Trial         `json:"-"`
	UntilMs   int64                    `json:"-"`
}

func (LocalTrialDeliveryResult) String() string     { return "LocalTrialDeliveryResult([redacted])" }
func (v LocalTrialDeliveryResult) GoString() string { return v.String() }

// The owner has to return an already retained compact and transfer ownership
// of the exact candidate buffer. This port cannot request a new signature.
type LocalTrialDeliverySource interface {
	DeliverLocalTrial(context.Context, LocalTrialDeliveryRequest, time.Time) (LocalTrialDeliveryResult, error)
}
type localTrialDeliveryRuntime struct {
	source LocalTrialDeliverySource
	roots  map[string]*ecdsa.PublicKey
}

// InstallLocalTrialDelivery opts one API instance into an admission-scoped
// source before serving. No installer is called by any production command.
func (a *API) InstallLocalTrialDelivery(ctx context.Context, source LocalTrialDeliverySource) error {
	if a == nil || a.Store == nil || a.Store.telemetryOnly || a.localTrialWitness == nil || !a.localTrialWitness.bootstrap ||
		a.localTrialDelivery != nil || ctx == nil || ctx.Err() != nil || source == nil || len(a.Roots) < 1 || len(a.Roots) > 8 {
		return ErrDenied
	}
	v := reflect.ValueOf(source)
	switch v.Kind() {
	case reflect.Pointer, reflect.Func, reflect.Interface, reflect.Map, reflect.Slice, reflect.Chan:
		if v.IsNil() {
			return ErrDenied
		}
	}
	roots := make(map[string]*ecdsa.PublicKey, len(a.Roots))
	for id, key := range a.Roots {
		if !localTrialPolicyKeyID.MatchString(id) || key == nil || key.Curve != elliptic.P256() || key.X == nil || key.Y == nil || !key.Curve.IsOnCurve(key.X, key.Y) {
			return ErrDenied
		}
		roots[id] = &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).Set(key.X), Y: new(big.Int).Set(key.Y)}
	}
	if a.Store.RuntimeRole(ctx, false) != nil || localTrialBootstrapWitnessPreflight(ctx, a.Store.DB) != nil {
		return ErrDenied
	}
	a.localTrialDelivery = &localTrialDeliveryRuntime{source: source, roots: roots}
	return nil
}

// The signed body is the original canonical v2 assertion. The new DPoP
// binds the exact review or delivery URI and original bytes. Only this session can
// address its own retained witness. No record is created on a miss.
func deliveryWitness(ctx context.Context, tx *sql.Tx, v localTrialDeviceWitness, anchor time.Time) (localTrialWitnessView, error) {
	if v.input.SchemaVersion != 2 || v.input.InstalledBootstrap == nil {
		return localTrialWitnessView{}, ErrDenied
	}
	id := identity.Hash([]byte("syn443.local-trial-witness/v2\x00" + v.bodyHash + "\x00" + v.session))
	var until int64
	err := tx.QueryRowContext(ctx, `SELECT public.managed_local_trial_witness_fence($1,$2,$3,$4,$5)`, id, v.input.TargetDevice, v.session, v.securityEpoch, anchor.UnixMilli()).Scan(&until)
	if err != nil {
		return localTrialWitnessView{}, localTrialAdmissionError(err)
	}
	if until <= anchor.UnixMilli() || until > localtrial.MaxInteger || checkLocalTrialBootstrapWitness(ctx, tx, v.bootstrap, id, v.securityEpoch, anchor, false) != nil {
		return localTrialWitnessView{}, ErrDenied
	}
	return localTrialWitnessView{SchemaVersion: 2, WitnessID: id, ExpiresAtMs: until}, nil
}

func (v localTrialDeviceWitness) deliveryRequest() LocalTrialDeliveryRequest {
	i := v.input
	return LocalTrialDeliveryRequest{
		WitnessID: v.view.WitnessID, TrialID: i.TrialID, TargetDevice: i.TargetDevice, Owner: v.owner,
		KeyThumbprint: v.keyThumbprint, GrantHash: v.grantHash, ServiceAuthority: i.InstalledBootstrap.ServiceAuthority,
		BaselineEnvelopeHash: i.BaselineEnvelopeHash, BaselineContentHash: v.baselineContentHash, AdminIntentHash: i.AdminIntentHash,
		SecurityEpoch: v.securityEpoch, SessionGeneration: v.sessionGeneration, BaselinePolicyRevision: i.BaselinePolicyRevision,
		BaselineActivationGeneration: i.BaselineActivationGeneration, UntilMs: v.untilMs,
	}
}

// Recheck the current enrollment and the signed candidate separately from
// CONFIG's proof of the preview and the administrator's first approval.
func (d *localTrialDeliveryRuntime) verify(v localTrialDeviceWitness, got LocalTrialDeliveryResult, at int64) bool {
	if got.UntilMs <= at || got.UntilMs > v.untilMs || got.UntilMs > got.Trial.TrialUntilMs ||
		len(got.Permit) == 0 || len(got.Permit) > localtrial.MaxSignedBytes || localtrial.MatchCompiledCandidate(got.Trial, got.Candidate) != nil {
		return false
	}
	req := v.deliveryRequest()
	authorization := identity.Hash([]byte(req.KeyThumbprint + "\x00" + req.GrantHash))
	b := localtrial.CurrentBinding{
		TrialID: req.TrialID, OwnDevice: req.TargetDevice, KeyThumbprint: req.KeyThumbprint, ServiceAuthority: req.ServiceAuthority,
		AuthorizationBinding: authorization, SecurityEpoch: req.SecurityEpoch, RevocationFloor: v.policyFloor,
		BaselinePolicyRevision: req.BaselinePolicyRevision, BaselineEnvelopeHash: req.BaselineEnvelopeHash, BaselineContentHash: req.BaselineContentHash,
		CandidateContentHash: got.Trial.CandidateContentHash, ProposalHash: got.Trial.ProposalHash,
		TrialAuthorityNotBeforeMs: v.baselineNotBeforeMs, TrialAuthorityUntilMs: v.untilMs,
		BaselineNotBeforeMs: v.baselineNotBeforeMs, BaselineOfflineUntilMs: v.baselineOfflineUntilMs,
		BaselineAuthorityUntilMs: v.baselineOfflineUntilMs,
	}
	_, err := policy.VerifyLocalTrialPermit(got.Permit, got.Trial, b, localtrial.Window{LowerMs: at, UpperMs: at}, d.roots)
	return err == nil
}

func localTrialDeviceResponse(path string, v localTrialDeviceWitness, got LocalTrialDeliveryResult) ([]byte, error) {
	switch path {
	case localTrialDeviceReviewPath:
		return localTrialReviewBody(v, got)
	case localTrialDeviceDeliveryPath:
		// Encode into a single bounded, erasable buffer. Do not retain a base64
		// string of the configuration or serialize the internal envelope.
		body := make([]byte, 0, 96+len(got.Permit)+base64.RawURLEncoding.EncodedLen(len(got.Candidate)))
		body = append(body, `{"schemaVersion":1,"permit":`...)
		body = strconv.AppendQuote(body, got.Permit)
		body = append(body, `,"candidate":"`...)
		body = base64.RawURLEncoding.AppendEncode(body, got.Candidate)
		body = append(body, '"', '}')
		return body, nil
	default:
		return nil, ErrUnavailable
	}
}

func (a *API) serveLocalTrialDelivery(ctx context.Context, w http.ResponseWriter, r *http.Request, token string, raw []byte, now time.Time) {
	path := r.URL.Path
	started := time.Now()
	current := func() time.Time { return now.Add(time.Since(started)) }
	d, original := a.localTrialDelivery, a.localTrialWitness
	v, err := a.Store.captureTrialDeviceEvidence(ctx, a.Origin, token, r.Header.Get("DPoP"), raw, original.roots, current(), original, path)
	if err != nil {
		failure(w, err)
		return
	}

	// DPoP has been consumed and the database locks have been released. The
	// source may independently verify the baseline with the enrollment owner.
	got, err := d.source.DeliverLocalTrial(ctx, v.deliveryRequest(), current())
	defer clear(got.Candidate)
	if err != nil || ctx.Err() != nil || !d.verify(v, got, current().UnixMilli()) {
		failure(w, ErrUnavailable)
		return
	}
	body, err := localTrialDeviceResponse(path, v, got)
	if err != nil {
		failure(w, ErrUnavailable)
		return
	}
	defer clear(body)

	tx, err := a.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		failure(w, ErrUnavailable)
		return
	}
	defer tx.Rollback()
	after, err := deliveryWitness(ctx, tx, v, current())
	var hash string
	if err != nil || after.WitnessID != v.view.WitnessID ||
		tx.QueryRowContext(ctx, `SELECT access_hash FROM identity_sessions WHERE id=$1 AND active AND generation=$2`, v.session, v.sessionGeneration).Scan(&hash) != nil ||
		hash != identity.Hash([]byte(token)) || tx.Commit() != nil {
		failure(w, ErrUnavailable)
		return
	}
	epoch, err := localtrial.AdmissionEpoch(ctx, original.head)
	until := min(after.ExpiresAtMs, got.UntilMs, v.untilMs)
	remaining := until - current().UnixMilli()
	if err != nil || epoch != v.securityEpoch || remaining <= 0 || ctx.Err() != nil {
		failure(w, ErrUnavailable)
		return
	}
	deadline := time.Now().Add(time.Duration(remaining) * time.Millisecond)
	if end, ok := ctx.Deadline(); ok && end.Before(deadline) {
		deadline = end
	}
	if !deadline.After(time.Now()) || http.NewResponseController(w).SetWriteDeadline(deadline) != nil ||
		current().UnixMilli() >= until || ctx.Err() != nil {
		failure(w, ErrUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	_, _ = w.Write(body)
}
