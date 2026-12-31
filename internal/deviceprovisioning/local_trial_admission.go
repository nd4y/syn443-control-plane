package deviceprovisioning

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"math/big"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

//go:embed local_trial_expected_bootstrap.sql
var localTrialExpectedBootstrapSchema string

//go:embed local_trial_bootstrap_witness.sql
var localTrialBootstrapWitnessSchema string

// LocalTrialAdmissionOwnerDefinitions is an explicit owner upgrade. The first
// definition preserves the already approved exact trial ACL incarnation source.
// No startup path invokes this installer or creates an ACL.
func LocalTrialAdmissionOwnerDefinitions() []string {
	return []string{localTrialConfigRetentionSchema, localtrial.AdmissionSchema, localTrialClockSchema, localTrialExpectedBootstrapSchema, localTrialBootstrapWitnessSchema}
}

// LocalTrialAdmissionControl has no candidate/decryption/signing capability.
// Its sole result joins two authenticated intents. CONFIG authorization and
// device delivery remain separate operations under their respective owners.
type LocalTrialAdmissionControl struct {
	db    *sql.DB
	head  supportstatusauthority.EpochHead
	roots map[string]*ecdsa.PublicKey
}

func (*LocalTrialAdmissionControl) String() string     { return "LocalTrialAdmissionControl([restricted])" }
func (c *LocalTrialAdmissionControl) GoString() string { return c.String() }

func NewLocalTrialAdmissionControl(ctx context.Context, db *sql.DB, head supportstatusauthority.EpochHead, roots map[string]*ecdsa.PublicKey) (*LocalTrialAdmissionControl, error) {
	if len(roots) < 1 || len(roots) > 8 {
		return nil, enrollment.ErrDenied
	}
	owned := make(map[string]*ecdsa.PublicKey, len(roots))
	for id, key := range roots {
		if len(id) < 1 || len(id) > 64 || key == nil || key.Curve != elliptic.P256() || key.X == nil || key.Y == nil || !key.Curve.IsOnCurve(key.X, key.Y) {
			return nil, enrollment.ErrDenied
		}
		owned[id] = &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).Set(key.X), Y: new(big.Int).Set(key.Y)}
	}
	if ConfigurationRuntimeRole(ctx, db, false) != nil || localtrial.AdmissionPreflight(ctx, db, false) != nil {
		return nil, enrollment.ErrDenied
	}
	if _, err := localtrial.AdmissionEpoch(ctx, head); err != nil {
		return nil, enrollment.ErrDenied
	}
	return &LocalTrialAdmissionControl{db: db, head: head, roots: owned}, nil
}

type localTrialAdmissionView struct {
	SchemaVersion int    `json:"schemaVersion"`
	AdmissionID   string `json:"admissionId"`
	ExpiresAtMs   int64  `json:"expiresAtMs"`
	replyDeadline time.Time
}

// LocalTrialWriteDeadline is private transport metadata, never a wire field.
func (v localTrialAdmissionView) LocalTrialWriteDeadline() time.Time { return v.replyDeadline }

func (localTrialAdmissionView) String() string     { return "LocalTrialAdmission([redacted])" }
func (v localTrialAdmissionView) GoString() string { return v.String() }

type localTrialAdmissionScope struct {
	actor, requestID, id, bodyHash, intentHash string
	request                                    localtrial.AdmissionRequest
	proof                                      identity.Proof
	until                                      int64
}

func verifyLocalTrialAdmission(ctx context.Context, verifier invitation.Verifier, receipt invitation.Receipt, origin, acr string, now time.Time) (localTrialAdmissionScope, error) {
	var zero localTrialAdmissionScope
	closed, classifyErr := localtrial.DecodeAdmissionEnvelope(receipt.Body)
	envelope := invitation.Envelope{Version: closed.Version, Action: closed.Action, RequestID: closed.RequestID, Payload: closed.Payload}
	if ctx == nil || ctx.Err() != nil || verifier == nil || len(receipt.Body) == 0 || len(receipt.Body) > 2048 || receipt.URI != origin+"/v1/control/action" ||
		receipt.AcceptedAt < 1 || receipt.AcceptedAt > now.Unix() || receipt.AcceptedAt <= now.Unix()-180 || receipt.AcceptedAt > localtrial.MaxInteger/1000 ||
		len(receipt.Token) < 24 || len(receipt.Token) > 16384 || classifyErr != nil ||
		envelope.Version != 1 || envelope.Action != localtrial.Action || !configurationRequestID.MatchString(envelope.RequestID) {
		return zero, enrollment.ErrDenied
	}
	request, err := localtrial.DecodeAdmissionRequest(envelope.Payload)
	if err != nil {
		return zero, enrollment.ErrDenied
	}
	actor, _, until, err := verifyConfigurationReceiptPrincipal(ctx, verifier, receipt, envelope, acr, now, true)
	if errors.Is(err, catalog.ErrReauthentication) {
		return zero, catalog.ErrReauthentication
	}
	if err != nil || until <= now.Unix() || until > localtrial.MaxInteger/1000 {
		return zero, enrollment.ErrDenied
	}
	proof, err := identity.VerifyProof(receipt.Proof, identity.ProofContext{Method: "POST", URI: receipt.URI, Token: receipt.Token, BodyHash: identity.Hash(receipt.Body), Now: time.Unix(receipt.AcceptedAt, 0)})
	if err != nil {
		return zero, enrollment.ErrDenied
	}
	intent, err := localtrial.AdmissionIntentHash(origin, actor, envelope.RequestID, request)
	if err != nil {
		return zero, enrollment.ErrDenied
	}
	return localTrialAdmissionScope{actor: actor, requestID: envelope.RequestID, id: identity.Hash([]byte(localtrial.Action + "\x00" + actor + "\x00" + envelope.RequestID)),
		bodyHash: identity.Hash(receipt.Body), intentHash: intent, request: request, proof: proof, until: until * 1000}, nil
}

func localTrialSQLFailure(err error) error {
	type sqlState interface{ SQLState() string }
	var state sqlState
	if errors.As(err, &state) {
		switch state.SQLState() {
		case "42501":
			return enrollment.ErrDenied
		case "23505":
			return enrollment.ErrConflict
		}
	}
	return enrollment.ErrUnavailable
}

// The transaction clock adds two whole-millisecond values. Truncating the
// absolute observation separately can carry a fractional millisecond from
// the anchor, placing the request ahead of the authority clock.
func localTrialRequestedAtMs(anchor, observed time.Time) (int64, error) {
	if observed.Before(anchor) {
		return 0, enrollment.ErrDenied
	}
	if observed.Sub(anchor) >= 15*time.Second {
		return 0, enrollment.ErrUnavailable
	}
	return anchor.UnixMilli() + observed.Sub(anchor).Milliseconds(), nil
}

func (c *ConfigurationControl) requestLocalTrialAdmission(parent context.Context, receipt invitation.Receipt, current func() time.Time) (any, error) {
	if c.LocalTrialAdmission == nil {
		return nil, enrollment.ErrDenied
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	scope, err := verifyLocalTrialAdmission(ctx, c.Verifier, receipt, c.Origin, c.AssuranceACR, current())
	if err != nil {
		return nil, err
	}
	binding, sealed, err := sealLocalTrialOriginalReceipt(c.Store, scope, receipt)
	if err != nil {
		return nil, err
	}
	defer clear(sealed)
	epoch, err := localtrial.AdmissionEpoch(ctx, c.LocalTrialAdmission.head)
	if err != nil {
		return nil, enrollment.ErrUnavailable
	}
	tx, err := c.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	anchor := current()
	if anchor.Before(time.UnixMilli(1)) || !anchor.Before(time.UnixMilli(localtrial.MaxInteger-15000)) {
		return nil, enrollment.ErrDenied
	}
	input := scope.request
	// Read the existing immutable public ticket without taking preview locks
	// ahead of account/device authority. Exact SQL hash comparison joins it later.
	var ticket string
	err = tx.QueryRowContext(ctx, `SELECT CASE WHEN octet_length(ticket) BETWEEN 1 AND 90000 THEN ticket ELSE '' END
 FROM managed_configuration_previews WHERE id=$1 AND actor=$2`, input.PreviewID, scope.actor).Scan(&ticket)
	if err != nil || identity.Hash([]byte(ticket)) != input.PreviewHash {
		return nil, enrollment.ErrDenied
	}
	preview, err := configuration.VerifyPreview(ctx, ticket, c.LocalTrialAdmission.roots, c.Origin, scope.actor, current())
	if err != nil || preview.TargetKind != "device" || len(preview.Recipients) != 1 || preview.TargetID != preview.Recipients[0].Device {
		return nil, enrollment.ErrDenied
	}
	recipient := preview.Recipients[0]
	requestedAt, err := localTrialRequestedAtMs(anchor, current())
	if err != nil {
		return nil, err
	}
	q := map[string]any{"id": scope.id, "actor": scope.actor, "requestId": scope.requestID, "bodyHash": scope.bodyHash, "intentHash": scope.intentHash,
		"witnessId": input.WitnessID, "previewId": input.PreviewID, "previewHash": input.PreviewHash, "trialId": input.TrialID,
		"jkt": scope.proof.Thumbprint, "jti": scope.proof.Claims.Jti, "epoch": epoch, "authorityUntilMs": scope.until, "requestedAtMs": requestedAt}
	q["previewDevice"] = recipient.Device
	q["previewOwner"] = recipient.Owner
	q["previewKey"] = recipient.Thumbprint
	q["previewGrant"] = recipient.GrantHash
	q["previewUntilMs"] = preview.ExpiresAtMs
	q["acceptedAtMs"] = binding.acceptedAt
	q["receiptHash"] = binding.digest
	raw, err := json.Marshal(q)
	if err != nil || len(raw) > 4096 {
		return nil, enrollment.ErrDenied
	}
	defer clear(raw)
	view := localTrialAdmissionView{SchemaVersion: 1}
	err = tx.QueryRowContext(ctx, `SELECT * FROM public.managed_local_trial_admission_record_custodied($1,$2,$3)`, raw, anchor.UnixMilli(), sealed).Scan(&view.AdmissionID, &view.ExpiresAtMs)
	if err != nil {
		return nil, localTrialSQLFailure(err)
	}
	if view.AdmissionID != scope.id || view.ExpiresAtMs <= current().UnixMilli() || view.ExpiresAtMs > localtrial.MaxInteger {
		return nil, enrollment.ErrDenied
	}
	var cutoff int64
	err = tx.QueryRowContext(ctx, `SELECT public.managed_local_trial_admission_fence($1,$2,$3,$4)`, scope.id, scope.actor, epoch, anchor.UnixMilli()).Scan(&cutoff)
	if err != nil {
		return nil, localTrialSQLFailure(err)
	}
	cutoff = min(cutoff, scope.until, view.ExpiresAtMs)
	after, err := localtrial.AdmissionEpoch(ctx, c.LocalTrialAdmission.head)
	if err != nil || after != epoch || current().UnixMilli() >= cutoff || ctx.Err() != nil {
		return nil, enrollment.ErrDenied
	}
	if tx.Commit() != nil {
		return nil, enrollment.ErrUnavailable
	}
	// Durable audit precedes a fresh read fence. No re-consumption or replacement
	// occurs on this leg, including when the preceding commit lost its reply.
	read, err := c.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, enrollment.ErrUnavailable
	}
	defer read.Rollback()
	readAnchor := current()
	var readUntil int64
	err = read.QueryRowContext(ctx, `SELECT public.managed_local_trial_admission_fence($1,$2,$3,$4)`, scope.id, scope.actor, epoch, readAnchor.UnixMilli()).Scan(&readUntil)
	if err != nil || readUntil <= current().UnixMilli() || read.Commit() != nil {
		return nil, enrollment.ErrUnavailable
	}
	after, err = localtrial.AdmissionEpoch(ctx, c.LocalTrialAdmission.head)
	if err != nil || after != epoch || current().UnixMilli() >= min(cutoff, readUntil) || ctx.Err() != nil {
		return nil, enrollment.ErrUnavailable
	}
	until := min(cutoff, readUntil)
	if work := c.localTrialPreparation; work != nil {
		// The admission transaction and independent read are both committed.
		// End their child scope. Neither database locks nor caller credentials
		// travel to the two independently bounded owners.
		cancel()
		until, err = work.run(parent, c, LocalTrialPreparation{AdmissionID: scope.id, Epoch: epoch, UntilMs: until},
			trialPreparationFence{actor: scope.actor, request: scope.requestID, witness: input.WitnessID, device: recipient.Device, owner: recipient.Owner}, current)
		if err != nil {
			return nil, enrollment.ErrUnavailable
		}
	}
	end := time.Now()
	remaining := until - current().UnixMilli()
	if parent.Err() != nil || remaining <= 0 || remaining > 180000 {
		return nil, enrollment.ErrUnavailable
	}
	view.replyDeadline = end.Add(time.Duration(remaining) * time.Millisecond)
	return view, nil
}
