package deviceprovisioning

import (
	"context"
	"strconv"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

const (
	localTrialOriginalReceiptMax = 32768
	localTrialSealedReceiptMax   = localTrialOriginalReceiptMax + 28
)

// Only authenticated admission code creates this binding. The database records
// the original cutoff, independently of the shorter device/preview deadline.
type localTrialProofBinding struct {
	admission, digest        string
	acceptedAt, principalEnd int64
}

func (b localTrialProofBinding) valid() bool {
	return archiveAdmissionDigest(b.admission) && archiveAdmissionDigest(b.digest) &&
		b.acceptedAt > 0 && b.acceptedAt%1000 == 0 && b.acceptedAt <= localtrial.MaxInteger-180000 &&
		b.principalEnd > b.acceptedAt && b.principalEnd <= b.acceptedAt+180000
}

func (b localTrialProofBinding) aad() string {
	return "local-trial/original-admission-receipt/v1/" + b.admission + "/" + b.digest + "/" +
		strconv.FormatInt(b.acceptedAt, 10) + "/" + strconv.FormatInt(b.principalEnd, 10)
}

func sealLocalTrialOriginalReceipt(store *enrollment.Store, scope localTrialAdmissionScope, receipt invitation.Receipt) (localTrialProofBinding, []byte, error) {
	if store == nil {
		return localTrialProofBinding{}, nil, enrollment.ErrDenied
	}
	raw, err := encodeLocalTrialOriginalReceipt(receipt)
	if err != nil {
		return localTrialProofBinding{}, nil, err
	}
	defer clear(raw)
	b := localTrialProofBinding{admission: scope.id, digest: identity.Hash(raw), acceptedAt: receipt.AcceptedAt * 1000, principalEnd: scope.until}
	if !b.valid() {
		return localTrialProofBinding{}, nil, enrollment.ErrDenied
	}
	return b, store.Seal(raw, b.aad()), nil
}

// Reopening an exact original proof independently authenticates it. It is
// insufficient for CONFIG on its own: the caller still needs both current
// database fences and separate validation of the signed device baseline.
func verifyRetainedLocalTrialProof(ctx context.Context, store *enrollment.Store, verifier invitation.Verifier, origin, acr string,
	binding localTrialProofBinding, admittedUntil int64, sealed []byte, now time.Time) (localTrialAdmissionScope, error) {
	zero := localTrialAdmissionScope{}
	if ctx == nil || ctx.Err() != nil || store == nil || verifier == nil || !binding.valid() ||
		now.UnixMilli() < binding.acceptedAt || now.UnixMilli() >= admittedUntil || admittedUntil > binding.principalEnd ||
		len(sealed) < 29 || len(sealed) > localTrialSealedReceiptMax {
		return zero, enrollment.ErrDenied
	}
	raw, err := store.Open(sealed, binding.aad())
	if err != nil {
		return zero, enrollment.ErrDenied
	}
	defer clear(raw)
	if len(raw) > localTrialOriginalReceiptMax || identity.Hash(raw) != binding.digest {
		return zero, enrollment.ErrDenied
	}
	var receipt invitation.Receipt
	if identity.DecodeConfiguration(raw, &receipt) != nil {
		return zero, enrollment.ErrDenied
	}
	defer clear(receipt.Body)
	if receipt.AcceptedAt != binding.acceptedAt/1000 {
		return zero, enrollment.ErrDenied
	}
	scope, err := verifyLocalTrialAdmission(ctx, verifier, receipt, origin, acr, now)
	if err != nil || ctx.Err() != nil || scope.id != binding.admission || scope.until != binding.principalEnd {
		return zero, enrollment.ErrDenied
	}
	return scope, nil
}

type verifiedLocalTrialProof struct {
	scope        localTrialAdmissionScope
	binding      localTrialProofBinding
	epoch, until int64
}

func (verifiedLocalTrialProof) String() string     { return "VerifiedLocalTrialProof([redacted])" }
func (v verifiedLocalTrialProof) GoString() string { return v.String() }

// Hold SQL locks only while copying the current exact proof. The independent
// OIDC verifier can need network I/O and must run after that transaction.
func readLocalTrialOriginalProof(ctx context.Context, store *enrollment.Store, verifier invitation.Verifier,
	head supportstatusauthority.EpochHead, origin, acr, id string, now time.Time) (verifiedLocalTrialProof, error) {
	zero := verifiedLocalTrialProof{}
	if ctx == nil || ctx.Err() != nil || store == nil || store.DB == nil || verifier == nil ||
		!archiveAdmissionDigest(id) || now.Before(time.UnixMilli(1)) || !now.Before(time.UnixMilli(localtrial.MaxInteger-15000)) {
		return zero, enrollment.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	started := time.Now()
	epoch, err := localtrial.AdmissionEpoch(ctx, head)
	if err != nil {
		return zero, enrollment.ErrUnavailable
	}
	tx, err := store.DB.BeginTx(ctx, nil)
	if err != nil {
		return zero, enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	anchor := now.Add(time.Since(started))
	binding := localTrialProofBinding{admission: id}
	var until int64
	var sealed []byte
	defer func() { clear(sealed) }()
	err = tx.QueryRowContext(ctx, `SELECT * FROM public.managed_local_trial_admission_proof($1,$2,$3)`, id, epoch, anchor.UnixMilli()).
		Scan(&binding.digest, &binding.acceptedAt, &binding.principalEnd, &until, &sealed)
	if err != nil || tx.Commit() != nil {
		return zero, enrollment.ErrDenied
	}
	scope, err := verifyRetainedLocalTrialProof(ctx, store, verifier, origin, acr, binding, until, sealed, now.Add(time.Since(started)))
	if err != nil {
		return zero, err
	}
	after, err := localtrial.AdmissionEpoch(ctx, head)
	if err != nil || after != epoch || ctx.Err() != nil || now.Add(time.Since(started)).UnixMilli() >= until {
		return zero, enrollment.ErrDenied
	}
	return verifiedLocalTrialProof{scope: scope, binding: binding, epoch: epoch, until: until}, nil
}
