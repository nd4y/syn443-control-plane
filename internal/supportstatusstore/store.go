// Package supportstatusstore is an owner-only transaction layer. It registers
// no endpoint, runtime SQL grant, worker, or source of authorization.
package supportstatusstore

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"database/sql"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

//go:embed schema.sql
var Schema string

var (
	ErrDenied      = errors.New("support_status_storage_denied")
	ErrUnavailable = errors.New("support_status_storage_unavailable")
	identifier     = regexp.MustCompile(`^[A-Za-z0-9_-]{8,128}$`)
)

// Check is trusted server context, never a wire authorization assertion. A
// result is present on uploads/retries so the guard can enforce active-policy
// authority without making an Off/no-policy report depend on a publication.
type Check struct {
	Action, Actor, RequestID, RequestedBy, InputHash string
	Command                                          supportstatus.Command
	Result                                           *supportstatus.Result
	RequestGrantIncarnation                          int64
}

func (Check) String() string   { return "SupportStatusStorageCheck([redacted])" }
func (Check) GoString() string { return "SupportStatusStorageCheck([redacted])" }

// Guard MUST revalidate original request authority and current device, account,
// key, grant, epoch/floor, caller session/action and active-policy authority in
// this exact tx. It must lock its authority rows until commit, check the supplied
// advancing server time, and verify original admission/MFA where required.
// A callback based only on a caller-supplied bool/claims is not an implementation.
// The first call acquires authority locks in the existing account -> device ->
// session order BEFORE any command lock. Later calls revalidate the same locked
// authority after command serialization and after the required audit.
type Guard interface {
	Revalidate(context.Context, *sql.Tx, Check, time.Time) error
}

type Store struct {
	db        *sql.DB
	guard     Guard
	authority *supportstatusauthority.Reader
}

// New retains the original unbound owner-fixture seam. It cannot operate on
// bound commands. New production integration must use NewBound and still supply
// a real authentication/admission/session Guard; neither constructor wires it.
func New(db *sql.DB, guard Guard) (*Store, error) {
	if db == nil || guard == nil {
		return nil, ErrDenied
	}
	return &Store{db: db, guard: guard}, nil
}
func digest(value string) bool {
	raw, e := base64.RawURLEncoding.Strict().DecodeString(value)
	return e == nil && len(raw) == 32 && base64.RawURLEncoding.EncodeToString(raw) == value
}
func CommandID(actor, requestID string) (string, error) {
	if !digest(actor) || !identifier.MatchString(requestID) {
		return "", supportstatus.ErrInvalid
	}
	return identity.Hash([]byte(supportstatus.RequestGrant + "\x00" + actor + "\x00" + requestID)), nil
}

type stored struct {
	command          supportstatus.Command
	receipt          supportstatus.Receipt
	actor, inputHash string
	incarnation      int64
}

func owner(ctx context.Context, tx *sql.Tx) error {
	var allowed bool
	err := tx.QueryRowContext(ctx, `SELECT count(*)=3 AND bool_and(current_user=pg_get_userbyid(relowner) AND session_user=pg_get_userbyid(relowner))
	 FROM pg_class WHERE oid IN ('public.managed_support_status_commands'::regclass,'public.managed_support_status_results'::regclass,'public.managed_support_status_permits'::regclass)`).Scan(&allowed)
	if err != nil || !allowed {
		return ErrDenied
	}
	return nil
}
func (s *Store) begin(ctx context.Context, id string) (*sql.Tx, error) {
	if s == nil || s.db == nil || s.guard == nil || ctx == nil || !digest(id) {
		return nil, ErrDenied
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, ErrUnavailable
	}
	err = owner(ctx, tx)
	if err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	return tx, nil
}
func commandLock(ctx context.Context, tx *sql.Tx, id string) error {
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "support-status/"+id)
	return err
}
func read(ctx context.Context, tx *sql.Tx, id string, locked bool) (stored, error) {
	var value stored
	var raw []byte
	var accepted sql.NullInt64
	var hash sql.NullString
	var incarnation sql.NullInt64
	query := `SELECT c.command,c.request_hash,c.state,c.requested_by,c.input_hash,r.result_hash,r.accepted_at_ms,c.request_grant_incarnation
	 FROM public.managed_support_status_commands c LEFT JOIN public.managed_support_status_results r ON r.command_id=c.id WHERE c.id=$1`
	if locked {
		query += ` FOR UPDATE OF c`
	}
	err := tx.QueryRowContext(ctx, query, id).
		Scan(&raw, &value.receipt.RequestHash, &value.receipt.State, &value.actor, &value.inputHash, &hash, &accepted, &incarnation)
	if err != nil {
		return value, err
	}
	value.command, err = supportstatus.DecodeCommand(raw)
	if err != nil {
		return stored{}, ErrUnavailable
	}
	value.receipt.SchemaVersion = 1
	value.receipt.CommandID = id
	value.receipt.ResultHash = hash.String
	value.receipt.AcceptedAtMs = accepted.Int64
	value.incarnation = incarnation.Int64
	expected, _ := supportstatus.RequestHash(value.command)
	if value.command.CommandID != id || expected != value.receipt.RequestHash || value.receipt.Validate() != nil {
		return stored{}, ErrUnavailable
	}
	return value, nil
}
func audit(ctx context.Context, tx *sql.Tx, check Check, action, hash string, at time.Time) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
	 VALUES($1,$2,$3,$4,$5,$6,$7,'allowed')`, check.Actor, action, check.Command.TargetDevice, check.RequestID, at.Unix(), check.Command.CommandID, hash)
	if err != nil {
		return ErrUnavailable
	}
	return nil
}
func advancing(now time.Time) func() time.Time {
	started := time.Now()
	return func() time.Time { return now.Add(time.Since(started)) }
}
func (s *Store) revalidateGuard(ctx context.Context, tx *sql.Tx, check Check, at time.Time) error {
	if check.Result != nil {
		copy := *check.Result
		check.Result = &copy
	}
	if at.UnixMilli() < 1 || at.UnixMilli() > supportstatus.MaxInteger || s.guard.Revalidate(ctx, tx, check, at) != nil {
		return ErrDenied
	}
	return nil
}

// Create preserves the hash of the supplied, closed-validated request bytes.
// A differently encoded body is not an exact authorized retry. Candidate creation
// times are ignored only for an exact retry; the stored command never changes.
func (s *Store) Create(ctx context.Context, actor, requestID string, rawInput []byte, c supportstatus.Command, now time.Time) (supportstatus.Command, supportstatus.Receipt, error) {
	if len(rawInput) == 0 || len(rawInput) > supportstatus.MaxDocumentBytes {
		return supportstatus.Command{}, supportstatus.Receipt{}, supportstatus.ErrInvalid
	}
	rawInput = append([]byte(nil), rawInput...)
	id, err := CommandID(actor, requestID)
	input, decodeErr := supportstatus.DecodeRequest(rawInput)
	if err != nil || decodeErr != nil || c.Validate() != nil || c.CommandID != id || input.TargetDevice != c.TargetDevice || c.ExpiresAtMs-c.RequestedAtMs != int64(input.TTLSeconds)*1000 {
		return supportstatus.Command{}, supportstatus.Receipt{}, supportstatus.ErrInvalid
	}
	current := advancing(now)
	tx, err := s.begin(ctx, id)
	if err != nil {
		return supportstatus.Command{}, supportstatus.Receipt{}, err
	}
	defer tx.Rollback()
	inputHash := identity.Hash(rawInput)
	prior, err := read(ctx, tx, id, false)
	exists := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return supportstatus.Command{}, supportstatus.Receipt{}, ErrUnavailable
	}
	if !exists {
		hash, _ := supportstatus.RequestHash(c)
		prior = stored{command: c, receipt: supportstatus.Receipt{SchemaVersion: 1, CommandID: id, RequestHash: hash, State: "requested"}, actor: actor, inputHash: inputHash}
	}
	check := Check{Action: supportstatus.RequestGrant, Actor: actor, RequestID: requestID, RequestedBy: prior.actor, InputHash: prior.inputHash, Command: prior.command, RequestGrantIncarnation: prior.incarnation}
	if exists {
		err = s.authorize(ctx, tx, check, current())
	} else {
		prior.incarnation, err = s.admit(ctx, tx, check, current())
		check.RequestGrantIncarnation = prior.incarnation
	}
	if err != nil {
		return supportstatus.Command{}, supportstatus.Receipt{}, err
	}
	if err = commandLock(ctx, tx, id); err != nil {
		return supportstatus.Command{}, supportstatus.Receipt{}, ErrUnavailable
	}
	locked, err := read(ctx, tx, id, true)
	if err == nil {
		// A concurrent create may have won while authority locks were shared.
		// Never acquire authority for a different device/binding under a command lock.
		candidate := prior.command
		candidate.RequestedAtMs, candidate.ExpiresAtMs = locked.command.RequestedAtMs, locked.command.ExpiresAtMs
		if candidate != locked.command || prior.actor != locked.actor || prior.inputHash != locked.inputHash || prior.incarnation != locked.incarnation {
			return supportstatus.Command{}, supportstatus.Receipt{}, supportstatus.ErrConflict
		}
		prior, exists = locked, true
	} else if !errors.Is(err, sql.ErrNoRows) || exists {
		return supportstatus.Command{}, supportstatus.Receipt{}, ErrUnavailable
	}
	check.Command, check.InputHash, check.RequestGrantIncarnation = prior.command, prior.inputHash, prior.incarnation
	if err = s.authorize(ctx, tx, check, current()); err != nil {
		return supportstatus.Command{}, supportstatus.Receipt{}, err
	}
	if exists {
		candidate := c
		candidate.RequestedAtMs = prior.command.RequestedAtMs
		candidate.ExpiresAtMs = prior.command.ExpiresAtMs
		if prior.actor != actor || prior.inputHash != inputHash || candidate != prior.command {
			return supportstatus.Command{}, supportstatus.Receipt{}, supportstatus.ErrConflict
		}
	} else {
		at := current().UnixMilli()
		if at < c.RequestedAtMs || at >= c.ExpiresAtMs {
			return supportstatus.Command{}, supportstatus.Receipt{}, ErrDenied
		}
		if err = s.newLifetime(ctx, tx, check, current()); err != nil {
			return supportstatus.Command{}, supportstatus.Receipt{}, err
		}
		raw, _ := json.Marshal(c)
		_, err = tx.ExecContext(ctx, `INSERT INTO public.managed_support_status_commands(id,device,requested_by,request_id,input_hash,request_hash,command,requested_at_ms,expires_at_ms,state,request_grant_incarnation)
		 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,'requested',$10)`, id, c.TargetDevice, actor, requestID, inputHash, prior.receipt.RequestHash, raw, c.RequestedAtMs, c.ExpiresAtMs, sql.NullInt64{Int64: prior.incarnation, Valid: prior.incarnation > 0})
		if err != nil {
			return supportstatus.Command{}, supportstatus.Receipt{}, ErrUnavailable
		}
	}
	if err = audit(ctx, tx, check, supportstatus.RequestGrant, prior.receipt.RequestHash, current()); err != nil {
		return supportstatus.Command{}, supportstatus.Receipt{}, err
	}
	if err = s.authorize(ctx, tx, check, current()); err != nil {
		return supportstatus.Command{}, supportstatus.Receipt{}, err
	}
	if !exists && current().UnixMilli() >= c.ExpiresAtMs {
		return supportstatus.Command{}, supportstatus.Receipt{}, ErrDenied
	}
	if !exists {
		if err = s.newLifetime(ctx, tx, check, current()); err != nil {
			return supportstatus.Command{}, supportstatus.Receipt{}, err
		}
	}
	if tx.Commit() != nil {
		return supportstatus.Command{}, supportstatus.Receipt{}, ErrUnavailable
	}
	return prior.command, prior.receipt, nil
}

// Accept loads the first stored permit under the command lock and verifies it
// for a first result using server trust roots. A completed exact retry requires
// the stored result bytes and canonical hash, not an expired permit as fresh
// authority; both paths still require the live transaction guard.
func (s *Store) Accept(ctx context.Context, actor, requestID, id string, rawResult []byte, roots map[string]*ecdsa.PublicKey, now time.Time) (supportstatus.Receipt, error) {
	if len(rawResult) == 0 || len(rawResult) > supportstatus.MaxDocumentBytes {
		return supportstatus.Receipt{}, supportstatus.ErrInvalid
	}
	rawResult = append([]byte(nil), rawResult...)
	result, decodeErr := supportstatus.DecodeResult(rawResult)
	if !identifier.MatchString(actor) || !identifier.MatchString(requestID) || decodeErr != nil || result.CommandID != id {
		return supportstatus.Receipt{}, supportstatus.ErrInvalid
	}
	current := advancing(now)
	tx, err := s.begin(ctx, id)
	if err != nil {
		return supportstatus.Receipt{}, err
	}
	defer tx.Rollback()
	prior, err := read(ctx, tx, id, false)
	if errors.Is(err, sql.ErrNoRows) {
		return supportstatus.Receipt{}, ErrDenied
	}
	if err != nil {
		return supportstatus.Receipt{}, ErrUnavailable
	}
	check := Check{Action: "support.status.result.accept", Actor: actor, RequestID: requestID, RequestedBy: prior.actor, InputHash: prior.inputHash, Command: prior.command, Result: &result, RequestGrantIncarnation: prior.incarnation}
	if actor != prior.command.TargetDevice {
		return supportstatus.Receipt{}, ErrDenied
	}
	if err = s.authorize(ctx, tx, check, current()); err != nil {
		return supportstatus.Receipt{}, err
	}
	prior, err = serializeExisting(ctx, tx, prior)
	if err != nil {
		return supportstatus.Receipt{}, err
	}
	if err = s.authorize(ctx, tx, check, current()); err != nil {
		return supportstatus.Receipt{}, err
	}
	hash, _ := supportstatus.ResultHash(result)
	at := current()
	next, err := supportstatus.Transition(prior.command, prior.receipt, "complete", at.UnixMilli(), hash)
	if err != nil {
		return supportstatus.Receipt{}, err
	}
	first := prior.receipt.State != "completed"
	if !first {
		var original []byte
		if err = tx.QueryRowContext(ctx, `SELECT result FROM public.managed_support_status_results WHERE command_id=$1`, id).Scan(&original); err != nil {
			return supportstatus.Receipt{}, ErrUnavailable
		}
		if !bytes.Equal(original, rawResult) {
			return supportstatus.Receipt{}, supportstatus.ErrConflict
		}
	}
	issued, issueErr := readIssued(ctx, tx, id)
	if issueErr != nil && !errors.Is(issueErr, sql.ErrNoRows) {
		return supportstatus.Receipt{}, ErrUnavailable
	}
	if issueErr == nil && issued.value.Hash != result.PermitHash || first && errors.Is(issueErr, sql.ErrNoRows) {
		return supportstatus.Receipt{}, ErrDenied
	}
	validate := func(at time.Time) error {
		if !first {
			return nil
		}
		permit, err := policy.VerifySupportStatusPermit(issued.value.Compact, prior.command, roots, at)
		if err != nil {
			return ErrDenied
		}
		if permit.IssuedAtMs != issued.value.IssuedAtMs || permit.ExpiresAtMs != issued.value.ExpiresAtMs {
			return ErrDenied
		}
		return supportstatus.ValidateResultForCommand(result, permit, prior.command, issued.value.Hash, at.UnixMilli())
	}
	if err = validate(at); err != nil {
		return supportstatus.Receipt{}, err
	}
	if first {
		if _, err = tx.ExecContext(ctx, `INSERT INTO public.managed_support_status_results(command_id,result_hash,permit_hash,result,accepted_at_ms) VALUES($1,$2,$3,$4,$5)`, id, hash, result.PermitHash, rawResult, next.AcceptedAtMs); err != nil {
			return supportstatus.Receipt{}, ErrUnavailable
		}
		if _, err = tx.ExecContext(ctx, `UPDATE public.managed_support_status_commands SET state='completed' WHERE id=$1`, id); err != nil {
			return supportstatus.Receipt{}, ErrUnavailable
		}
	} else {
		check.Action = "support.status.result.retry"
	}
	if err = audit(ctx, tx, check, check.Action, hash, current()); err != nil {
		return supportstatus.Receipt{}, err
	}
	if err = s.authorize(ctx, tx, check, current()); err != nil {
		return supportstatus.Receipt{}, err
	}
	if err = validate(current()); err != nil {
		return supportstatus.Receipt{}, err
	}
	if tx.Commit() != nil {
		return supportstatus.Receipt{}, ErrUnavailable
	}
	return next, nil
}

func (s *Store) Cancel(ctx context.Context, actor, requestID, id string, now time.Time) (supportstatus.Receipt, error) {
	return s.terminal(ctx, actor, requestID, id, "cancel", now)
}
func (s *Store) Expire(ctx context.Context, requestID, id string, now time.Time) (supportstatus.Receipt, error) {
	return s.terminal(ctx, "", requestID, id, "expire", now)
}
func (s *Store) terminal(ctx context.Context, actor, requestID, id, event string, now time.Time) (supportstatus.Receipt, error) {
	if !identifier.MatchString(requestID) || event == "cancel" && !identifier.MatchString(actor) {
		return supportstatus.Receipt{}, supportstatus.ErrInvalid
	}
	current := advancing(now)
	tx, err := s.begin(ctx, id)
	if err != nil {
		return supportstatus.Receipt{}, err
	}
	defer tx.Rollback()
	prior, err := read(ctx, tx, id, false)
	if errors.Is(err, sql.ErrNoRows) {
		return supportstatus.Receipt{}, ErrDenied
	}
	if err != nil {
		return supportstatus.Receipt{}, ErrUnavailable
	}
	action := supportstatus.CancelGrant
	if event == "expire" {
		action = "support.status.expire"
	}
	check := Check{Action: action, Actor: actor, RequestID: requestID, RequestedBy: prior.actor, InputHash: prior.inputHash, Command: prior.command, RequestGrantIncarnation: prior.incarnation}
	if err = s.authorize(ctx, tx, check, current()); err != nil {
		return supportstatus.Receipt{}, err
	}
	prior, err = serializeExisting(ctx, tx, prior)
	if err != nil {
		return supportstatus.Receipt{}, err
	}
	if err = s.authorize(ctx, tx, check, current()); err != nil {
		return supportstatus.Receipt{}, err
	}
	next, err := supportstatus.Transition(prior.command, prior.receipt, event, current().UnixMilli(), "")
	if err != nil {
		return supportstatus.Receipt{}, err
	}
	if next != prior.receipt {
		if _, err = tx.ExecContext(ctx, `UPDATE public.managed_support_status_commands SET state=$2 WHERE id=$1`, id, next.State); err != nil {
			return supportstatus.Receipt{}, ErrUnavailable
		}
	}
	if err = audit(ctx, tx, check, action, prior.receipt.RequestHash, current()); err != nil {
		return supportstatus.Receipt{}, err
	}
	if err = s.authorize(ctx, tx, check, current()); err != nil {
		return supportstatus.Receipt{}, err
	}
	if _, err = supportstatus.Transition(prior.command, prior.receipt, event, current().UnixMilli(), ""); err != nil {
		return supportstatus.Receipt{}, err
	}
	if tx.Commit() != nil {
		return supportstatus.Receipt{}, ErrUnavailable
	}
	return next, nil
}

func serializeExisting(ctx context.Context, tx *sql.Tx, prior stored) (stored, error) {
	if commandLock(ctx, tx, prior.command.CommandID) != nil {
		return stored{}, ErrUnavailable
	}
	locked, err := read(ctx, tx, prior.command.CommandID, true)
	if err != nil {
		return stored{}, ErrUnavailable
	}
	if locked.command != prior.command || locked.actor != prior.actor || locked.inputHash != prior.inputHash || locked.incarnation != prior.incarnation {
		return stored{}, supportstatus.ErrConflict
	}
	return locked, nil
}
