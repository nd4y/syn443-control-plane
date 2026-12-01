// Package supportreconnectstore is an owner-only persistence primitive for a
// closed informational suggestion. It exposes no runtime role or executable action.
package supportreconnectstore

import (
	"bytes"
	"context"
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
	ErrDenied      = errors.New("support_reconnect_storage_denied")
	ErrUnavailable = errors.New("support_reconnect_storage_unavailable")
	identifier     = regexp.MustCompile(`^[A-Za-z0-9_-]{8,128}$`)
)

type Check struct {
	Action, Actor, RequestID, OriginalRequestID, RequestedBy, InputHash string
	ResultInputHash                                                     string
	Command                                                             supportstatus.ReconnectCommand
	Result                                                              *supportstatus.ReconnectResult
	RequestGrantIncarnation                                             int64
}

func (Check) String() string   { return "SupportReconnectCheck([redacted])" }
func (Check) GoString() string { return "SupportReconnectCheck([redacted])" }

// Guard must authenticate the original protected admission/MFA and current
// caller's exact action or device session/DPoP in this tx. Lock account, device,
// session and caller ACL before the store's original ACL/epoch/command locks.
// Compare ResultInputHash to the exact authenticated response body; InputHash
// belongs to the original operator request. Never substitute a remarshaled body.
// Later revalidation must reuse those same authority rows, not change targets.
// Return the trusted caller deadline in milliseconds, never a wire assertion.
// The store independently rechecks original grant incarnation and live binding.
// No callback-only or bool-claims implementation is a production admission.
type Guard interface {
	Revalidate(context.Context, *sql.Tx, Check, time.Time) (int64, error)
}

type Store struct {
	db    *sql.DB
	guard Guard
	head  supportstatusauthority.EpochHead
}

func New(db *sql.DB, guard Guard, head supportstatusauthority.EpochHead) (*Store, error) {
	if db == nil || guard == nil || head == nil {
		return nil, ErrDenied
	}
	return &Store{db: db, guard: guard, head: head}, nil
}

// Metadata is owner-internal, not an operator wire projection. It deliberately
// contains no result/receipt, compact permit or original operator incarnation.
type Metadata struct {
	Command supportstatus.ReconnectCommand
	State   string
}

func (Metadata) String() string   { return "SupportReconnectMetadata([redacted])" }
func (Metadata) GoString() string { return "SupportReconnectMetadata([redacted])" }

func digest(value string) bool {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return err == nil && len(raw) == 32 && base64.RawURLEncoding.EncodeToString(raw) == value
}
func CommandID(actor, requestID string) (string, error) {
	if !digest(actor) || !identifier.MatchString(requestID) {
		return "", supportstatus.ErrInvalid
	}
	return identity.Hash([]byte(supportstatus.ReconnectRequestGrant + "\x00" + actor + "\x00" + requestID)), nil
}
func canonical(value any) []byte {
	raw, _ := json.Marshal(value)
	out, _ := policy.Canonical(raw)
	return out
}

type stored struct {
	Metadata
	actor, requestID, inputHash, requestHash string
	input                                    []byte
	incarnation                              int64
}

func (s *Store) begin(ctx context.Context, id string) (*sql.Tx, error) {
	if s == nil || s.db == nil || s.guard == nil || s.head == nil || ctx == nil || !digest(id) {
		return nil, ErrDenied
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, ErrUnavailable
	}
	var owner bool
	err = tx.QueryRowContext(ctx, `SELECT count(*)=7 AND bool_and(current_user=pg_get_userbyid(relowner) AND session_user=pg_get_userbyid(relowner))
	 FROM pg_class WHERE oid IN ('public.managed_support_reconnect_commands'::regclass,'public.managed_support_reconnect_permits'::regclass,
	 'public.managed_support_reconnect_results'::regclass,'public.managed_support_reconnect_incarnations'::regclass,
	 'public.managed_support_status_epoch'::regclass,'public.managed_support_status_account_floors'::regclass,'public.managed_support_status_device_floors'::regclass)`).Scan(&owner)
	if err != nil || !owner {
		_ = tx.Rollback()
		return nil, ErrDenied
	}
	return tx, nil
}
func lock(ctx context.Context, tx *sql.Tx, id string) error {
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "support-reconnect/"+id)
	return err
}
func read(ctx context.Context, tx *sql.Tx, id string, locked bool) (stored, error) {
	var row stored
	var raw []byte
	var device string
	var requested, expires int64
	query := `SELECT command,state,requested_by,request_id,input,input_hash,request_hash,request_grant_incarnation,device,requested_at_ms,expires_at_ms
	 FROM public.managed_support_reconnect_commands WHERE id=$1`
	if locked {
		query += ` FOR UPDATE`
	}
	err := tx.QueryRowContext(ctx, query, id).Scan(&raw, &row.State, &row.actor, &row.requestID, &row.input, &row.inputHash, &row.requestHash, &row.incarnation, &device, &requested, &expires)
	if err != nil {
		return stored{}, err
	}
	row.Command, err = supportstatus.DecodeReconnectCommand(raw)
	input, inputErr := supportstatus.DecodeReconnectRequest(row.input)
	expectedID, idErr := CommandID(row.actor, row.requestID)
	hash, hashErr := supportstatus.ReconnectRequestHash(row.Command)
	if err != nil || inputErr != nil || idErr != nil || hashErr != nil || expectedID != id || row.Command.CommandID != id ||
		row.Command.TargetDevice != device || row.Command.RequestedAtMs != requested || row.Command.ExpiresAtMs != expires ||
		identity.Hash(row.input) != row.inputHash || hash != row.requestHash || !timestamp(row.incarnation) ||
		!bytes.Equal(raw, canonical(row.Command)) || supportstatus.ValidateReconnectCommandForRequest(row.Command, input) != nil {
		return stored{}, ErrUnavailable
	}
	return row, nil
}
func (r stored) check(action, actor, requestID string, result *supportstatus.ReconnectResult) Check {
	return Check{Action: action, Actor: actor, RequestID: requestID, OriginalRequestID: r.requestID, RequestedBy: r.actor,
		InputHash: r.inputHash, Command: r.Command, Result: result, RequestGrantIncarnation: r.incarnation}
}
func equalImmutable(a, b stored) bool {
	return a.Command == b.Command && a.actor == b.actor && a.requestID == b.requestID && a.inputHash == b.inputHash &&
		a.requestHash == b.requestHash && a.incarnation == b.incarnation && bytes.Equal(a.input, b.input)
}
func serialize(ctx context.Context, tx *sql.Tx, prior stored) (stored, error) {
	if lock(ctx, tx, prior.Command.CommandID) != nil {
		return stored{}, ErrUnavailable
	}
	row, err := read(ctx, tx, prior.Command.CommandID, true)
	if err != nil {
		return stored{}, ErrUnavailable
	}
	if !equalImmutable(prior, row) {
		return stored{}, supportstatus.ErrConflict
	}
	return row, nil
}

type operation struct {
	tx      *sql.Tx
	row     stored
	check   Check
	current func() time.Time
}

func (s *Store) load(ctx context.Context, id, action, actor, requestID string, result *supportstatus.ReconnectResult, resultInputHash string, now time.Time) (*operation, error) {
	if !identifier.MatchString(requestID) || actor != "" && !identifier.MatchString(actor) ||
		result != nil && !digest(resultInputHash) || result == nil && resultInputHash != "" {
		return nil, supportstatus.ErrInvalid
	}
	current := advancing(now)
	tx, err := s.begin(ctx, id)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*operation, error) { _ = tx.Rollback(); return nil, err }
	row, err := read(ctx, tx, id, false)
	if errors.Is(err, sql.ErrNoRows) {
		return fail(ErrDenied)
	}
	if err != nil {
		return fail(ErrUnavailable)
	}
	check := row.check(action, actor, requestID, result)
	check.ResultInputHash = resultInputHash
	if _, err = s.authorize(ctx, tx, check, current()); err != nil {
		return fail(err)
	}
	row, err = serialize(ctx, tx, row)
	if err != nil {
		return fail(err)
	}
	if _, err = s.authorize(ctx, tx, check, current()); err != nil {
		return fail(err)
	}
	return &operation{tx: tx, row: row, check: check, current: current}, nil
}

// finish includes the required audit and final authority/time fence before
// commit. After commit a late reply is opaque unavailable, never a success.
func (s *Store) finish(ctx context.Context, op *operation, hash string, fence func(authority, time.Time) error) error {
	_, err := op.tx.ExecContext(ctx, `INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
	 VALUES($1,$2,$3,$4,$5,$6,$7,'allowed')`, op.check.Actor, op.check.Action, op.check.Command.TargetDevice, op.check.RequestID, op.current().Unix(), op.check.Command.CommandID, hash)
	if err != nil {
		return ErrUnavailable
	}
	a, err := s.authorize(ctx, op.tx, op.check, op.current())
	if err != nil {
		return err
	}
	if err = fence(a, op.current()); err != nil {
		return err
	}
	if op.tx.Commit() != nil {
		return ErrUnavailable
	}
	head, err := s.head(ctx)
	at := op.current()
	if err != nil || ctx.Err() != nil || head != op.check.Command.SecurityEpoch || at.UnixMilli() >= a.live.UntilMs || fence(a, at) != nil {
		return ErrUnavailable
	}
	return nil
}
func alive(command supportstatus.ReconnectCommand, at time.Time) error {
	if at.UnixMilli() < command.RequestedAtMs || at.UnixMilli() >= command.ExpiresAtMs {
		return ErrDenied
	}
	return nil
}

// Create keeps both the original authorized bytes and their digest. Exact
// retries preserve the first command; a reencoding or changed payload conflicts.
func (s *Store) Create(ctx context.Context, actor, requestID string, rawInput []byte, command supportstatus.ReconnectCommand, now time.Time) (Metadata, error) {
	if len(rawInput) == 0 || len(rawInput) > supportstatus.MaxDocumentBytes {
		return Metadata{}, supportstatus.ErrInvalid
	}
	rawInput = append([]byte(nil), rawInput...)
	id, idErr := CommandID(actor, requestID)
	input, err := supportstatus.DecodeReconnectRequest(rawInput)
	if idErr != nil || err != nil || command.CommandID != id || supportstatus.ValidateReconnectCommandForRequest(command, input) != nil {
		return Metadata{}, supportstatus.ErrInvalid
	}
	current := advancing(now)
	tx, err := s.begin(ctx, id)
	if err != nil {
		return Metadata{}, err
	}
	defer tx.Rollback()
	row, err := read(ctx, tx, id, false)
	exists := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Metadata{}, ErrUnavailable
	}
	if !exists {
		hash, _ := supportstatus.ReconnectRequestHash(command)
		row = stored{Metadata: Metadata{Command: command, State: "requested"}, actor: actor, requestID: requestID, input: rawInput, inputHash: identity.Hash(rawInput), requestHash: hash}
	}
	check := row.check(supportstatus.ReconnectRequestGrant, actor, requestID, nil)
	a, err := s.authorize(ctx, tx, check, current())
	if err != nil {
		return Metadata{}, err
	}
	if !exists {
		row.incarnation = a.operator.GrantIncarnation
		check.RequestGrantIncarnation = row.incarnation
	}
	if err = pendingLock(ctx, tx, row.Command.TargetDevice); err != nil {
		return Metadata{}, err
	}
	if lock(ctx, tx, id) != nil {
		return Metadata{}, ErrUnavailable
	}
	locked, err := read(ctx, tx, id, true)
	if err == nil {
		candidate := row
		candidate.Command.RequestedAtMs, candidate.Command.ExpiresAtMs = locked.Command.RequestedAtMs, locked.Command.ExpiresAtMs
		candidate.requestHash = locked.requestHash
		if !equalImmutable(candidate, locked) {
			return Metadata{}, supportstatus.ErrConflict
		}
		row, exists = locked, true
	} else if !errors.Is(err, sql.ErrNoRows) || exists {
		return Metadata{}, ErrUnavailable
	}
	check = row.check(supportstatus.ReconnectRequestGrant, actor, requestID, nil)
	if _, err = s.authorize(ctx, tx, check, current()); err != nil {
		return Metadata{}, err
	}
	candidate := command
	candidate.RequestedAtMs, candidate.ExpiresAtMs = row.Command.RequestedAtMs, row.Command.ExpiresAtMs
	if candidate != row.Command || !bytes.Equal(rawInput, row.input) {
		return Metadata{}, supportstatus.ErrConflict
	}
	fence := func(a authority, at time.Time) error {
		if alive(row.Command, at) != nil {
			return ErrDenied
		}
		if !exists && a.live.UntilMs-at.UnixMilli() < supportstatus.MinTTLSeconds*1000 {
			return ErrDenied
		}
		return nil
	}
	a, err = s.authorize(ctx, tx, check, current())
	if err != nil {
		return Metadata{}, err
	}
	if err = fence(a, current()); err != nil {
		return Metadata{}, err
	}
	if !exists {
		if err = pendingAvailable(ctx, tx, row.Command, current()); err != nil {
			return Metadata{}, err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO public.managed_support_reconnect_commands
		 (id,device,requested_by,request_id,input,input_hash,request_hash,command,request_grant_incarnation,requested_at_ms,expires_at_ms,state)
		 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'requested')`, id, command.TargetDevice, actor, requestID, rawInput, row.inputHash, row.requestHash, canonical(command), row.incarnation, command.RequestedAtMs, command.ExpiresAtMs)
		if err != nil {
			return Metadata{}, ErrUnavailable
		}
	}
	op := &operation{tx: tx, row: row, check: check, current: current}
	if err = s.finish(ctx, op, row.requestHash, fence); err != nil {
		return Metadata{}, err
	}
	return row.Metadata, nil
}

// Cancel and Expire settle pending metadata only; they never synthesize an
// acknowledged/dismissed device receipt. Expiry still requires live original
// authority here; revoked-row housekeeping is a separate future owner path.
func (s *Store) Cancel(ctx context.Context, actor, requestID, id string, now time.Time) (Metadata, error) {
	if !digest(actor) {
		return Metadata{}, supportstatus.ErrInvalid
	}
	return s.terminal(ctx, actor, requestID, id, "canceled", now)
}
func (s *Store) Expire(ctx context.Context, requestID, id string, now time.Time) (Metadata, error) {
	return s.terminal(ctx, "", requestID, id, "expired", now)
}
func (s *Store) terminal(ctx context.Context, actor, requestID, id, state string, now time.Time) (Metadata, error) {
	action := supportstatus.ReconnectCancelGrant
	if state == "expired" {
		action = "support.reconnect.expire"
	}
	op, err := s.load(ctx, id, action, actor, requestID, nil, "", now)
	if err != nil {
		return Metadata{}, err
	}
	defer op.tx.Rollback()
	if op.row.State != "requested" && op.row.State != state {
		return Metadata{}, supportstatus.ErrConflict
	}
	fence := func(_ authority, at time.Time) error {
		if state == "expired" {
			if at.UnixMilli() < op.row.Command.ExpiresAtMs {
				return ErrDenied
			}
			return nil
		}
		return alive(op.row.Command, at)
	}
	if err = fence(authority{}, op.current()); err != nil {
		return Metadata{}, err
	}
	if op.row.State != state {
		if _, err = op.tx.ExecContext(ctx, `UPDATE public.managed_support_reconnect_commands SET state=$2 WHERE id=$1`, id, state); err != nil {
			return Metadata{}, ErrUnavailable
		}
	}
	if err = s.finish(ctx, op, op.row.requestHash, fence); err != nil {
		return Metadata{}, err
	}
	return Metadata{Command: op.row.Command, State: state}, nil
}
