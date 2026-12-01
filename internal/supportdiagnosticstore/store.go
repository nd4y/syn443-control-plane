// Package supportdiagnosticstore persists only the closed assigned-route
// diagnostic. It is an owner-only primitive, not runtime admission or dispatch.
package supportdiagnosticstore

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
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

// Schema is an explicit owner prerequisite; no importing code installs it.
//
//go:embed schema.sql
var Schema string

var (
	ErrDenied      = errors.New("route_diagnostic_storage_denied")
	ErrUnavailable = errors.New("route_diagnostic_storage_unavailable")
	ErrConflict    = supportstatus.ErrConflict
	identifier     = regexp.MustCompile(`^[A-Za-z0-9_-]{8,128}$`)
)

// Check separates the original canonical request-payload digest from an exact submitted
// result digest. Values are not authentication evidence. Guard must reopen the
// original protected admission/MFA for CONFIG and verify current device/session
// DPoP for delivery/results within this tx, locking account/device/session/ACL
// before command locks. Rechecks must retain those exact subjects and locks.
type Check struct {
	Stage, Actor, RequestedBy, OriginalRequestID, InputHash, ResultInputHash string
	Command                                                                  contract.Command
	GrantIncarnation                                                         int64
}

func (Check) String() string   { return "RouteDiagnosticCheck([redacted])" }
func (Check) GoString() string { return "RouteDiagnosticCheck([redacted])" }

type Guard interface {
	Revalidate(context.Context, *sql.Tx, Check, time.Time) (int64, error)
}

// PublicationOpener is the existing identity publication AEAD boundary. Only
// database-selected bounded bytes and their fixed device/revision AAD reach it.
// It grants no authority and avoids an enrollment/store import cycle.
type PublicationOpener interface {
	Open([]byte, string) ([]byte, error)
}
type Store struct {
	db                       *sql.DB
	guard                    Guard
	head                     supportstatusauthority.EpochHead
	opener                   PublicationOpener
	configRoots, policyRoots map[string]*ecdsa.PublicKey
	retention                time.Duration
}

func (*Store) String() string   { return "RouteDiagnosticStore([redacted])" }
func (*Store) GoString() string { return "RouteDiagnosticStore([redacted])" }

// New requires explicit retention measured from immutable command expiry.
// Cleanup and the protected CONTROL proof loader are separate future stages.
func New(db *sql.DB, guard Guard, head supportstatusauthority.EpochHead, opener PublicationOpener,
	configRoots, policyRoots map[string]*ecdsa.PublicKey, retention time.Duration) (*Store, error) {
	if db == nil || guard == nil || head == nil || opener == nil || retention < 15*time.Minute || retention > 30*24*time.Hour || retention%time.Millisecond != 0 {
		return nil, ErrDenied
	}
	// This existing helper only validates/copies disjoint P-256 trust sets; all
	// signed-document purposes remain the route-specific verifier's responsibility.
	config, roots, err := policy.CopySupportArchiveRoots(configRoots, policyRoots)
	if err != nil {
		return nil, ErrDenied
	}
	return &Store{db: db, guard: guard, head: head, opener: opener, configRoots: config, policyRoots: roots, retention: retention}, nil
}

type Metadata struct {
	Command contract.Command
	State   string
}

func (Metadata) String() string   { return "RouteDiagnosticMetadata([redacted])" }
func (Metadata) GoString() string { return "RouteDiagnosticMetadata([redacted])" }

type Signer struct {
	KeyID string
	Key   *ecdsa.PrivateKey
}

func (Signer) String() string   { return "RouteDiagnosticSigner([redacted])" }
func (Signer) GoString() string { return "RouteDiagnosticSigner([redacted])" }
func digest(s string) bool {
	b, e := base64.RawURLEncoding.Strict().DecodeString(s)
	return e == nil && len(b) == 32 && base64.RawURLEncoding.EncodeToString(b) == s
}
func stamp(v int64) bool { return v > 0 && v <= contract.MaxInteger }
func validTime(t time.Time) bool {
	return !t.Before(time.UnixMilli(1)) && !t.After(time.UnixMilli(contract.MaxInteger-int64(30*24*time.Hour/time.Millisecond)))
}
func canonical(v any) []byte { raw, _ := json.Marshal(v); out, _ := policy.Canonical(raw); return out }
func advancing(now time.Time) func() time.Time {
	start := time.Now()
	return func() time.Time { return now.Add(time.Since(start)) }
}
func CommandID(actor, request string) (string, error) {
	if !digest(actor) || !identifier.MatchString(request) {
		return "", contract.ErrInvalid
	}
	return identity.Hash([]byte(contract.RequestGrant + "\x00" + actor + "\x00" + request)), nil
}

type stored struct {
	Metadata
	actor, requestID, inputHash, requestHash string
	input                                    []byte
	incarnation, retention, created          int64
	checkCount                               int
	admissionUntil                           sql.NullInt64
}

func (r stored) check(stage, actor, body string) Check {
	return Check{Stage: stage, Actor: actor, RequestedBy: r.actor, OriginalRequestID: r.requestID, InputHash: r.inputHash, ResultInputHash: body, Command: r.Command, GrantIncarnation: r.incarnation}
}
func owner(ctx context.Context, tx *sql.Tx) error {
	var ok bool
	err := tx.QueryRowContext(ctx, `SELECT count(*)=10 AND bool_and(current_user=pg_get_userbyid(relowner) AND session_user=pg_get_userbyid(relowner))
 FROM pg_catalog.pg_class WHERE oid IN('public.managed_support_route_diagnostic_commands'::regclass,'public.managed_support_route_diagnostic_approvals'::regclass,
 'public.managed_support_route_diagnostic_permits'::regclass,'public.managed_support_route_diagnostic_deliveries'::regclass,'public.managed_support_route_diagnostic_results'::regclass,
 'public.managed_support_route_diagnostic_incarnations'::regclass,'public.managed_support_status_epoch'::regclass,'public.managed_support_status_account_floors'::regclass,
 'public.managed_support_status_device_floors'::regclass,'public.catalog_audit'::regclass)`).Scan(&ok)
	if err != nil || !ok {
		return ErrDenied
	}
	return nil
}
func (s *Store) begin(ctx context.Context) (*sql.Tx, error) {
	if s == nil || ctx == nil || ctx.Err() != nil {
		return nil, ErrDenied
	}
	tx, e := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if e != nil {
		return nil, ErrUnavailable
	}
	if e = owner(ctx, tx); e != nil {
		tx.Rollback()
		return nil, e
	}
	return tx, nil
}
func commandLock(ctx context.Context, tx *sql.Tx, id string) error {
	_, e := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "support-route-diagnostic/"+id)
	return e
}
func read(ctx context.Context, tx *sql.Tx, id string, locked bool) (stored, error) {
	var r stored
	var raw, ref []byte
	var device string
	var requested, expires int64
	query := `SELECT command,state,requested_by,request_id,input,input_hash,request_hash,request_grant_incarnation,device,requested_at_ms,expires_at_ms,route_ref,check_count,retention_until_ms,created_at_ms,admission_until_ms FROM public.managed_support_route_diagnostic_commands WHERE id=$1`
	if locked {
		query += ` FOR UPDATE`
	}
	err := tx.QueryRowContext(ctx, query, id).Scan(&raw, &r.State, &r.actor, &r.requestID, &r.input, &r.inputHash, &r.requestHash, &r.incarnation, &device, &requested, &expires, &ref, &r.checkCount, &r.retention, &r.created, &r.admissionUntil)
	if err != nil {
		return stored{}, err
	}
	r.Command, err = contract.DecodeCommand(raw)
	input, ie := contract.DecodeRequest(r.input)
	hash, he := contract.CommandHash(r.Command)
	expected, ee := CommandID(r.actor, r.requestID)
	if err != nil || ie != nil || he != nil || ee != nil || expected != id || r.Command.CommandID != id || device != r.Command.TargetDevice || requested != r.Command.RequestedAtMs || expires != r.Command.ExpiresAtMs ||
		!bytes.Equal(raw, canonical(r.Command)) || !bytes.Equal(ref, canonical(r.Command.RouteRef)) || !bytes.Equal(r.input, canonical(input)) || identity.Hash(r.input) != r.inputHash || hash != r.requestHash ||
		!stamp(r.incarnation) || !stamp(r.retention) || r.retention <= expires || !stamp(r.created) || r.created < requested || r.created >= expires || r.checkCount < 1 || r.checkCount > 4 || contract.ValidateCommandForRequest(r.Command, input) != nil {
		return stored{}, ErrUnavailable
	}
	if r.admissionUntil.Valid && (r.admissionUntil.Int64 <= requested || r.admissionUntil.Int64 > expires) {
		return stored{}, ErrUnavailable
	}
	return r, nil
}
func same(a, b stored) bool {
	return a.Command == b.Command && a.actor == b.actor && a.requestID == b.requestID && a.inputHash == b.inputHash && a.requestHash == b.requestHash && a.incarnation == b.incarnation && a.retention == b.retention && a.created == b.created && a.checkCount == b.checkCount && a.admissionUntil == b.admissionUntil && bytes.Equal(a.input, b.input)
}
func alive(c contract.Command, at time.Time) error {
	if !validTime(at) || at.UnixMilli() < c.RequestedAtMs || at.UnixMilli() >= c.ExpiresAtMs {
		return ErrDenied
	}
	return nil
}

type operation struct {
	tx      *sql.Tx
	row     stored
	check   Check
	current func() time.Time
	until   int64
}

func (s *Store) load(ctx context.Context, id, stage, actor, body string, now time.Time) (*operation, error) {
	if !digest(id) || !validTime(now) {
		return nil, contract.ErrInvalid
	}
	current := advancing(now)
	tx, err := s.begin(ctx)
	if err != nil {
		return nil, err
	}
	fail := func(e error) (*operation, error) { tx.Rollback(); return nil, e }
	r, err := read(ctx, tx, id, false)
	if err != nil {
		return fail(ErrDenied)
	}
	check := r.check(stage, actor, body)
	a, err := s.authorize(ctx, tx, check, current())
	if err != nil {
		return fail(err)
	}
	if commandLock(ctx, tx, id) != nil {
		return fail(ErrUnavailable)
	}
	locked, err := read(ctx, tx, id, true)
	if err != nil || !same(r, locked) {
		return fail(ErrConflict)
	}
	op := &operation{tx: tx, row: locked, check: check, current: current, until: a.live.UntilMs}
	if _, err = s.revalidate(ctx, op); err != nil {
		return fail(err)
	}
	if err = firstAudit(ctx, tx, locked, contract.RequestGrant, locked.actor, locked.inputHash, locked.requestHash, locked.created); err != nil {
		return fail(err)
	}
	if err = verifyLineage(ctx, tx, locked); err != nil {
		return fail(err)
	}
	return op, nil
}
func (s *Store) revalidate(ctx context.Context, op *operation) (authority, error) {
	a, err := s.authorize(ctx, op.tx, op.check, op.current())
	if err != nil {
		return authority{}, err
	}
	a.live.UntilMs = min(a.live.UntilMs, op.until)
	a.operator.UntilMs = min(a.operator.UntilMs, op.until)
	if op.row.admissionUntil.Valid {
		a.live.UntilMs = min(a.live.UntilMs, op.row.admissionUntil.Int64)
		a.operator.UntilMs = min(a.operator.UntilMs, op.row.admissionUntil.Int64)
	}
	if alive(op.row.Command, op.current()) != nil || op.current().UnixMilli() >= a.live.UntilMs || op.current().UnixMilli() >= op.row.retention || a.live.CheckCount != op.row.checkCount {
		return authority{}, ErrDenied
	}
	return a, nil
}
func (s *Store) finish(ctx context.Context, op *operation, before, after string, eventAt int64, retry bool, fence func(authority, time.Time) error) error {
	action := op.check.Stage
	if retry {
		action += ".retry"
		eventAt = op.current().UnixMilli()
	}
	actor := op.check.Actor
	if actor == "" {
		actor = op.row.actor
	}
	at := eventAt / 1000
	var count int
	err := op.tx.QueryRowContext(ctx, `WITH written AS(INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
 VALUES($1,$2,$3,$4,$5,$6,$7,'allowed') RETURNING *) SELECT count(*) FROM written
 WHERE actor=$1 AND action=$2 AND target=$3 AND request_id=$4 AND observed_at=$5 AND before_hash=$6 AND after_hash=$7 AND outcome='allowed'`, actor, action, op.row.Command.TargetDevice, op.row.requestID, at, before, after).Scan(&count)
	if err != nil || count != 1 {
		return ErrUnavailable
	}
	a, err := s.revalidate(ctx, op)
	if err != nil || fence(a, op.current()) != nil {
		return ErrDenied
	}
	if op.tx.Commit() != nil {
		return ErrUnavailable
	}
	// The external epoch is sampled before acquiring the fresh SQL locks, so
	// an independent rotation cannot be hidden by a held original ACL lock.
	bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
	head, headErr := s.head(bounded)
	expired := bounded.Err()
	cancel()
	if headErr != nil || expired != nil || head != op.row.Command.SecurityEpoch {
		return ErrUnavailable
	}
	// Durable state survives a lost reply. Projection still requires a fresh
	// owner transaction and the original live authorization, never fresh adoption.
	fresh, err := s.load(ctx, op.row.Command.CommandID, op.check.Stage, op.check.Actor, op.check.ResultInputHash, op.current())
	if err != nil {
		return ErrUnavailable
	}
	defer fresh.tx.Rollback()
	fresh.until = min(fresh.until, op.until)
	if !same(op.row, fresh.row) || fresh.row.State != op.row.State {
		return ErrUnavailable
	}
	a, err = s.revalidate(ctx, fresh)
	if err != nil || fence(a, op.current()) != nil || ctx.Err() != nil {
		return ErrUnavailable
	}
	return nil
}
func firstAudit(ctx context.Context, tx *sql.Tx, r stored, stage, actor, before, after string, at int64) error {
	var n int
	err := tx.QueryRowContext(ctx, `SELECT count(*) FROM(SELECT id FROM public.catalog_audit WHERE actor=$1 AND action=$2 AND target=$3 AND request_id=$4
 AND observed_at=$5 AND before_hash=$6 AND after_hash=$7 AND outcome='allowed' FOR SHARE) a`, actor, stage, r.Command.TargetDevice, r.requestID, at/1000, before, after).Scan(&n)
	if err != nil || n != 1 {
		return ErrUnavailable
	}
	return nil
}
