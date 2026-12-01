package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"database/sql"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strconv"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

// Explicit owner prerequisites only. Constructors and startup do not install.
//
//go:embed support_route_diagnostic_admission_schema.sql
var RouteDiagnosticAdmissionSchema string

//go:embed support_route_diagnostic_control.sql
var RouteDiagnosticControlSchema string

type sqlRouteDiagnosticOperator struct {
	store     *enrollment.Store
	head      supportstatusauthority.EpochHead
	roots     map[string]*ecdsa.PublicKey
	retention time.Duration
}

var _ RouteDiagnosticOperatorBackend = (*sqlRouteDiagnosticOperator)(nil)

func (*sqlRouteDiagnosticOperator) String() string     { return "RouteDiagnosticSQLControl([redacted])" }
func (s *sqlRouteDiagnosticOperator) GoString() string { return s.String() }

// NewRouteDiagnosticOperator uses only the existing restricted Control Store.
// POLICY public roots verify the actual active publication. No private signing
// key, owner connection or runtime installation is accepted here.
func NewRouteDiagnosticOperator(store *enrollment.Store, head supportstatusauthority.EpochHead,
	roots map[string]*ecdsa.PublicKey, retention time.Duration) (RouteDiagnosticOperatorBackend, error) {
	if store == nil || store.DB == nil || head == nil || len(roots) == 0 || len(roots) > 16 || retention < 15*time.Minute || retention > 30*24*time.Hour || retention%time.Millisecond != 0 {
		return nil, enrollment.ErrDenied
	}
	owned := make(map[string]*ecdsa.PublicKey, len(roots))
	for id, key := range roots {
		if !configurationObjectID.MatchString(id) || key == nil || key.Curve != elliptic.P256() || key.X == nil || key.Y == nil || !elliptic.P256().IsOnCurve(key.X, key.Y) {
			return nil, enrollment.ErrDenied
		}
		owned[id] = &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).Set(key.X), Y: new(big.Int).Set(key.Y)}
	}
	return &sqlRouteDiagnosticOperator{store: store, head: head, roots: owned, retention: retention}, nil
}
func routeDiagnosticDigest(v string) bool {
	b, e := base64.RawURLEncoding.Strict().DecodeString(v)
	return e == nil && len(b) == 32 && base64.RawURLEncoding.EncodeToString(b) == v
}
func routeDiagnosticInput(v RouteDiagnosticOperatorScope) []byte {
	raw, _ := json.Marshal(contract.Request{SchemaVersion: 1, Action: contract.Action, TargetDevice: v.Device, TTLSeconds: v.TTLSeconds, RouteRef: v.RouteRef})
	canonical, _ := policy.Canonical(raw)
	return canonical
}
func validRouteDiagnosticScope(v RouteDiagnosticOperatorScope) bool {
	r := contract.Request{SchemaVersion: 1, Action: contract.Action, TargetDevice: v.Device, TTLSeconds: v.TTLSeconds, RouteRef: v.RouteRef}
	return r.Validate() == nil && routeDiagnosticDigest(v.Actor) && configurationRequestID.MatchString(v.RequestID) && v.CommandID == routeDiagnosticCommandID(v.Actor, v.RequestID) &&
		routeDiagnosticDigest(v.PayloadHash) && routeDiagnosticDigest(v.BodyHash) && identity.Hash(routeDiagnosticInput(v)) == v.PayloadHash &&
		v.AcceptedAtMs > 0 && v.AcceptedAtMs <= contract.MaxInteger-900000 && v.AcceptedAtMs%1000 == 0 && v.ObservedAtMs >= v.AcceptedAtMs && v.ObservedAtMs <= contract.MaxInteger-900000 &&
		v.ObservedAtMs < v.PrincipalUntilMs && v.PrincipalUntilMs <= v.AcceptedAtMs+180000 && v.SecurityEpoch > 0 && v.SecurityEpoch <= contract.MaxInteger
}
func (s *sqlRouteDiagnosticOperator) Epoch(ctx context.Context) (int64, error) {
	if s == nil || s.head == nil || ctx == nil || ctx.Err() != nil {
		return 0, enrollment.ErrDenied
	}
	bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	e, err := s.head(bounded)
	if err != nil || bounded.Err() != nil || e < 1 || e > contract.MaxInteger {
		return 0, enrollment.ErrUnavailable
	}
	return e, nil
}

type routeDiagnosticCandidate struct {
	raw, encrypted                                                      []byte
	state, requestHash, activationHash                                  string
	bound                                                               supportstatus.ReconnectBinding
	incarnation, offline, generation, received, created, admissionUntil int64
	checkCount                                                          int
}

func (v *routeDiagnosticCandidate) clear()          { clear(v.raw); clear(v.encrypted) }
func (v routeDiagnosticCandidate) String() string   { return "RouteDiagnosticCandidate([redacted])" }
func (v routeDiagnosticCandidate) GoString() string { return v.String() }

func (s *sqlRouteDiagnosticOperator) candidate(ctx context.Context, tx *sql.Tx, scope RouteDiagnosticOperatorScope, at time.Time, fence bool) (routeDiagnosticCandidate, error) {
	var v routeDiagnosticCandidate
	if !validRouteDiagnosticScope(scope) || at.Before(time.UnixMilli(scope.ObservedAtMs)) || at.After(time.UnixMilli(contract.MaxInteger-900000)) {
		return v, enrollment.ErrDenied
	}
	// Reuse the existing exact current/session CONTROL role check; it grants
	// no archive or route authority and issues no additional SQL operation.
	if err := archiveControlRole(ctx, tx); err != nil {
		return v, err
	}
	epoch, err := s.Epoch(ctx)
	if err != nil {
		return v, err
	}
	if epoch != scope.SecurityEpoch {
		return v, enrollment.ErrDenied
	}
	name := "candidate"
	if fence {
		name = "fence"
	}
	// Name is this closed local boolean, never input or an action selector.
	// ObservedAtMs is sampled once after BEGIN. All SQL in this transaction
	// advances that same anchor from transaction_timestamp(), including time
	// spent before a later function is dispatched.
	err = tx.QueryRowContext(ctx, `SELECT command,state,key_thumbprint,binding_hash,security_epoch,revocation_floor,grant_incarnation,authority_until_ms,
 publication,offline_until_ms,activation_hash,activation_generation,activation_at_ms,check_count,request_hash,created_at_ms,admission_until_ms
 FROM public.managed_support_route_control_`+name+`($1,$2,$3,$4,$5,$6,$7,$8,$9)`, scope.Actor, scope.RequestID, scope.Device, routeDiagnosticInput(scope), scope.BodyHash, scope.AcceptedAtMs, scope.PrincipalUntilMs, scope.SecurityEpoch, scope.ObservedAtMs).
		Scan(&v.raw, &v.state, &v.bound.KeyThumbprint, &v.bound.AuthorizationBinding, &v.bound.SecurityEpoch, &v.bound.RevocationFloor, &v.incarnation, &v.bound.UntilMs,
			&v.encrypted, &v.offline, &v.activationHash, &v.generation, &v.received, &v.checkCount, &v.requestHash, &v.created, &v.admissionUntil)
	if err != nil {
		v.clear()
		return routeDiagnosticCandidate{}, supportStatusAdmissionError(err)
	}
	v.bound.TargetDevice = scope.Device
	return v, nil
}
func (s *sqlRouteDiagnosticOperator) active(v routeDiagnosticCandidate, scope RouteDiagnosticOperatorScope, command contract.Command, now time.Time) (contract.LiveBinding, error) {
	if len(v.encrypted) < 29 || len(v.encrypted) > policy.MaxBundle+64 || v.offline < 1 || v.offline > contract.MaxInteger || v.generation < 1 || v.generation > contract.MaxInteger || v.received < 1 || v.received > now.UnixMilli() {
		return contract.LiveBinding{}, enrollment.ErrDenied
	}
	envelope, err := s.store.Open(v.encrypted, "publication/v1/"+scope.Device+"/"+strconv.FormatInt(scope.RouteRef.PolicyRevision, 10))
	defer clear(envelope)
	if err != nil || identity.Hash(envelope) != v.activationHash {
		return contract.LiveBinding{}, enrollment.ErrDenied
	}
	p, err := policy.VerifyBound(string(envelope), s.roots, scope.Device, v.bound.KeyThumbprint, now)
	if err != nil || p.Operation != "configure" || p.Revision != scope.RouteRef.PolicyRevision || p.ContentHash != scope.RouteRef.ContentHash || p.OfflineUntilMs/1000 != v.offline/1000 || v.received < p.NotBeforeMs {
		return contract.LiveBinding{}, enrollment.ErrDenied
	}
	live, err := supportdiagnostic.VerifyActiveRouteForPermit(string(envelope), s.roots, supportdiagnostic.ActivePolicy{DeviceID: scope.Device, KeyThumbprint: v.bound.KeyThumbprint, Revision: p.Revision, ContentHash: p.ContentHash}, command, v.bound, now)
	if err != nil || len(v.raw) > 0 && (v.checkCount != live.CheckCount || v.admissionUntil <= now.UnixMilli()) {
		return contract.LiveBinding{}, enrollment.ErrDenied
	}
	if v.admissionUntil > 0 {
		live.UntilMs = min(live.UntilMs, v.admissionUntil)
	}
	return live, nil
}
func candidateCommand(v routeDiagnosticCandidate, scope RouteDiagnosticOperatorScope, now time.Time) (contract.Command, error) {
	if len(v.raw) > 0 {
		c, err := contract.DecodeCommand(v.raw)
		canonical, _ := policy.Canonical(v.raw)
		hash, he := contract.CommandHash(c)
		if err != nil || he != nil || hash != v.requestHash || !bytes.Equal(v.raw, canonical) || c.CommandID != scope.CommandID || contract.ValidateCommandForRequest(c, contract.Request{SchemaVersion: 1, Action: contract.Action, TargetDevice: scope.Device, TTLSeconds: scope.TTLSeconds, RouteRef: scope.RouteRef}) != nil {
			return contract.Command{}, enrollment.ErrDenied
		}
		return c, nil
	}
	c := contract.Command{SchemaVersion: 1, Action: contract.Action, CommandID: scope.CommandID, TargetDevice: scope.Device, KeyThumbprint: v.bound.KeyThumbprint, AuthorizationBinding: v.bound.AuthorizationBinding,
		SecurityEpoch: v.bound.SecurityEpoch, RevocationFloor: v.bound.RevocationFloor, RequestedAtMs: now.UnixMilli(), ExpiresAtMs: now.UnixMilli() + int64(scope.TTLSeconds)*1000, RouteRef: scope.RouteRef}
	return c, c.Validate()
}
func (s *sqlRouteDiagnosticOperator) Request(ctx context.Context, tx *sql.Tx, scope RouteDiagnosticOperatorScope, sealed []byte) (RouteDiagnosticOperatorView, error) {
	zero := RouteDiagnosticOperatorView{}
	started := time.Now()
	current := func() time.Time { return time.UnixMilli(scope.ObservedAtMs).Add(time.Since(started)) }
	if s == nil || !validRouteDiagnosticScope(scope) || len(sealed) < 29 || len(sealed) > maxSealedStatusAdmission {
		return zero, enrollment.ErrDenied
	}
	if err := archiveControlRole(ctx, tx); err != nil {
		return zero, err
	}
	sealed = bytes.Clone(sealed)
	defer clear(sealed)
	raw, err := s.store.Open(sealed, routeDiagnosticAdmissionAAD(scope.CommandID))
	defer clear(raw)
	if err != nil || len(raw) == 0 || len(raw) > maxSealedStatusAdmission-28 {
		return zero, enrollment.ErrDenied
	}
	var original invitation.Receipt
	var envelope invitation.Envelope
	if identity.DecodeConfiguration(raw, &original) != nil {
		return zero, enrollment.ErrDenied
	}
	defer clear(original.Body)
	if original.AcceptedAt != scope.AcceptedAtMs/1000 || len(original.Body) > maxSupportStatusOperatorBody || identity.Hash(original.Body) != scope.BodyHash || identity.DecodeConfiguration(original.Body, &envelope) != nil ||
		envelope.Version != 1 || envelope.Action != contract.RequestGrant || envelope.RequestID != scope.RequestID || identity.Hash(envelope.Payload) != scope.PayloadHash || !bytes.Equal(envelope.Payload, routeDiagnosticInput(scope)) {
		return zero, enrollment.ErrDenied
	}
	canonical, err := policy.Canonical(original.Body)
	if err != nil || !bytes.Equal(canonical, original.Body) {
		return zero, enrollment.ErrDenied
	}
	// Scope comes only from the verified Control boundary. CONFIG must later
	// reopen and independently verify the retained original before any signing.
	v, err := s.candidate(ctx, tx, scope, current(), false)
	if err != nil {
		return zero, err
	}
	defer v.clear()
	command, err := candidateCommand(v, scope, current())
	if err != nil {
		return zero, enrollment.ErrDenied
	}
	live, err := s.active(v, scope, command, current())
	if err != nil {
		return zero, err
	}
	var persisted []byte
	var state string
	var until int64
	err = tx.QueryRowContext(ctx, `SELECT command,state,response_until_ms FROM public.managed_support_route_control_admit($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
		scope.Actor, scope.RequestID, scope.Device, routeDiagnosticInput(scope), scope.BodyHash, scope.AcceptedAtMs, scope.PrincipalUntilMs, scope.SecurityEpoch, scope.ObservedAtMs, sealed, v.activationHash, live.CheckCount, live.UntilMs, s.retention.Milliseconds(), current().UnixMilli()).Scan(&persisted, &state, &until)
	if err != nil {
		return zero, supportStatusAdmissionError(err)
	}
	defer clear(persisted)
	first, err := contract.DecodeCommand(persisted)
	expected, _ := policy.Canonical(persisted)
	if err != nil || !bytes.Equal(expected, persisted) || first.CommandID != scope.CommandID || first.RouteRef != scope.RouteRef || first.ExpiresAtMs-first.RequestedAtMs != int64(scope.TTLSeconds)*1000 || len(v.raw) > 0 && !bytes.Equal(v.raw, persisted) {
		return zero, enrollment.ErrDenied
	}
	if _, err = s.active(v, scope, first, current()); err != nil {
		return zero, err
	}
	view := RouteDiagnosticOperatorView{SchemaVersion: 1, Action: contract.Action, TargetDevice: first.TargetDevice, CommandID: first.CommandID, State: state, RequestedAtMs: first.RequestedAtMs, ExpiresAtMs: first.ExpiresAtMs, untilMs: min(until, live.UntilMs)}
	if !view.valid(scope, current().UnixMilli()) {
		return zero, enrollment.ErrDenied
	}
	return view, nil
}
func (s *sqlRouteDiagnosticOperator) Revalidate(ctx context.Context, tx *sql.Tx, scope RouteDiagnosticOperatorScope, now time.Time) error {
	started := time.Now()
	current := func() time.Time { return now.Add(time.Since(started)) }
	if s == nil {
		return enrollment.ErrDenied
	}
	v, err := s.candidate(ctx, tx, scope, current(), true)
	if err != nil {
		return err
	}
	defer v.clear()
	command, err := candidateCommand(v, scope, current())
	if err != nil || len(v.raw) == 0 {
		return enrollment.ErrDenied
	}
	live, err := s.active(v, scope, command, current())
	if err != nil {
		return err
	}
	if current().UnixMilli() >= live.UntilMs || ctx.Err() != nil {
		return enrollment.ErrDenied
	}
	return nil
}
