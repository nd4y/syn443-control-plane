// Package enrollment is the durable identity/provisioning pilot. It does not grant admin sessions.
package enrollment

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportchat"
)

//go:embed schema.sql
var identitySchema string

//go:embed roles.sql
var identityRoles string

//go:embed overlay_schema.sql
var overlaySchema string

//go:embed overlay_roles.sql
var overlayRoles string

//go:embed broker_schema.sql
var brokerSchema string

//go:embed broker_roles.sql
var brokerRoles string

//go:embed broker_resource_schema.sql
var brokerResourceSchema string

//go:embed broker_resource_roles.sql
var brokerResourceRoles string

//go:embed capability_schema.sql
var capabilitySchema string

//go:embed capability_roles.sql
var capabilityRoles string

var Schema = identitySchema + "\n" + supportchat.Schema + "\n" + overlaySchema + "\n" + brokerSchema + "\n" + brokerResourceSchema + "\n" + capabilitySchema
var Roles = identityRoles + "\n" + supportchat.Roles + "\n" + overlayRoles + "\n" + brokerRoles + "\n" + brokerResourceRoles + "\n" + capabilityRoles
var ErrDenied = errors.New("access_denied")

// Identity admission may complete before an initial desired configuration is
// assigned. It remains an authorization denial for ordinary policy issuance.
var ErrConfigurationUnassigned = fmt.Errorf("configuration_unassigned: %w", ErrDenied)
var ErrConflict = errors.New("idempotency_conflict")
var ErrCapabilitiesUpdate = fmt.Errorf("capabilities_update_required: %w", ErrConflict)
var ErrReplay = errors.New("proof_replayed")
var ErrReuse = errors.New("session_reuse")
var ErrPending = errors.New("provisioning_pending")
var ErrReauth = errors.New("reauthentication_required")
var ErrUnavailable = errors.New("temporarily_unavailable")

type NonceRequired struct{ Value string }

func (e NonceRequired) Error() string { return "use_dpop_nonce" }

var idPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]{24,128}$`)

type Request struct {
	RequestID    string       `json:"requestId"`
	Key          identity.JWK `json:"key"`
	Capabilities []string     `json:"capabilities"`
}
type Receipt struct {
	Kind         string `json:"kind,omitempty"`
	InvitationID string `json:"invitationId,omitempty"`
	Token        string `json:"token"`
	Proof        string `json:"proof"`
	URI          string `json:"uri"`
	AcceptedAt   int64  `json:"acceptedAt"`
}
type Session struct {
	DeviceID       string `json:"deviceId"`
	AccessToken    string `json:"accessToken"`
	RefreshToken   string `json:"refreshToken"`
	AccessUntilMs  int64  `json:"accessUntilMs"`
	RefreshUntilMs int64  `json:"refreshUntilMs"`
	Generation     int64  `json:"generation"`
	Nonce          string `json:"nonce"`
}
type ReservationCounter func(context.Context, *sql.Tx, string, time.Time) (int, error)

type Store struct {
	PreviousDevice *PreviousDevice
	// Opt in only with the independently configured durable broker. Absent or
	// foreign grants retain the ordinary denial; this never authorizes delivery.
	OverlayBrokerPending bool
	Reservations         ReservationCounter
	DB                   *sql.DB
	box                  cipher.AEAD
	measurementKey       []byte
	telemetryOnly        bool
}

func NewStore(db *sql.DB, key []byte) (*Store, error) {
	if len(key) != 32 {
		return nil, identity.ErrInvalid
	}
	b, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	box, e := cipher.NewGCM(b)
	if e != nil {
		return nil, e
	}
	measurementKey, e := hkdf.Key(sha256.New, key, nil, "syn443/decision-observation-scope/v1", 32)
	if e != nil {
		return nil, e
	}
	return &Store{DB: db, box: box, measurementKey: measurementKey}, nil
}
func (s *Store) Now(ctx context.Context, wall time.Time) (time.Time, error) {
	var n int64
	query := `UPDATE identity_clock SET second=GREATEST(second,$1) WHERE id=true RETURNING second`
	if s.telemetryOnly {
		query = `UPDATE identity_telemetry_clock SET second=GREATEST(second,$1,(SELECT second FROM identity_clock WHERE id)) WHERE id RETURNING second`
	}
	e := s.DB.QueryRowContext(ctx, query, wall.Unix()).Scan(&n)
	return time.Unix(n, 0).UTC(), e
}
func random() string {
	var b [32]byte
	if _, e := rand.Read(b[:]); e != nil {
		panic("entropy unavailable")
	}
	return base64.RawURLEncoding.EncodeToString(b[:])
}
func Owner(issuer, subject string) string { return identity.Hash([]byte(issuer + "\x00" + subject)) }
func (s *Store) Seal(raw []byte, aad string) []byte {
	nonce := make([]byte, s.box.NonceSize())
	if _, e := rand.Read(nonce); e != nil {
		panic("entropy unavailable")
	}
	return s.box.Seal(nonce, nonce, raw, []byte(aad))
}
func (s *Store) Open(raw []byte, aad string) ([]byte, error) {
	if len(raw) < s.box.NonceSize()+s.box.Overhead() {
		return nil, ErrUnavailable
	}
	return s.box.Open(nil, raw[:s.box.NonceSize()], raw[s.box.NonceSize():], []byte(aad))
}

type account struct {
	Owner string
	Limit int
	Until int64
	Grant string
}

func lockAccount(ctx context.Context, tx *sql.Tx, owner string, now int64) (account, error) {
	var a account
	var enabled bool
	a.Owner = owner
	e := tx.QueryRowContext(ctx, `SELECT enabled,device_limit,valid_until,grant_hash FROM identity_accounts WHERE owner=$1 FOR UPDATE`, owner).Scan(&enabled, &a.Limit, &a.Until, &a.Grant)
	if errors.Is(e, sql.ErrNoRows) || e == nil && (!enabled || a.Until <= now) {
		return a, ErrDenied
	}
	return a, e
}
func replay(ctx context.Context, tx *sql.Tx, p identity.Proof, now int64) error {
	// Bounded by API admission; expiry is longer than the accepted proof age.
	_, e := tx.ExecContext(ctx, `DELETE FROM identity_replays WHERE expires<$1`, now)
	if e != nil {
		return e
	}
	return insertReplay(ctx, tx, p, now)
}

func insertReplay(ctx context.Context, tx *sql.Tx, p identity.Proof, now int64) error {
	r, e := tx.ExecContext(ctx, `INSERT INTO identity_replays(jkt,jti,expires) VALUES($1,$2,$3) ON CONFLICT DO NOTHING`, p.Thumbprint, p.Claims.Jti, now+180)
	if e != nil {
		return e
	}
	n, e := r.RowsAffected()
	if e != nil {
		return e
	}
	if n != 1 {
		return ErrReplay
	}
	return nil
}
func (s *Store) cached(ctx context.Context, tx *sql.Tx, owner, jkt, kind, id, hash string, now int64) (Session, bool, error) {
	var result Session
	var stored string
	var raw []byte
	var expires, recorded, current int64
	var active bool
	e := tx.QueryRowContext(ctx, `SELECT r.body_hash,r.response,r.expires,r.generation,s.generation,s.active AND d.active FROM identity_requests r JOIN identity_sessions s ON s.id=r.session JOIN identity_devices d ON d.id=s.device WHERE r.owner=$1 AND r.jkt=$2 AND r.kind=$3 AND r.request_id=$4`, owner, jkt, kind, id).Scan(&stored, &raw, &expires, &recorded, &current, &active)
	if errors.Is(e, sql.ErrNoRows) {
		return result, false, nil
	}
	if e != nil {
		return result, false, e
	}
	if hash != stored || now >= expires || recorded != current || !active {
		return result, true, ErrConflict
	}
	raw, e = s.Open(raw, "reply/v1/"+owner+"/"+jkt+"/"+kind+"/"+id)
	if e != nil || identity.Decode(raw, &result, true) != nil {
		return result, true, ErrUnavailable
	}
	return result, true, nil
}
func (s *Store) cache(ctx context.Context, tx *sql.Tx, owner, jkt, kind, id, hash, session string, value Session, now int64) error {
	if _, e := tx.ExecContext(ctx, `DELETE FROM identity_requests WHERE expires<$1`, now); e != nil {
		return e
	}
	raw, _ := json.Marshal(value)
	encrypted := s.Seal(raw, "reply/v1/"+owner+"/"+jkt+"/"+kind+"/"+id)
	expires := now + 180
	if old := s.PreviousDevice; old.overlaps(owner, value.DeviceID, jkt) {
		expires = min(expires, old.Until, value.AccessUntilMs/1000)
	}
	_, e := tx.ExecContext(ctx, `INSERT INTO identity_requests(owner,jkt,kind,request_id,body_hash,response,session,generation,expires) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, owner, jkt, kind, id, hash, encrypted, session, value.Generation, expires)
	return e
}
func (s *Store) Register(ctx context.Context, principal identity.Principal, proof identity.Proof, raw []byte, receipt Receipt, now time.Time) (Session, error) {
	started := time.Now()
	var result Session
	var req Request
	if identity.Decode(raw, &req, true) != nil || !idPattern.MatchString(req.RequestID) {
		return result, identity.ErrInvalid
	}
	declared, canonical, e := canonicalCapabilities(req.Capabilities)
	if e != nil {
		return result, e
	}
	thumb, e := req.Key.Thumbprint()
	if e != nil || thumb != principal.Thumbprint || thumb != proof.Thumbprint || proof.Claims.RequestHash != identity.Hash(raw) {
		return result, ErrDenied
	}
	n := now.Unix()
	owner, e := s.PreviousDevice.loginOwner(principal, n)
	if e != nil {
		return result, e
	}
	receiptHash := identity.Hash(raw)
	if old := s.PreviousDevice; old.replacement() && old.reservedLogin(principal) {
		// A repeated body must not replay the former login's session.
		receiptHash = identity.Hash([]byte("enroll/login/v1\x00" + Owner(principal.Issuer, principal.Subject) + "\x00" + receiptHash))
	}
	tx, e := s.DB.BeginTx(ctx, nil)
	if e != nil {
		return result, e
	}
	defer tx.Rollback()
	a, e := lockAccount(ctx, tx, owner, n)
	if e != nil {
		return result, e
	}
	if e = s.lockPreviousEnrollment(ctx, tx, &a, principal, now.Add(time.Since(started)).Unix()); e != nil {
		return result, e
	}
	if s.PreviousDevice.reservedLogin(principal) && now.Add(time.Since(started)).Unix() >= min(a.Until, principal.Expires) {
		return result, ErrDenied
	}
	e = challenge(ctx, tx, owner, thumb, proof.Claims.Nonce, n)
	if e != nil {
		var nonce NonceRequired
		if errors.As(e, &nonce) {
			if err := tx.Commit(); err != nil {
				return result, err
			}
		}
		return result, e
	}

	if e = replay(ctx, tx, proof, n); e != nil {
		return result, e
	}
	result, found, e := s.cached(ctx, tx, owner, thumb, "enroll", req.RequestID, receiptHash, n)
	if e != nil {
		return result, e
	}
	if found {
		return s.finishSession(tx, a, thumb, result, now, started, principal.Expires)
	}
	var device, actualOwner string
	var active, approved bool
	var original []byte
	e = tx.QueryRowContext(ctx, `SELECT id,owner,active,approved,request_body FROM identity_devices WHERE jkt=$1 FOR UPDATE`, thumb).Scan(&device, &actualOwner, &active, &approved, &original)
	if old := s.PreviousDevice; old.overlaps(owner, device, thumb) && (e != nil || !approved || !old.permitsBinding(owner, device, thumb, n)) {
		return result, ErrDenied
	}
	// An expanded declaration can only resume an independently approved
	// device. It must never create a new row or overwrite a pending receipt.
	if (errors.Is(e, sql.ErrNoRows) || e == nil && !approved) && len(declared) > identity.MaxDeviceCapabilities {
		return result, identity.ErrInvalid
	}
	if errors.Is(e, sql.ErrNoRows) {
		var count int
		if e = tx.QueryRowContext(ctx, `SELECT count(*) FROM identity_devices WHERE owner=$1 AND active`, owner).Scan(&count); e != nil {
			return result, e
		}
		if s.Reservations != nil {
			pending, err := s.Reservations(ctx, tx, owner, now)
			if err != nil {
				return result, err
			}
			count += pending
		}
		if count >= a.Limit {
			return result, ErrDenied
		}
		device = random()
		data, _ := json.Marshal(receipt)
		encrypted := s.Seal(data, "receipt/v1/"+device)
		_, e = tx.ExecContext(ctx, `INSERT INTO identity_devices(id,owner,jkt,request_body,receipt) VALUES($1,$2,$3,$4,$5)`, device, owner, thumb, raw, encrypted)
	} else if e == nil {
		if actualOwner != owner || !active {
			return result, ErrDenied
		}
		// A new authenticated session does not replace independently approved
		// enrollment evidence. Capabilities need their own approval/migration;
		// an API-writeable receipt is never an upgrade authority.
		if approved {
			var prior Request
			if identity.Decode(original, &prior, true) != nil {
				return result, ErrDenied
			}
			available, err := EffectiveCapabilities(ctx, tx, device, prior.Capabilities)
			if err != nil {
				return result, err
			}
			if !slices.Equal(available.Capabilities, declared) {
				matched, err := matchesLegacyCapabilityEnrollment(ctx, tx, device, available, declared, canonical)
				if err != nil {
					return result, err
				}
				if !matched {
					return result, ErrCapabilitiesUpdate
				}
			}
			_, e = tx.ExecContext(ctx, `UPDATE identity_devices SET retry_after=0 WHERE id=$1`, device)
		} else {
			data, _ := json.Marshal(receipt)
			_, e = tx.ExecContext(ctx, `UPDATE identity_devices SET request_body=$2,receipt=$3,retry_after=0 WHERE id=$1`, device, raw, s.Seal(data, "receipt/v1/"+device))
		}
	}
	if e != nil {
		return result, e
	}
	_, e = tx.ExecContext(ctx, `UPDATE identity_sessions SET active=false WHERE device=$1`, device)
	if e != nil {
		return result, e
	}
	sid, value, e := s.mintSession(ctx, tx, device, a.Until, n)
	if e != nil {
		return result, e
	}
	if e = s.cache(ctx, tx, owner, thumb, "enroll", req.RequestID, receiptHash, sid, value, n); e != nil {
		return result, e
	}
	return s.finishSession(tx, a, thumb, value, now, started, principal.Expires)
}

func (s *Store) mintSession(ctx context.Context, tx *sql.Tx, device string, accountUntil, now int64) (string, Session, error) {
	sid := random()
	until := min(now+86400, accountUntil)
	value := Session{device, random(), random(), min(now+600, accountUntil) * 1000, until * 1000, 0, random()}
	_, e := tx.ExecContext(ctx, `INSERT INTO identity_sessions(id,device,access_hash,refresh_hash,access_until,refresh_until,generation,nonce) VALUES($1,$2,$3,$4,$5,$6,0,$7)`, sid, device, identity.Hash([]byte(value.AccessToken)), identity.Hash([]byte(value.RefreshToken)), value.AccessUntilMs/1000, until, value.Nonce)
	if e != nil {
		return "", Session{}, e
	}
	_, e = tx.ExecContext(ctx, `INSERT INTO identity_refresh_history(hash,session,expires) VALUES($1,$2,$3)`, identity.Hash([]byte(value.RefreshToken)), sid, until)
	if e != nil {
		return "", Session{}, e
	}
	return sid, value, nil
}

// InvitedSession joins the normal session/replay cache after invitation approval.
// The caller holds account then invitation; this function locks the exact device.
// It never enrolls, revives or approves a device and must share the transaction
// with the invitation's immutable final-session receipt.
func (s *Store) InvitedSession(ctx context.Context, tx *sql.Tx, owner, jkt, device, id, hash string, now time.Time) (Session, string, error) {
	if s.PreviousDevice.overlaps(owner, device, jkt) {
		return Session{}, "", ErrDenied
	}
	if !idPattern.MatchString(owner) || !idPattern.MatchString(jkt) || !idPattern.MatchString(device) || !idPattern.MatchString(id) || !idPattern.MatchString(hash) {
		return Session{}, "", ErrDenied
	}
	a, e := lockAccount(ctx, tx, owner, now.Unix())
	if e != nil {
		return Session{}, "", e
	}
	// Invitations cannot recreate an enduring binding even if its pin was
	// left out of the service configuration.
	if a.Until == PermanentDeviceUntil {
		return Session{}, "", ErrDenied
	}
	var actualOwner, actualKey string
	var active, approved bool
	var offline int64
	if e = tx.QueryRowContext(ctx, `SELECT owner,jkt,active,approved,offline_until FROM identity_devices WHERE id=$1 FOR UPDATE`, device).Scan(&actualOwner, &actualKey, &active, &approved, &offline); e != nil {
		return Session{}, "", e
	}
	if actualOwner != owner || actualKey != jkt || !active || !approved || offline <= now.Unix() {
		return Session{}, "", ErrDenied
	}
	value, found, e := s.cached(ctx, tx, owner, jkt, "invite", id, hash, now.Unix())
	if e != nil {
		return Session{}, "", e
	}
	if found {
		var sid string
		e = tx.QueryRowContext(ctx, `SELECT session FROM identity_requests WHERE owner=$1 AND jkt=$2 AND kind='invite' AND request_id=$3`, owner, jkt, id).Scan(&sid)
		return value, sid, e
	}
	var count int
	if e = tx.QueryRowContext(ctx, `SELECT count(*) FROM identity_sessions WHERE device=$1 AND active`, device).Scan(&count); e != nil {
		return Session{}, "", e
	}
	if count != 0 {
		return Session{}, "", ErrConflict
	}
	sid, value, e := s.mintSession(ctx, tx, device, a.Until, now.Unix())
	if e != nil {
		return Session{}, "", e
	}
	if e = s.cache(ctx, tx, owner, jkt, "invite", id, hash, sid, value, now.Unix()); e != nil {
		return Session{}, "", e
	}
	return value, sid, nil
}

type Binding struct {
	Owner, Device, Session, Jkt, Nonce    string
	AccessUntil, RefreshUntil, Generation int64
	Active                                bool
}

func (s *Store) Lookup(ctx context.Context, token string, refresh bool) (Binding, error) {
	var b Binding
	hash := identity.Hash([]byte(token))
	if len(token) < 24 || len(token) > 128 {
		return b, ErrDenied
	}
	query := `SELECT d.owner,d.id,s.id,d.jkt,s.nonce,s.access_until,s.refresh_until,s.generation,s.active AND d.active FROM identity_sessions s JOIN identity_devices d ON d.id=s.device WHERE s.access_hash=$1`
	if refresh {
		query = `SELECT d.owner,d.id,s.id,d.jkt,s.nonce,s.access_until,s.refresh_until,s.generation,s.active AND d.active FROM identity_refresh_history h JOIN identity_sessions s ON s.id=h.session JOIN identity_devices d ON d.id=s.device WHERE h.hash=$1`
	}
	e := s.DB.QueryRowContext(ctx, query, hash).Scan(&b.Owner, &b.Device, &b.Session, &b.Jkt, &b.Nonce, &b.AccessUntil, &b.RefreshUntil, &b.Generation, &b.Active)
	if errors.Is(e, sql.ErrNoRows) {
		e = ErrDenied
	}
	return b, e
}

// Access, refresh and revocation linearize under the same account/device/session locks.
func (s *Store) lockSession(ctx context.Context, tx *sql.Tx, b Binding, proof identity.Proof, now int64, refresh bool) (account, Binding, error) {
	a, e := lockAccount(ctx, tx, b.Owner, now)
	if e != nil {
		return a, b, e
	}
	var active bool
	var owner, jkt string
	query := `SELECT owner,jkt,active FROM identity_devices WHERE id=$1 FOR UPDATE`
	old := s.PreviousDevice
	// The separate telemetry role only consumes existing access tokens and
	// cannot load the device issuer configuration or rotate a session.
	if (!s.telemetryOnly || refresh) && !old.matchesDeviceTerm(a) {
		return a, b, ErrDenied
	}
	if old.overlaps(b.Owner, b.Device, b.Jkt) {
		if !old.permitsBinding(b.Owner, b.Device, b.Jkt, now) {
			return a, b, ErrDenied
		}
		if e = old.checkReplacementAccess(ctx, tx, a); e != nil {
			return a, b, e
		}
		a.Until = min(a.Until, old.Until)
		query = `SELECT owner,jkt,active AND approved FROM identity_devices WHERE id=$1 FOR UPDATE`
	}
	e = tx.QueryRowContext(ctx, query, b.Device).Scan(&owner, &jkt, &active)
	if e != nil {
		return a, b, e
	}
	if !active || owner != b.Owner || jkt != proof.Thumbprint {
		return a, b, ErrDenied
	}
	e = tx.QueryRowContext(ctx, `SELECT nonce,access_until,refresh_until,generation,active,device FROM identity_sessions WHERE id=$1 FOR UPDATE`, b.Session).Scan(&b.Nonce, &b.AccessUntil, &b.RefreshUntil, &b.Generation, &b.Active, &owner)
	if e != nil {
		return a, b, e
	}
	if old != nil && b.Device == old.DeviceID {
		b.RefreshUntil = min(b.RefreshUntil, a.Until)
		b.AccessUntil = min(b.AccessUntil, b.RefreshUntil)
	}
	if owner != b.Device || b.Jkt != jkt || !b.Active || b.RefreshUntil <= now || !refresh && b.AccessUntil <= now {
		return a, b, ErrDenied
	}
	if proof.Claims.Nonce != b.Nonce {
		return a, b, NonceRequired{b.Nonce}
	}
	if s.telemetryOnly {
		// Enrollment and session refresh own replay expiry. The ingest role
		// can consume a unique proof but cannot erase one from either process.
		return a, b, insertReplay(ctx, tx, proof, now)
	}
	return a, b, replay(ctx, tx, proof, now)
}
func (s *Store) Refresh(ctx context.Context, b Binding, token, id, bodyHash string, proof identity.Proof, now time.Time) (Session, error) {
	started := time.Now()
	var result Session
	if !idPattern.MatchString(id) {
		return result, identity.ErrInvalid
	}
	tx, e := s.DB.BeginTx(ctx, nil)
	if e != nil {
		return result, e
	}
	defer tx.Rollback()
	a, current, e := s.lockSession(ctx, tx, b, proof, now.Unix(), true)
	if e != nil {
		return result, e
	}
	// A fresh DPoP proof can legitimately use a new nonce and jti on retry.
	// The input rotation, session and signed body must still be identical.
	// Keep only a domain-separated digest in the existing receipt column.
	presentedHash := identity.Hash([]byte(token))
	receiptHash := identity.Hash([]byte("refresh/v2\x00" + b.Session + "\x00" + presentedHash + "\x00" + bodyHash))
	result, found, e := s.cached(ctx, tx, b.Owner, b.Jkt, "refresh", id, receiptHash, now.Unix())
	if e != nil {
		return result, e
	}
	if found {
		return s.finishSession(tx, a, b.Jkt, result, now, started, current.RefreshUntil)
	}
	var currentHash string
	if e = tx.QueryRowContext(ctx, `SELECT refresh_hash FROM identity_sessions WHERE id=$1`, b.Session).Scan(&currentHash); e != nil {
		return result, e
	}
	if currentHash != presentedHash {
		_, e = tx.ExecContext(ctx, `UPDATE identity_sessions SET active=false WHERE id=$1`, b.Session)
		if e != nil {
			return result, e
		}
		if e = tx.Commit(); e != nil {
			return result, e
		}
		return result, ErrReuse
	}
	result = Session{b.Device, random(), random(), min(now.Unix()+600, a.Until, current.RefreshUntil) * 1000, current.RefreshUntil * 1000, current.Generation + 1, random()}
	_, e = tx.ExecContext(ctx, `UPDATE identity_sessions SET access_hash=$2,refresh_hash=$3,access_until=$4,generation=$5,nonce=$6,refresh_until=$7 WHERE id=$1`, b.Session, identity.Hash([]byte(result.AccessToken)), identity.Hash([]byte(result.RefreshToken)), result.AccessUntilMs/1000, result.Generation, result.Nonce, current.RefreshUntil)
	if e != nil {
		return result, e
	}
	_, e = tx.ExecContext(ctx, `INSERT INTO identity_refresh_history(hash,session,expires) VALUES($1,$2,$3)`, identity.Hash([]byte(result.RefreshToken)), b.Session, current.RefreshUntil)
	if e != nil {
		return result, e
	}
	if e = s.cache(ctx, tx, b.Owner, b.Jkt, "refresh", id, receiptHash, b.Session, result, now.Unix()); e != nil {
		return result, e
	}
	return s.finishSession(tx, a, b.Jkt, result, now, started, current.RefreshUntil)
}
func (s *Store) Publication(ctx context.Context, b Binding, token string, proof identity.Proof, now time.Time) (string, error) {
	value, err := s.publication(ctx, b, token, proof, now, publicationRequest{})
	return value.bundle, err
}

type publicationRequest struct{ measurement, diagnostic, subscriptionExpiry bool }

type policyPublication struct {
	bundle, witness, diagnostic, subscriptionExpiry string
	subscriptionAuthUntil                           int64
}

func subscriptionExpiryAAD(device string, revision int64, bundle string) string {
	return "publication-subscription-expiry/v1/" + device + "/" + formatInt(revision) + "/" + identity.Hash([]byte(bundle))
}

func (policyPublication) String() string   { return "PolicyPublication([redacted])" }
func (policyPublication) GoString() string { return "PolicyPublication([redacted])" }

func (s *Store) publication(ctx context.Context, b Binding, token string, proof identity.Proof, now time.Time, want publicationRequest) (policyPublication, error) {
	started := time.Now()
	tx, e := s.DB.BeginTx(ctx, nil)
	if e != nil {
		return policyPublication{}, e
	}
	defer tx.Rollback()
	account, session, e := s.lockSession(ctx, tx, b, proof, now.Unix(), false)
	if e != nil {
		return policyPublication{}, e
	}
	var hash string
	if e = tx.QueryRowContext(ctx, `SELECT access_hash FROM identity_sessions WHERE id=$1`, b.Session).Scan(&hash); e != nil {
		return policyPublication{}, e
	}
	if hash != identity.Hash([]byte(token)) {
		return policyPublication{}, ErrDenied
	}
	var raw, sealedScope, sealedExpiry []byte
	var revision int64
	var problem string
	e = tx.QueryRowContext(ctx, `SELECT publication,revision,publication_error,
		CASE WHEN $2::boolean THEN publication_measurement_scope END,
		CASE WHEN $3::boolean AND approved AND publication_error='' AND publication_grant_hash=$4
			AND publication_source_policy_revision=revision AND publication_source_revision>0
			THEN publication_subscription_expiry END
		FROM identity_devices WHERE id=$1`, b.Device, want.measurement, want.subscriptionExpiry, account.Grant).
		Scan(&raw, &revision, &problem, &sealedScope, &sealedExpiry)
	if e != nil {
		return policyPublication{}, e
	}
	var permit string
	deliveryUntil := min(account.Until, session.AccessUntil, session.RefreshUntil)
	if want.diagnostic && len(raw) > 0 {
		at := now.Add(time.Since(started))
		if at.Unix() < deliveryUntil {
			permit, e = optionalDeviceDiagnosticPermit(ctx, tx, session.Device, session.Jkt, account.Grant, at)
			if e != nil {
				return policyPublication{}, e
			}
		}
	}
	if e = tx.Commit(); e != nil {
		return policyPublication{}, e
	}
	if now.Add(time.Since(started)).Unix() >= deliveryUntil {
		permit = ""
	}
	if raw == nil {
		if problem == "reauthentication_required" {
			return policyPublication{}, ErrReauth
		}
		return policyPublication{}, ErrPending
	}
	raw, e = s.Open(raw, "publication/v1/"+b.Device+"/"+formatInt(revision))
	if e != nil {
		return policyPublication{}, ErrUnavailable
	}
	bundle := string(raw)
	var witness string
	if len(sealedScope) != 0 {
		if opened, err := s.Open(sealedScope, measurementAAD(b.Device, revision, bundle)); err == nil {
			witness = string(opened)
		}
	}
	var expiry string
	if len(sealedExpiry) != 0 && now.Add(time.Since(started)).Unix() < deliveryUntil {
		if opened, err := s.Open(sealedExpiry, subscriptionExpiryAAD(b.Device, revision, bundle)); err == nil {
			expiry = string(opened)
		}
	}
	return policyPublication{
		bundle: bundle, witness: witness, diagnostic: permit,
		subscriptionExpiry: expiry, subscriptionAuthUntil: deliveryUntil,
	}, nil
}
func (s *Store) Revoke(ctx context.Context, b Binding, token, id, bodyHash string, proof identity.Proof, now time.Time) error {
	if !idPattern.MatchString(id) {
		return identity.ErrInvalid
	}
	tx, e := s.DB.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	// Serialize duplicates with the original request. Only a matching, fresh key proof can read the receipt.
	var owner string
	if e = tx.QueryRowContext(ctx, `SELECT owner FROM identity_accounts WHERE owner=$1 FOR UPDATE`, b.Owner).Scan(&owner); e != nil {
		return e
	}
	var savedBody, savedAccess, savedKey, savedNonce string
	var expiry int64
	e = tx.QueryRowContext(ctx, `SELECT body_hash,access_hash,jkt,nonce,expires FROM identity_revocations WHERE device=$1 AND request_id=$2`, b.Device, id).Scan(&savedBody, &savedAccess, &savedKey, &savedNonce, &expiry)
	if e == nil {
		if savedBody != bodyHash || savedAccess != identity.Hash([]byte(token)) || savedKey != proof.Thumbprint || proof.Claims.Nonce != savedNonce || now.Unix() >= expiry || now.Unix() >= b.AccessUntil {
			return ErrConflict
		}
		if e = replay(ctx, tx, proof, now.Unix()); e != nil {
			return e
		}
		return tx.Commit()
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return e
	}
	_, _, e = s.lockSession(ctx, tx, b, proof, now.Unix(), false)
	if e != nil {
		return e
	}
	var hash string
	if e = tx.QueryRowContext(ctx, `SELECT access_hash FROM identity_sessions WHERE id=$1`, b.Session).Scan(&hash); e != nil {
		return e
	}
	if hash != identity.Hash([]byte(token)) {
		return ErrDenied
	}
	if _, e = tx.ExecContext(ctx, `UPDATE identity_devices SET active=false WHERE id=$1`, b.Device); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE identity_sessions SET active=false WHERE device=$1`, b.Device); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, `DELETE FROM identity_revocations WHERE expires<$1`, now.Unix()); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO identity_revocations(device,request_id,body_hash,access_hash,jkt,nonce,expires) VALUES($1,$2,$3,$4,$5,$6,$7)`, b.Device, id, bodyHash, hash, proof.Thumbprint, proof.Claims.Nonce, now.Unix()+180); e != nil {
		return e
	}
	return tx.Commit()
}

// Keeps the encryption AAD independent of locale and implicit SQL casts.
func formatInt(n int64) string { return strconv.FormatInt(n, 10) }
