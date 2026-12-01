// Package localtrial defines a purpose-separated local experiment contract.
// It does not compile, issue, persist, start, renew or restore a VPN execution.
package localtrial

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"unicode/utf8"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

const (
	Action                  = "configuration.local-trial.v1"
	PermitType              = "syn443-local-trial+jws"
	PermitAudience          = "syn443-local-trial"
	Completion              = "restore_baseline"
	MaxDocumentBytes        = 2048
	MaxSignedBytes          = 4096
	MaxCandidateBytes       = 262144
	MaxInteger        int64 = 9007199254740991
	MinTrialMs        int64 = 30000
	MaxTrialMs        int64 = 120000
	MinReserveMs      int64 = 10000
	MaxReserveMs      int64 = 120000
)

var (
	ErrInvalid = errors.New("invalid_local_trial")
	deviceID   = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)
	contentID  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Trial is one immutable server-compiled proposal, not a caller's permission.
// Cutoffs are absolute and never recalculated from a later verification time.
type Trial struct {
	SchemaVersion          int    `json:"schemaVersion"`
	Action                 string `json:"action"`
	TrialID                string `json:"trialId"`
	TargetDevice           string `json:"targetDevice"`
	KeyThumbprint          string `json:"keyThumbprint"`
	ServiceAuthority       string `json:"serviceAuthority"`
	AuthorizationBinding   string `json:"authorizationBinding"`
	SecurityEpoch          int64  `json:"securityEpoch"`
	RevocationFloor        int64  `json:"revocationFloor"`
	BaselinePolicyRevision int64  `json:"baselinePolicyRevision"`
	BaselineEnvelopeHash   string `json:"baselineEnvelopeHash"`
	BaselineContentHash    string `json:"baselineContentHash"`
	CandidateContentHash   string `json:"candidateContentHash"`
	ProposalHash           string `json:"proposalHash"`
	CreatedAtMs            int64  `json:"createdAtMs"`
	TrialUntilMs           int64  `json:"trialUntilMs"`
	RestoreUntilMs         int64  `json:"restoreUntilMs"`
	Completion             string `json:"completion"`
}

// PermitClaims remains untrusted until signature and all caller bindings pass.
// It cannot be converted to an ordinary configure/release policy publication.
type PermitClaims struct {
	SchemaVersion int    `json:"schemaVersion"`
	Audience      string `json:"audience"`
	Scope         string `json:"scope"`
	TrialHash     string `json:"trialHash"`
	IssuedAtMs    int64  `json:"issuedAtMs"`
	Trial         Trial  `json:"trial"`
}

// CurrentBinding is independently obtained trusted caller input, never wire
// data. The future issuer/owner must revalidate its provenance and hold the
// current grant/ordinary baseline through its effect. No role or UI flag exists.
type CurrentBinding struct {
	TrialID                   string `json:"-"`
	OwnDevice                 string `json:"-"`
	KeyThumbprint             string `json:"-"`
	ServiceAuthority          string `json:"-"`
	AuthorizationBinding      string `json:"-"`
	SecurityEpoch             int64  `json:"-"`
	RevocationFloor           int64  `json:"-"`
	BaselinePolicyRevision    int64  `json:"-"`
	BaselineEnvelopeHash      string `json:"-"`
	BaselineContentHash       string `json:"-"`
	CandidateContentHash      string `json:"-"`
	ProposalHash              string `json:"-"`
	TrialAuthorityNotBeforeMs int64  `json:"-"`
	TrialAuthorityUntilMs     int64  `json:"-"`
	BaselineNotBeforeMs       int64  `json:"-"`
	BaselineOfflineUntilMs    int64  `json:"-"`
	BaselineAuthorityUntilMs  int64  `json:"-"`
}

// Window is a conservative trusted interval, not a device-supplied timestamp.
type Window struct {
	LowerMs int64 `json:"-"`
	UpperMs int64 `json:"-"`
}

func (Trial) String() string            { return "LocalTrial([unverified,redacted])" }
func (Trial) GoString() string          { return "LocalTrial([unverified,redacted])" }
func (PermitClaims) String() string     { return "LocalTrialPermit([unverified,redacted])" }
func (PermitClaims) GoString() string   { return "LocalTrialPermit([unverified,redacted])" }
func (CurrentBinding) String() string   { return "LocalTrialBinding([redacted])" }
func (CurrentBinding) GoString() string { return "LocalTrialBinding([redacted])" }
func (Window) String() string           { return "LocalTrialWindow([redacted])" }
func (Window) GoString() string         { return "LocalTrialWindow([redacted])" }
func integer(v int64) bool              { return v >= 0 && v <= MaxInteger }
func timestamp(v int64) bool            { return v > 0 && integer(v) }
func contentHash(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
func digest(v string) bool {
	b, err := base64.RawURLEncoding.Strict().DecodeString(v)
	return err == nil && len(b) == 32 && base64.RawURLEncoding.EncodeToString(b) == v
}

func (t Trial) Validate() error {
	if t.SchemaVersion != 1 || t.Action != Action || t.Completion != Completion ||
		!digest(t.TrialID) || !deviceID.MatchString(t.TargetDevice) || !digest(t.KeyThumbprint) ||
		!digest(t.ServiceAuthority) || !digest(t.AuthorizationBinding) ||
		!integer(t.SecurityEpoch) || !integer(t.RevocationFloor) || !timestamp(t.BaselinePolicyRevision) ||
		t.BaselinePolicyRevision < t.RevocationFloor || !digest(t.BaselineEnvelopeHash) ||
		!contentID.MatchString(t.BaselineContentHash) || !contentID.MatchString(t.CandidateContentHash) || !digest(t.ProposalHash) ||
		!timestamp(t.CreatedAtMs) || !timestamp(t.TrialUntilMs) || !timestamp(t.RestoreUntilMs) {
		return ErrInvalid
	}
	trial, reserve := t.TrialUntilMs-t.CreatedAtMs, t.RestoreUntilMs-t.TrialUntilMs
	if trial < MinTrialMs || trial > MaxTrialMs || trial%1000 != 0 ||
		reserve < MinReserveMs || reserve > MaxReserveMs || reserve%1000 != 0 {
		return ErrInvalid
	}
	return nil
}

// TrialHash canonicalizes only this closed ASCII/safe-integer contract, not
// arbitrary engine JSON. CandidateContentHash always hashes exact original bytes.
func TrialHash(t Trial) (string, error) {
	if t.Validate() != nil {
		return "", ErrInvalid
	}
	raw, _ := json.Marshal(t)
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	_ = decoder.Decode(&value)
	canonical, _ := json.Marshal(value)
	return identity.Hash(canonical), nil
}

func (p PermitClaims) Validate() error {
	hash, err := TrialHash(p.Trial)
	if err != nil || p.SchemaVersion != 1 || p.Audience != PermitAudience || p.Scope != Action ||
		!digest(p.TrialHash) || p.TrialHash != hash || !timestamp(p.IssuedAtMs) ||
		p.IssuedAtMs < p.Trial.CreatedAtMs || p.IssuedAtMs >= p.Trial.TrialUntilMs {
		return ErrInvalid
	}
	return nil
}

// ValidateForCurrent checks exact immutable content and independent current
// authority. A nil error is data conformance only: it is not local consent,
// one-shot consumption, a running lease, restoration, or permission to publish.
func ValidateForCurrent(p PermitClaims, expected Trial, current CurrentBinding, clock Window) error {
	if p.Validate() != nil || expected.Validate() != nil || p.Trial != expected ||
		!timestamp(clock.LowerMs) || !timestamp(clock.UpperMs) || clock.LowerMs > clock.UpperMs ||
		clock.LowerMs < p.IssuedAtMs || clock.UpperMs >= expected.TrialUntilMs {
		return ErrInvalid
	}
	if current.TrialID != expected.TrialID || current.OwnDevice != expected.TargetDevice ||
		current.KeyThumbprint != expected.KeyThumbprint || current.ServiceAuthority != expected.ServiceAuthority ||
		current.AuthorizationBinding != expected.AuthorizationBinding || current.SecurityEpoch != expected.SecurityEpoch ||
		current.RevocationFloor != expected.RevocationFloor || current.BaselinePolicyRevision != expected.BaselinePolicyRevision ||
		current.BaselineEnvelopeHash != expected.BaselineEnvelopeHash || current.BaselineContentHash != expected.BaselineContentHash ||
		current.CandidateContentHash != expected.CandidateContentHash || current.ProposalHash != expected.ProposalHash {
		return ErrInvalid
	}
	if !timestamp(current.TrialAuthorityNotBeforeMs) || !timestamp(current.TrialAuthorityUntilMs) ||
		!timestamp(current.BaselineNotBeforeMs) || !timestamp(current.BaselineOfflineUntilMs) ||
		!timestamp(current.BaselineAuthorityUntilMs) ||
		current.TrialAuthorityNotBeforeMs > expected.CreatedAtMs || current.TrialAuthorityNotBeforeMs > clock.LowerMs ||
		current.BaselineNotBeforeMs > expected.CreatedAtMs || current.BaselineNotBeforeMs > clock.LowerMs ||
		current.TrialAuthorityUntilMs <= expected.TrialUntilMs ||
		current.BaselineOfflineUntilMs <= expected.RestoreUntilMs || current.BaselineAuthorityUntilMs <= expected.RestoreUntilMs {
		return ErrInvalid
	}
	return nil
}

// MatchCompiledCandidate checks only byte ownership/hash conformance. It never
// compiles or validates engine behavior and does not take ownership of raw.
func MatchCompiledCandidate(t Trial, raw []byte) error {
	if t.Validate() != nil || len(raw) == 0 || len(raw) > MaxCandidateBytes || !utf8.Valid(raw) || contentHash(raw) != t.CandidateContentHash {
		return ErrInvalid
	}
	return nil
}

func requiredShape(actual, expected any) bool {
	if actual == nil {
		return false
	}
	object, ok := expected.(map[string]any)
	if !ok {
		return true
	}
	got, ok := actual.(map[string]any)
	if !ok || len(got) != len(object) {
		return false
	}
	for key, child := range object {
		if !requiredShape(got[key], child) {
			return false
		}
	}
	return true
}

func decode[T any](raw []byte) (T, error) {
	var value T
	if len(raw) == 0 || len(raw) > MaxDocumentBytes || identity.Decode(raw, &value, true) != nil {
		return value, ErrInvalid
	}
	template, _ := json.Marshal(value)
	var actual, expected any
	_ = json.Unmarshal(raw, &actual)
	_ = json.Unmarshal(template, &expected)
	if !requiredShape(actual, expected) {
		return value, ErrInvalid
	}
	return value, nil
}

func DecodeTrial(raw []byte) (Trial, error) {
	t, err := decode[Trial](raw)
	if err != nil || t.Validate() != nil {
		return Trial{}, ErrInvalid
	}
	return t, nil
}

func DecodePermitClaims(raw []byte) (PermitClaims, error) {
	p, err := decode[PermitClaims](raw)
	if err != nil || p.Validate() != nil {
		return PermitClaims{}, ErrInvalid
	}
	return p, nil
}
