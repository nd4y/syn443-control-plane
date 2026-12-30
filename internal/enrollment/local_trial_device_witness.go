package enrollment

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"database/sql"
	"encoding/json"
	"net/url"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

const localTrialDeviceWitnessPath = "/v1/device/local-trial/witness"
const maxLocalTrialDeviceWitnessBody = 1024

type localTrialDeviceWitnessInput struct {
	SchemaVersion                int                           `json:"schemaVersion"`
	TrialID                      string                        `json:"trialId"`
	TargetDevice                 string                        `json:"targetDevice"`
	AdminIntentHash              string                        `json:"adminIntentHash"`
	BaselinePolicyRevision       int64                         `json:"baselinePolicyRevision"`
	BaselineEnvelopeHash         string                        `json:"baselineEnvelopeHash"`
	BaselineActivationGeneration int64                         `json:"baselineActivationGeneration"`
	InstalledBootstrap           *localTrialInstalledBootstrap `json:"installedBootstrap,omitempty"`
}

func decodeLocalTrialDeviceWitness(raw []byte) (localTrialDeviceWitnessInput, error) {
	var input localTrialDeviceWitnessInput
	if len(raw) == 0 || len(raw) > maxLocalTrialDeviceWitnessBody ||
		identity.Decode(raw, &input, true) != nil || (input.SchemaVersion != 1 && input.SchemaVersion != 2) ||
		!overlayDigest(input.TrialID) || !idPattern.MatchString(input.TargetDevice) ||
		!overlayDigest(input.AdminIntentHash) || !overlayDigest(input.BaselineEnvelopeHash) ||
		input.BaselinePolicyRevision < 1 || input.BaselinePolicyRevision > localtrial.MaxInteger ||
		input.BaselineActivationGeneration < 1 || input.BaselineActivationGeneration > localtrial.MaxInteger {
		return localTrialDeviceWitnessInput{}, identity.ErrInvalid
	}
	fieldCount := 7
	if input.SchemaVersion == 2 {
		fieldCount++
		canonical, err := policy.Canonical(raw)
		if err != nil || !bytes.Equal(canonical, raw) || input.InstalledBootstrap == nil || !input.InstalledBootstrap.valid() || len(input.TargetDevice) > 64 {
			return localTrialDeviceWitnessInput{}, identity.ErrInvalid
		}
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || len(fields) != fieldCount {
		return localTrialDeviceWitnessInput{}, identity.ErrInvalid
	}
	for _, name := range []string{"schemaVersion", "trialId", "targetDevice", "adminIntentHash", "baselinePolicyRevision", "baselineEnvelopeHash", "baselineActivationGeneration"} {
		if _, ok := fields[name]; !ok {
			return localTrialDeviceWitnessInput{}, identity.ErrInvalid
		}
	}
	return input, nil
}

// This is the device half of an own-device trial admission. An admin receipt,
// its ACL and a durable same-transaction join are independently required.
type localTrialDeviceWitness struct {
	input                                       localTrialDeviceWitnessInput
	bodyHash                                    string
	owner, keyThumbprint, grantHash, session    string
	sessionGeneration                           int64
	baselineContentHash                         string
	baselineNotBeforeMs, baselineOfflineUntilMs int64
	untilMs                                     int64
	securityEpoch, policyEpoch, policyFloor     int64
	view                                        localTrialWitnessView
	bootstrap                                   localTrialBootstrapRegistryRef
}

func (localTrialDeviceWitness) String() string     { return "LocalTrialDeviceWitness([redacted])" }
func (v localTrialDeviceWitness) GoString() string { return v.String() }

// The origin and trusted policy roots belong to the enrollment service.
// Future transport registration and a combined trial authority are separate.
// The returned witness contains authenticated enrollment and policy metadata.
func (s *Store) captureLocalTrialDeviceWitness(ctx context.Context,
	origin, token, compact string, raw []byte, roots map[string]*ecdsa.PublicKey, now time.Time,
) (localTrialDeviceWitness, error) {
	return s.captureLocalTrialDeviceWitnessRecorded(ctx, origin, token, compact, raw, roots, now, nil)
}

func (s *Store) captureLocalTrialDeviceWitnessRecorded(ctx context.Context,
	origin, token, compact string, raw []byte, roots map[string]*ecdsa.PublicKey, now time.Time, runtime *localTrialWitnessRuntime,
) (localTrialDeviceWitness, error) {
	return s.captureTrialDeviceEvidence(ctx, origin, token, compact, raw, roots, now, runtime, localTrialDeviceWitnessPath)
}

// All paths validate the same service, assignment and key under the device
// locks. The two read operations can only address an existing v2 record.
func (s *Store) captureTrialDeviceEvidence(ctx context.Context,
	origin, token, compact string, raw []byte, roots map[string]*ecdsa.PublicKey, now time.Time, runtime *localTrialWitnessRuntime, path string,
) (localTrialDeviceWitness, error) {
	var zero localTrialDeviceWitness
	if s == nil || s.DB == nil || s.telemetryOnly || ctx == nil || ctx.Err() != nil ||
		len(origin) > 2048 || len(token) < 24 || len(token) > 128 || len(compact) > 16384 ||
		len(roots) < 1 || len(roots) > 8 || now.UnixMilli() < 1 || now.UnixMilli() > localtrial.MaxInteger-180000 {
		return zero, ErrDenied
	}
	base, err := url.Parse(origin)
	if err != nil || base.Scheme != "https" || base.Hostname() == "" || base.User != nil ||
		base.Path != "" || base.RawQuery != "" || base.ForceQuery || base.Fragment != "" || base.String() != origin {
		return zero, ErrDenied
	}
	if len(raw) == 0 || len(raw) > maxLocalTrialDeviceWitnessBody {
		return zero, identity.ErrInvalid
	}
	body := bytes.Clone(raw)
	defer clear(body)
	input, err := decodeLocalTrialDeviceWitness(body)
	if err != nil {
		return zero, err
	}
	readOnly := path == localTrialDeviceDeliveryPath || path == localTrialDeviceReviewPath
	if !readOnly && path != localTrialDeviceWitnessPath {
		return zero, ErrDenied
	}
	if (readOnly && input.SchemaVersion != 2) || input.SchemaVersion == 2 && (runtime == nil || !runtime.bootstrap) {
		return zero, ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	started := time.Now()
	current := func() time.Time { return now.Add(time.Since(started)) }
	var epoch int64
	if runtime != nil {
		var err error
		epoch, err = localtrial.AdmissionEpoch(ctx, runtime.head)
		if err != nil {
			return zero, ErrDenied
		}
	}
	bodyHash := identity.Hash(body)
	proof, err := identity.RequestProof(compact, identity.ProofContext{
		Method: "POST", URI: origin + path, Token: token, BodyHash: bodyHash, Now: current(),
	})
	if err != nil {
		return zero, ErrDenied
	}

	binding, err := s.Lookup(ctx, token, false)
	if err != nil || !binding.Active || binding.Device != input.TargetDevice || binding.Jkt != proof.Thumbprint ||
		binding.AccessUntil > localtrial.MaxInteger/1000 || binding.RefreshUntil > localtrial.MaxInteger/1000 {
		return zero, ErrDenied
	}
	value, err := s.WithDeviceSession(ctx, binding, token, proof, current(),
		func(ctx context.Context, tx *sql.Tx, auth DeviceAuthority) (DeviceResult, error) {
			baseline, err := s.loadActiveSupportPolicy(ctx, tx, auth, input.BaselinePolicyRevision, roots, current())
			if err != nil {
				return DeviceResult{}, err
			}
			if baseline.payload.SchemaVersion != 2 ||
				identity.Hash([]byte(baseline.envelope)) != input.BaselineEnvelopeHash ||
				baseline.activationGeneration != input.BaselineActivationGeneration {
				return DeviceResult{}, ErrDenied
			}
			until := min(baseline.until, auth.Binding.AccessUntil*1000, auth.Binding.RefreshUntil*1000,
				now.Add(3*time.Minute).UnixMilli())
			result := localTrialDeviceWitness{
				input: input, bodyHash: bodyHash, owner: auth.Binding.Owner,
				keyThumbprint: auth.Binding.Jkt, grantHash: auth.GrantHash,
				session: auth.Binding.Session, sessionGeneration: auth.Binding.Generation,
				baselineContentHash:    baseline.payload.ContentHash,
				baselineNotBeforeMs:    baseline.payload.NotBeforeMs,
				baselineOfflineUntilMs: baseline.payload.OfflineUntilMs, untilMs: until,
				policyEpoch: baseline.payload.SecurityEpoch, policyFloor: baseline.payload.RevocationFloor,
			}
			if runtime != nil {
				result.securityEpoch = epoch
				if input.InstalledBootstrap != nil {
					ref, err := readLocalTrialBootstrap(ctx, tx, auth, epoch, origin, *input.InstalledBootstrap, current())
					if err != nil {
						return DeviceResult{}, err
					}
					result.bootstrap = ref
					result.untilMs = min(result.untilMs, ref.untilMs)
				}
				var view localTrialWitnessView
				if readOnly {
					view, err = deliveryWitness(ctx, tx, result, auth.transactionAnchor)
				} else {
					view, err = runtime.record(ctx, tx, auth, result, proof, epoch, current())
				}
				if err != nil {
					return DeviceResult{}, err
				}
				result.view = view
				result.untilMs = min(result.untilMs, view.ExpiresAtMs)
				after, err := localtrial.AdmissionEpoch(ctx, runtime.head)
				if err != nil || after != epoch {
					return DeviceResult{}, ErrDenied
				}
			}
			return DeviceResult{Value: result, UntilMs: result.untilMs}, nil
		})
	if err != nil {
		return zero, err
	}
	witness, ok := value.(localTrialDeviceWitness)
	if !ok || witness.untilMs <= current().UnixMilli() || ctx.Err() != nil {
		return zero, ErrUnavailable
	}
	return witness, nil
}
