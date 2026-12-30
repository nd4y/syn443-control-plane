package deviceprovisioning

import (
	"context"
	"crypto/ecdsa"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/bootstrap"
	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

// LocalTrialOwnerInputs belongs to one isolated publisher process. The
// installation supplies public trust sets and an unbound scope. Only the
// respective constructor receives a private key. Configure before serving.
type LocalTrialOwnerInputs struct {
	Store                                    *enrollment.Store                `json:"-"`
	Sources                                  *catalog.Store                   `json:"-"`
	Verifier                                 invitation.Verifier              `json:"-"`
	Epoch                                    supportstatusauthority.EpochHead `json:"-"`
	Baseline                                 *LocalTrialBaselineClient        `json:"-"`
	Origin, AssuranceACR                     string                           `json:"-"`
	Scope                                    LocalTrialConfigScope            `json:"-"`
	AdmissionRoots, ConfigRoots, PolicyRoots map[string]*ecdsa.PublicKey      `json:"-"`
}

func (LocalTrialOwnerInputs) String() string      { return "LocalTrialOwnerInputs([redacted])" }
func (in LocalTrialOwnerInputs) GoString() string { return in.String() }

type trialOwnerInstallation struct {
	LocalTrialOwnerInputs
	current func() bool
}

// Snapshot the public material and the configured adapters, then fence
// operations if an adapter stops serving the original installation.
func pinTrialOwner(in LocalTrialOwnerInputs) (*trialOwnerInstallation, error) {
	if in.Store == nil || !in.Store.TrialReaderReady(in.Store.DB) || !in.Sources.TrialSourceReady(in.Store.DB) ||
		in.Baseline == nil || in.Baseline.client == nil || in.Baseline.endpoint == "" || in.Epoch == nil ||
		!bootstrap.ValidOrigin(in.Origin) || strings.Contains(in.Origin, "#") ||
		len(in.AssuranceACR) < 1 || len(in.AssuranceACR) > 128 ||
		strings.IndexFunc(in.AssuranceACR, func(r rune) bool { return r < '!' || r > '~' }) >= 0 {
		return nil, enrollment.ErrDenied
	}
	verifiers, grouped := localTrialVerifiers(in.Verifier)
	if len(verifiers) == 0 {
		return nil, enrollment.ErrDenied
	}
	for _, v := range verifiers {
		value := reflect.ValueOf(v)
		if value.Kind() != reflect.Pointer || value.IsNil() {
			return nil, enrollment.ErrDenied
		}
	}
	saved := slices.Clone(verifiers)
	if grouped {
		in.Verifier = saved
	}
	admission, err := localTrialOwnedRoots(in.AdmissionRoots)
	if err != nil {
		return nil, enrollment.ErrDenied
	}
	config, policy, err := localTrialReaderTrust(in.Scope, in.ConfigRoots, in.PolicyRoots)
	if err != nil {
		return nil, enrollment.ErrDenied
	}
	// A management approval must not double as either trial signature.
	for _, root := range admission {
		for _, set := range []map[string]*ecdsa.PublicKey{config, policy} {
			for _, other := range set {
				if root.Equal(other) {
					return nil, enrollment.ErrDenied
				}
			}
		}
	}
	in.AdmissionRoots, in.ConfigRoots, in.PolicyRoots = admission, config, policy
	store, sources, baseline := in.Store, in.Sources, in.Baseline
	publisher, catalogReader, client := *store, *sources, *baseline
	in.Store, in.Sources, in.Baseline = &publisher, &catalogReader, &client
	current := func() bool {
		return store.TrialReaderReady(publisher.DB) && sources.TrialSourceReady(publisher.DB) &&
			*baseline == client && slices.Equal(verifiers, saved)
	}
	return &trialOwnerInstallation{in, current}, nil
}

func (o *trialOwnerInstallation) ready(ctx context.Context) bool {
	if !o.current() || checkLocalTrialBootstrapOwner(ctx, o.Store.DB) != nil {
		return false
	}
	_, err := localtrial.AdmissionEpoch(ctx, o.Epoch)
	return err == nil && ctx.Err() == nil && o.current()
}

// Pin the epoch for this opening, never for the lifetime of the service.
// The authenticated owner will reach this head again inside its SQL fence.
func (o *trialOwnerInstallation) authority(ctx context.Context, id string) (LocalTrialConfigAuthority, error) {
	if len(id) != 43 || !archiveAdmissionDigest(id) || !o.current() {
		return nil, enrollment.ErrDenied
	}
	epoch, err := localtrial.AdmissionEpoch(ctx, o.Epoch)
	if err != nil {
		return nil, enrollment.ErrDenied
	}
	head := func(ctx context.Context) (int64, error) {
		if ctx == nil || ctx.Err() != nil || !o.current() {
			return 0, enrollment.ErrDenied
		}
		n, err := o.Epoch(ctx)
		if err != nil || n != epoch || ctx.Err() != nil || !o.current() {
			return 0, enrollment.ErrDenied
		}
		return epoch, nil
	}
	bound := o.Scope
	bound.AdmissionID = id
	return NewAuthenticatedLocalTrialConfigAuthority(ctx, o.Store, o.Verifier, head, o.Origin, o.AssuranceACR, o.AdmissionRoots, o.Baseline, bound)
}

// NewLocalTrialConfigSignerFactory prepares fresh authenticated CONFIG
// authority on every opening. No raw or unprojected fallback is available.
func NewLocalTrialConfigSignerFactory(ctx context.Context, in LocalTrialOwnerInputs, kid string, key *ecdsa.PrivateKey) (LocalTrialConfigSignerFactory, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, enrollment.ErrDenied
	}
	start, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	o, err := pinTrialOwner(in)
	if err != nil {
		return nil, enrollment.ErrDenied
	}
	signing, _, err := localTrialOwnedSigner(kid, key, o.ConfigRoots)
	if err != nil || !o.ready(start) {
		return nil, enrollment.ErrDenied
	}
	retained, err := NewSQLLocalTrialConfigRetention(start, o.Store.DB)
	if err != nil || !localTrialProjectionAvailable(start, o.Store.DB) || start.Err() != nil || !o.current() {
		return nil, enrollment.ErrDenied
	}
	return func(ctx context.Context, id string) (*LocalTrialConfigSigner, error) {
		if ctx == nil || ctx.Err() != nil {
			return nil, enrollment.ErrDenied
		}
		step, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		auth, err := o.authority(step, id)
		if err != nil {
			return nil, enrollment.ErrDenied
		}
		approver, err := NewLocalTrialConfigApprover(step, o.Store, o.Sources, o.Origin, o.AdmissionRoots, auth, retained)
		if err != nil {
			return nil, enrollment.ErrDenied
		}
		signer, err := NewProjectedLocalTrialConfigSigner(step, approver, kid, signing, o.ConfigRoots)
		if err != nil || step.Err() != nil || !o.current() {
			return nil, enrollment.ErrDenied
		}
		return signer, nil
	}, nil
}

// NewLocalTrialPolicyIssuerFactory reopens retained CONFIG evidence with
// independent POLICY custody. It accepts no CONFIG signing capability.
func NewLocalTrialPolicyIssuerFactory(ctx context.Context, in LocalTrialOwnerInputs, kid string, key *ecdsa.PrivateKey) (LocalTrialPolicyIssuerFactory, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, enrollment.ErrDenied
	}
	start, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	o, err := pinTrialOwner(in)
	if err != nil {
		return nil, enrollment.ErrDenied
	}
	signing, _, err := localTrialOwnedSigner(kid, key, o.PolicyRoots)
	if err != nil || !o.ready(start) {
		return nil, enrollment.ErrDenied
	}
	retained, err := NewSQLLocalTrialPolicyStore(start, o.Store.DB)
	if err != nil || start.Err() != nil || !o.current() {
		return nil, enrollment.ErrDenied
	}
	return func(ctx context.Context, id string) (*LocalTrialPolicyIssuer, error) {
		if ctx == nil || ctx.Err() != nil {
			return nil, enrollment.ErrDenied
		}
		step, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		auth, err := o.authority(step, id)
		if err != nil {
			return nil, enrollment.ErrDenied
		}
		authority, err := NewAuthenticatedLocalTrialPolicyAuthority(auth, o.Sources)
		if err != nil {
			return nil, enrollment.ErrDenied
		}
		reader, err := NewLocalTrialPolicyReader(id, authority, retained, o.ConfigRoots)
		if err != nil {
			return nil, enrollment.ErrDenied
		}
		custody, err := NewLocalTrialPolicyCustody(reader, o.PolicyRoots)
		if err != nil {
			return nil, enrollment.ErrDenied
		}
		issuer, err := NewLocalTrialPolicyIssuer(custody, kid, signing, o.ConfigRoots, o.PolicyRoots)
		if err != nil || step.Err() != nil || !o.current() {
			return nil, enrollment.ErrDenied
		}
		return issuer, nil
	}, nil
}
