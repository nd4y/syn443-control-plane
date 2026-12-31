package deviceprovisioning

import (
	"context"
	"crypto/ecdsa"
	"database/sql"
	"maps"
	"reflect"
	"slices"
	"strings"

	"github.com/nd4y/syn443-control-plane/internal/bootstrap"
	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

// A protocol declaration carries no device, admission, credential, policy
// or evidence of current provider availability. Neither mode starts a trial.
type localTrialProtocol struct {
	Version          int    `json:"version"`
	WitnessVersion   int    `json:"witnessVersion"`
	AdmissionVersion int    `json:"admissionVersion"`
	ReviewVersion    int    `json:"reviewVersion"`
	DeliveryVersion  int    `json:"deliveryVersion"`
	TargetKind       string `json:"targetKind"`
	Mode             string `json:"mode"`
}

func trialProtocolMode(mode string) *localTrialProtocol {
	return &localTrialProtocol{
		Version: 1, WitnessVersion: 2, AdmissionVersion: 1, ReviewVersion: 1, DeliveryVersion: 1,
		TargetKind: "ownDevice", Mode: mode,
	}
}

type localTrialProtocolOwner struct {
	control     *ConfigurationControl
	store       *enrollment.Store
	db          *sql.DB
	admission   *LocalTrialAdmissionControl
	roots       map[string]*ecdsa.PublicKey
	origin, acr string
	verifiers   catalog.VerifierGroup
	grouped     bool
}

// The deployed verifier is a slice of providers. Keep an independent list of
// the installed instances so a copied control or a replaced provider cannot
// inherit the declaration. No token verification is performed by this helper.
func localTrialVerifiers(v invitation.Verifier) (catalog.VerifierGroup, bool) {
	if group, ok := v.(catalog.VerifierGroup); ok {
		return group, true
	}
	return catalog.VerifierGroup{v}, false
}

func (o *localTrialProtocolOwner) matches(c *ConfigurationControl) bool {
	if o == nil || c == nil || o.control != c || c.ConfigurationRequestVersion != 2 ||
		c.Store == nil || c.Store != o.store || c.Store.DB != o.db ||
		c.LocalTrialAdmission != o.admission || o.admission == nil || o.admission.db != o.db || o.admission.head == nil ||
		c.Origin != o.origin || c.AssuranceACR != o.acr {
		return false
	}
	verifiers, grouped := localTrialVerifiers(c.Verifier)
	return grouped == o.grouped && slices.Equal(o.verifiers, verifiers) &&
		maps.EqualFunc(o.roots, o.admission.roots, func(expected, actual *ecdsa.PublicKey) bool {
			return validReconnectPolicyPublicKey(actual) && expected.Equal(actual)
		})
}

// EnableLocalTrialPreflight is an explicit declaration by the installation
// owner before serving requests. Configure the control once and keep it immutable
// while serving. A failed declaration never leaves a prior opt-in in place.
func (c *ConfigurationControl) EnableLocalTrialPreflight(ctx context.Context) error {
	if c == nil {
		return enrollment.ErrDenied
	}
	c.localTrialPreflight = nil
	c.localTrialLaunch = nil
	a := c.LocalTrialAdmission
	if ctx == nil || ctx.Err() != nil || c.ConfigurationRequestVersion != 2 ||
		c.Store == nil || c.Store.DB == nil || a == nil || a.db != c.Store.DB || a.head == nil ||
		!bootstrap.ValidOrigin(c.Origin) || strings.Contains(c.Origin, "#") ||
		len(c.AssuranceACR) < 1 || len(c.AssuranceACR) > 128 ||
		strings.IndexFunc(c.AssuranceACR, func(r rune) bool { return r < '!' || r > '~' }) >= 0 {
		return enrollment.ErrDenied
	}
	verifiers, grouped := localTrialVerifiers(c.Verifier)
	if len(verifiers) == 0 {
		return enrollment.ErrDenied
	}
	for _, verifier := range verifiers {
		value := reflect.ValueOf(verifier)
		if value.Kind() != reflect.Pointer || value.IsNil() {
			return enrollment.ErrDenied
		}
	}
	roots, err := localTrialOwnedRoots(a.roots)
	if err != nil {
		return enrollment.ErrDenied
	}
	owner := &localTrialProtocolOwner{control: c, store: c.Store, db: a.db, admission: a, roots: roots,
		origin: c.Origin, acr: c.AssuranceACR, verifiers: slices.Clone(verifiers), grouped: grouped}
	if ConfigurationRuntimeRole(ctx, owner.db, false) != nil || localtrial.AdmissionPreflight(ctx, owner.db, false) != nil {
		return enrollment.ErrDenied
	}
	if _, err = localtrial.AdmissionEpoch(ctx, a.head); err != nil || ctx.Err() != nil || !owner.matches(c) {
		return enrollment.ErrDenied
	}
	c.localTrialPreflight = owner
	return nil
}

// Only an explicit installation opts into confirmation after review. Bind the
// exact preparation pair as well as the original preflight declaration.
type localTrialLaunchDeclaration struct {
	installed *localTrialPreparation
	bound     localTrialPreparation
}

func (d *localTrialLaunchDeclaration) matches(c *ConfigurationControl) bool {
	if d == nil || c == nil || d.installed == nil || d.installed != c.localTrialPreparation {
		return false
	}
	p := d.installed
	return p.owner == c.localTrialPreflight && p.owner.matches(c) &&
		distinctTrialStages(p.config, p.policy) && *p == d.bound
}

// EnableLocalTrialLaunch is a startup-only declaration. It does not prepare
// a candidate, grant access or replace the device's fresh confirmation.
func (c *ConfigurationControl) EnableLocalTrialLaunch(ctx context.Context) error {
	if c == nil {
		return enrollment.ErrDenied
	}
	c.localTrialLaunch = nil
	p := c.localTrialPreparation
	if ctx == nil || ctx.Err() != nil || p == nil {
		return enrollment.ErrDenied
	}
	declaration := &localTrialLaunchDeclaration{installed: p, bound: *p}
	if !declaration.matches(c) || ctx.Err() != nil {
		return enrollment.ErrDenied
	}
	c.localTrialLaunch = declaration
	return nil
}
