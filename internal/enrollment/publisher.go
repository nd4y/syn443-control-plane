package enrollment

import (
	"context"
	"crypto/ecdsa"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic"
)

// A configuration author may confirm the selected provider boundary only
// inside the usual final lock of this exact managed publication.
type subscriptionExpiryFence interface {
	ApprovalFence
	LockWithSubscriptionExpiry(ctx context.Context, tx *sql.Tx, now time.Time) (int64, error)
}

// Grant is operator-owned immutable input. API has only its hash, never the signing key.
type Grant struct {
	OverlayGroups map[string][]string `json:"overlayGroups,omitempty"`
	Issuer        string              `json:"issuer"`
	Subject       string              `json:"subject"`
	DeviceLimit   int                 `json:"deviceLimit"`
	Until         int64               `json:"until"`
	Template      policy.Payload      `json:"template"`
	PolicyTiming  *PolicyTiming       `json:"policyTiming,omitempty"`
}

// PolicyTiming controls when the worker renews an authorized device policy
// and how long the last signed policy can be used while disconnected.
type PolicyTiming struct {
	RefreshAfterSeconds int64 `json:"refreshAfterSeconds"`
	OfflineLeaseSeconds int64 `json:"offlineLeaseSeconds"`
}

func (g Grant) setPolicyTimes(p *policy.Payload, now time.Time) error {
	timing := PolicyTiming{RefreshAfterSeconds: 300, OfflineLeaseSeconds: 3600}
	if g.PolicyTiming != nil {
		timing = *g.PolicyTiming
	}
	if timing.RefreshAfterSeconds < 30 || timing.RefreshAfterSeconds >= timing.OfflineLeaseSeconds ||
		timing.OfflineLeaseSeconds > 7*24*60*60 {
		return identity.ErrInvalid
	}
	p.IssuedAtMs = now.UnixMilli()
	p.NotBeforeMs = p.IssuedAtMs
	p.OfflineUntilMs = min(p.IssuedAtMs+timing.OfflineLeaseSeconds*1000, g.Until*1000)
	// Retain the existing admission floor near the account's expiry.
	if p.OfflineUntilMs-p.IssuedAtMs < 30_000 {
		return identity.ErrInvalid
	}
	p.RefreshAfterMs = min(p.IssuedAtMs+timing.RefreshAfterSeconds*1000, p.OfflineUntilMs-1000)
	return nil
}

func (g Grant) Hash() string { raw, _ := json.Marshal(g); return identity.Hash(raw) }
func (g Grant) Validate(now time.Time) error {
	return g.validate(now, false)
}

// ValidateFingerprint permits the offline tool to compute a candidate digest.
// It grants no access. AuthorizeGrants always uses the bounded Validate path.
func (g Grant) ValidateFingerprint(now time.Time) error {
	return g.validate(now, true)
}

func (g Grant) validate(now time.Time, allowPermanent bool) error {
	if len(g.OverlayGroups) > 16 {
		return identity.ErrInvalid
	}
	for resource, groups := range g.OverlayGroups {
		if !brokerIdentifier.MatchString(resource) || len(groups) < 1 || len(groups) > 16 {
			return identity.ErrInvalid
		}
		seen := map[string]bool{}
		for _, group := range groups {
			if !brokerIdentifier.MatchString(group) || seen[group] {
				return identity.ErrInvalid
			}
			seen[group] = true
		}
	}
	if g.Template.KeyThumbprint != "" || g.Template.Operation != "configure" || (g.Template.SchemaVersion != 1 && g.Template.SchemaVersion != 2) {
		return identity.ErrInvalid
	}
	// These capabilities require the approved per-device configuration.
	// A shared grant cannot bypass rollout selection or exit-check approval.
	if hasCapability(g.Template.RequiredCapabilities, policy.ReserveProbeCooldown) || hasCapability(g.Template.RequiredCapabilities, policy.RouteExitIP) ||
		g.Template.DecisionBundle != "" || hasCapability(g.Template.RequiredCapabilities, policy.DecisionBundleCapability) ||
		hasCapability(g.Template.RequiredCapabilities, policy.RouteExitCountry) || hasCapability(g.Template.RequiredCapabilities, policy.RouteDecision) ||
		hasCapability(g.Template.RequiredCapabilities, policy.RouteAdaptiveTCP) || hasCapability(g.Template.RequiredCapabilities, policy.RouteXHTTPXMux) || hasCapability(g.Template.RequiredCapabilities, policy.RouteCheckPlanV2) ||
		hasCapability(g.Template.RequiredCapabilities, policy.RouteHTTPSStatus) || hasCapability(g.Template.RequiredCapabilities, policy.RouteHTTPSBody) ||
		hasCapability(g.Template.RequiredCapabilities, policy.HomeWiFiProof) ||
		hasCapability(g.Template.RequiredCapabilities, policy.NetworkModeSelection) || hasCapability(g.Template.RequiredCapabilities, policy.CellularDetectionCapability) {
		return identity.ErrInvalid
	}
	if g.Issuer == "" || g.Subject == "" || g.DeviceLimit < 1 || g.DeviceLimit > 16 || g.Until <= now.Unix() || (g.Until > now.Unix()+604800 && !(allowPermanent && g.Until == PermanentDeviceUntil && g.DeviceLimit == 1)) {
		return identity.ErrInvalid
	}
	p := g.Template
	p.RequiredCapabilities = append([]string(nil), g.Template.RequiredCapabilities...)
	p.SchemaVersion = 2
	p.KeyThumbprint = identity.Hash([]byte("synthetic-validation-key"))
	if !hasCapability(p.RequiredCapabilities, "policy.keybound.v2") {
		p.RequiredCapabilities = append(p.RequiredCapabilities, "policy.keybound.v2")
	}
	p.TargetDevice = "synthetic-device"
	p.Revision = 1
	if err := g.setPolicyTimes(&p, now); err != nil {
		return err
	}
	return p.Validate(now)
}
func hasCapability(values []string, value string) bool {
	for _, v := range values {
		if v == value {
			return true
		}
	}
	return false
}
func Authorize(ctx context.Context, db *sql.DB, grant Grant, now time.Time) error {
	return AuthorizeGrants(ctx, db, []Grant{grant}, now)
}

// AuthorizeGrants never leaves a partially activated list if a later
// identity is already reserved for the web console.
func AuthorizeGrants(ctx context.Context, db *sql.DB, grants []Grant, now time.Time) error {
	seen := make(map[string]bool, len(grants))
	for _, grant := range grants {
		owner := Owner(grant.Issuer, grant.Subject)
		if seen[owner] {
			return identity.ErrInvalid
		}
		seen[owner] = true
		if err := grant.Validate(now); err != nil {
			return err
		}
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, grant := range grants {
		if err = authorizeGrant(ctx, tx, grant); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func authorizeGrant(ctx context.Context, tx *sql.Tx, grant Grant) error {
	// The two clients may share a realm. A web-only grant (limit zero)
	// must never become a device grant through a conflicting upsert.
	result, e := tx.ExecContext(ctx, `INSERT INTO identity_accounts(owner,issuer,subject,enabled,device_limit,valid_until,grant_hash)
		VALUES($1,$2,$3,true,$4,$5,$6)
		ON CONFLICT(owner) DO UPDATE SET enabled=true,device_limit=excluded.device_limit,
			valid_until=excluded.valid_until,grant_hash=excluded.grant_hash
		WHERE identity_accounts.device_limit>0 AND identity_accounts.issuer=excluded.issuer
			AND identity_accounts.subject=excluded.subject`, Owner(grant.Issuer, grant.Subject),
		grant.Issuer, grant.Subject, grant.DeviceLimit, grant.Until, grant.Hash())
	if e != nil {
		return e
	}
	n, e := result.RowsAffected()
	if e == nil && n != 1 {
		return ErrConflict
	}
	return e
}

type Publisher struct {
	Brokers            *BrokerPolicies
	Store              *Store
	Verifier           Verifier
	Grants             map[string]Grant
	KeyID              string
	Key                *ecdsa.PrivateKey
	Origin             string
	InvitationApproval ExternalApproval
	Configurations     ConfigurationAuthority
	DeviceCanary       bool
}

type ApprovalInput struct {
	Device, Owner, Thumbprint, GrantHash, InvitationID string
	Request                                            []byte
}
type ApprovalFence interface {
	Lock(context.Context, *sql.Tx, time.Time) error
}
type ExternalApproval interface {
	Verify(context.Context, ApprovalInput, time.Time) (ApprovalFence, error)
}
type snapshot struct {
	Device, Owner, Jkt, Grant string
	Raw, Receipt              []byte
	Approved                  bool
	Revision                  int64
	ManagedRequired           bool
}

func (p *Publisher) RunOnce(ctx context.Context, now time.Time) error {
	if e := p.Store.RuntimeRole(ctx, true); e != nil {
		return e
	}
	capabilityContext, capabilityCancel := context.WithTimeout(ctx, 3*time.Second)
	capabilityError := p.ApproveCapabilitiesOnce(capabilityContext, now)
	capabilityCancel()
	rows, e := p.Store.DB.QueryContext(ctx, `SELECT id,revision FROM identity_devices WHERE active AND retry_after<=$1 AND (NOT approved OR refresh_after<=$1) ORDER BY refresh_after,id LIMIT 16`, now.Unix())
	if e != nil {
		return e
	}
	type work struct {
		id       string
		revision int64
	}
	var ids []work
	for rows.Next() {
		var id work
		if e = rows.Scan(&id.id, &id.revision); e != nil {
			rows.Close()
			return e
		}
		ids = append(ids, id)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return e
	}
	for _, id := range ids {
		if e = p.publish(ctx, id.id, now); e != nil {
			code := "temporarily_unavailable"
			if errors.Is(e, identity.ErrInvalid) {
				code = "reauthentication_required"
			} else if errors.Is(e, ErrConfigurationUnassigned) {
				code = "configuration_pending"
			}
			// Retry is per device; existing permitted publication is retained.
			if _, e = p.Store.DB.ExecContext(ctx, `UPDATE identity_devices SET publication_error=$2,retry_after=$3 WHERE id=$1 AND revision=$4 AND active`, id.id, code, now.Unix()+30, id.revision); e != nil {
				return e
			}
		}
	}
	if capabilityError != nil && !errors.Is(capabilityError, ErrDenied) && !errors.Is(capabilityError, ErrConflict) && !errors.Is(capabilityError, identity.ErrInvalid) {
		return capabilityError
	}
	return nil
}
func (p *Publisher) publish(ctx context.Context, id string, now time.Time) error {
	started := time.Now()
	var s snapshot
	s.Device = id
	var active, enabled bool
	var until int64
	e := p.Store.DB.QueryRowContext(ctx, `SELECT d.owner,d.jkt,d.request_body,d.receipt,d.approved,d.revision,d.active,a.grant_hash,a.enabled,a.valid_until,
 d.managed_configuration_required OR d.publication_source_revision>0 FROM identity_devices d JOIN identity_accounts a ON a.owner=d.owner WHERE d.id=$1`, id).
		Scan(&s.Owner, &s.Jkt, &s.Raw, &s.Receipt, &s.Approved, &s.Revision, &active, &s.Grant, &enabled, &until, &s.ManagedRequired)
	if e != nil {
		return e
	}
	g, exists := p.Grants[s.Owner]
	if !exists || !active || !enabled || until <= now.Unix() || g.Hash() != s.Grant || !p.Store.PreviousDevice.validatesGrant(g, now) ||
		!p.Store.PreviousDevice.allowedPublication(g, s.Owner, s.Device, s.Jkt, s.Approved, now) {
		return ErrDenied
	}
	var request Request
	if identity.Decode(s.Raw, &request, true) != nil || len(request.Capabilities) > identity.MaxDeviceCapabilities {
		return identity.ErrInvalid
	}
	thumb, e := request.Key.Thumbprint()
	if e != nil || thumb != s.Jkt {
		return identity.ErrInvalid
	}
	var approvalFence ApprovalFence
	var admissionUntil int64
	if !s.Approved {
		raw, e := p.Store.Open(s.Receipt, "receipt/v1/"+id)
		if e != nil {
			return e
		}
		var receipt Receipt
		if identity.Decode(raw, &receipt, true) != nil {
			return identity.ErrInvalid
		}
		admissionUntil = receipt.AcceptedAt + 180
		switch receipt.Kind {
		case "invite-v1":
			if p.InvitationApproval == nil || !idPattern.MatchString(receipt.InvitationID) {
				return identity.ErrInvalid
			}
			approvalFence, e = p.InvitationApproval.Verify(ctx, ApprovalInput{Device: id, Owner: s.Owner, Thumbprint: s.Jkt, GrantHash: s.Grant, InvitationID: receipt.InvitationID, Request: append([]byte(nil), s.Raw...)}, now)
			if e != nil || approvalFence == nil {
				return identity.ErrInvalid
			}
		case "":
			if receipt.InvitationID != "" || receipt.URI != p.Origin+"/v1/devices/enroll" || receipt.AcceptedAt > now.Unix() || receipt.AcceptedAt < now.Unix()-180 {
				return identity.ErrInvalid
			}
			principal, e := p.Verifier.Verify(ctx, receipt.Token, now)
			if e != nil {
				return identity.ErrInvalid
			}
			admissionUntil = min(admissionUntil, principal.Expires)
			proof, e := identity.RequestProof(receipt.Proof, identity.ProofContext{Method: "POST", URI: receipt.URI, Token: receipt.Token, BodyHash: identity.Hash(s.Raw), Now: now})
			if e != nil || proof.Claims.Nonce == "" || proof.Thumbprint != s.Jkt || principal.Thumbprint != s.Jkt || principal.Issuer != g.Issuer || principal.Subject != g.Subject {
				return identity.ErrInvalid
			}
		default:
			return identity.ErrInvalid
		}
	}
	if s.Approved {
		available, e := EffectiveCapabilities(ctx, p.Store.DB, id, request.Capabilities)
		if e != nil {
			return e
		}
		request.Capabilities = available.Capabilities
	}
	caps := map[string]bool{}
	for _, v := range request.Capabilities {
		caps[v] = true
	}
	for _, v := range g.Template.RequiredCapabilities {
		if !caps[v] {
			return ErrDenied
		}
	}
	if !caps["policy.keybound.v2"] {
		return ErrDenied
	}
	payload := g.Template
	payload.RequiredCapabilities = append([]string(nil), g.Template.RequiredCapabilities...)
	payload.SchemaVersion = 2
	payload.KeyThumbprint = s.Jkt
	if !hasCapability(payload.RequiredCapabilities, "policy.keybound.v2") {
		payload.RequiredCapabilities = append(payload.RequiredCapabilities, "policy.keybound.v2")
	}
	payload.TargetDevice = id
	payload.Revision = s.Revision + 1
	if err := g.setPolicyTimes(&payload, now); err != nil {
		return err
	}
	var configurationFence ApprovalFence
	var configurationSource ConfigurationSource
	var decisionProgram *policy.FailoverProgram
	var measurementContext string
	var subscriptionExpiresMs int64
	if s.ManagedRequired && p.Configurations == nil {
		return ErrConfigurationUnassigned
	}
	if p.Configurations != nil && (!p.DeviceCanary || s.ManagedRequired) {
		prepared, prepareErr := p.Configurations.Prepare(ctx, ConfigurationTarget{Device: id, Owner: s.Owner, Thumbprint: s.Jkt, GrantHash: s.Grant, CurrentRevision: s.Revision, Capabilities: append([]string(nil), request.Capabilities...)}, now)
		if prepareErr != nil {
			if !s.Approved && errors.Is(prepareErr, ErrConfigurationUnassigned) {
				return p.admitIdentity(ctx, s, g, approvalFence, admissionUntil, now.Add(time.Since(started)))
			}
			return prepareErr
		}
		if prepared != nil && hasCapability(prepared.RequiredCapabilities, "overlay.credentials.v1") && p.Brokers == nil {
			return ErrDenied
		}
		if s.ManagedRequired && (prepared == nil || prepared.Source.Revision == 0) {
			return ErrDenied
		}
		if err := applyPreparedConfiguration(&payload, prepared, request.Capabilities, now); err != nil {
			return err
		}
		configurationFence = prepared.Fence
		configurationSource = prepared.Source
		if configurationSource.Revision > 0 && prepared.SubscriptionExpiresMs == prepared.UntilMs {
			subscriptionExpiresMs = prepared.SubscriptionExpiresMs
		}
		if prepared.DecisionProgram != nil {
			if !caps[policy.DecisionBundleCapability] || !prepared.DecisionProgram.Valid() ||
				payload.AlgorithmRevision != policy.ConfirmedFailoverAlgorithm || !hasCapability(payload.RequiredCapabilities, policy.RouteDecision) {
				return ErrDenied
			}
			program := *prepared.DecisionProgram
			decisionProgram = &program
			if prepared.Source.Revision > 0 && !hasCapability(payload.RequiredCapabilities, "overlay.credentials.v1") {
				measurementContext = prepared.MeasurementContext
			}
		}
	}
	var brokerFence ApprovalFence
	if p.Brokers != nil {
		brokerFence, e = p.Brokers.Prepare(ctx, ConfigurationTarget{Device: id, Owner: s.Owner, Thumbprint: s.Jkt, GrantHash: s.Grant, CurrentRevision: s.Revision, Capabilities: request.Capabilities}, g, &payload, now)
		if e != nil {
			return e
		}
	}
	if decisionProgram != nil {
		payload.DecisionBundle, e = policy.IssueFailoverProgram(payload, *decisionProgram, p.KeyID, p.Key)
		if e != nil {
			return e
		}
		payload.RequiredCapabilities = append(payload.RequiredCapabilities, policy.DecisionBundleCapability)
	}
	raw, e := json.Marshal(payload)
	if e != nil {
		return e
	}
	bundle, e := policy.Sign(raw, p.KeyID, p.Key, id, payload.Revision, now)
	if e != nil {
		return e
	}
	// Optional metadata is derived only after this exact recipient-bound policy
	// was signed. Unsupported policies keep ordinary publication unchanged.
	var routeOptions any
	if projected, err := supportdiagnostic.ProjectSignedRouteOptions(bundle, map[string]*ecdsa.PublicKey{p.KeyID: &p.Key.PublicKey}, id, payload.KeyThumbprint, now); err == nil {
		routeOptions = projected
	}
	routeOptionsRaw, e := json.Marshal(routeOptions)
	if e != nil {
		return e
	}
	// Sign optional metadata outside the transaction. An earlier grant, lease or
	// plan cutoff must never become evidence of provider expiry.
	var encryptedExpiry []byte
	if subscriptionExpiresMs > 0 && subscriptionExpiresMs == payload.OfflineUntilMs {
		if witness, err := policy.IssueSubscriptionExpiry(bundle, payload, subscriptionExpiresMs, p.KeyID, p.Key); err == nil {
			encryptedExpiry = p.Store.Seal([]byte(witness), subscriptionExpiryAAD(id, payload.Revision, bundle))
		}
	}
	var encryptedScope []byte
	if measurementContext != "" && !hasCapability(payload.RequiredCapabilities, "overlay.credentials.v1") {
		scope := p.Store.measurementScope(id, s.Jkt, s.Grant, measurementContext)
		if witness, err := policy.IssueMeasurementScope(bundle, payload, scope, p.KeyID, p.Key); err == nil {
			encryptedScope = p.Store.Seal([]byte(witness), measurementAAD(id, payload.Revision, bundle))
		}
	}
	tx, e := p.Store.DB.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	a, e := lockAccount(ctx, tx, s.Owner, now.Unix())
	if e != nil {
		return e
	}
	if e = p.Store.PreviousDevice.checkReplacementAccount(ctx, tx, a); e != nil {
		return e
	}
	if a.Grant != s.Grant {
		return ErrConflict
	}
	if approvalFence != nil {
		if e = approvalFence.Lock(ctx, tx, now); e != nil {
			return e
		}
	}
	if configurationFence != nil {
		if e = configurationFence.Lock(ctx, tx, now); e != nil {
			return e
		}
	}
	var current int64
	var owner, jkt string
	var body []byte
	var managedRequired bool
	e = tx.QueryRowContext(ctx, `SELECT revision,owner,jkt,request_body,active,managed_configuration_required OR publication_source_revision>0
 FROM identity_devices WHERE id=$1 FOR UPDATE`, id).Scan(&current, &owner, &jkt, &body, &active, &managedRequired)
	if e != nil {
		return e
	}
	if !active || current != s.Revision || owner != s.Owner || jkt != s.Jkt || identity.Hash(body) != identity.Hash(s.Raw) || managedRequired != s.ManagedRequired {
		return ErrConflict
	}
	if brokerFence != nil {
		if e = brokerFence.Lock(ctx, tx, now); e != nil {
			return e
		}
	}
	var count int
	if e = tx.QueryRowContext(ctx, `SELECT count(*) FROM identity_devices WHERE owner=$1 AND active`, s.Owner).Scan(&count); e != nil {
		return e
	}
	if count > g.DeviceLimit {
		return ErrDenied
	}
	// Network/key work and row-lock waits cannot extend the original permit or
	// the fresh administrator approval. Repeat the final fence at commit time.
	commitNow := now.Add(time.Since(started))
	if a.Until <= commitNow.Unix() || payload.OfflineUntilMs <= commitNow.UnixMilli() {
		return ErrDenied
	}
	if approvalFence != nil {
		if e = approvalFence.Lock(ctx, tx, commitNow); e != nil {
			return e
		}
	}
	if configurationFence != nil {
		if payload.OfflineUntilMs <= commitNow.UnixMilli() {
			return ErrDenied
		}
		if fence, ok := configurationFence.(subscriptionExpiryFence); ok && len(encryptedExpiry) != 0 {
			var confirmed int64
			confirmed, e = fence.LockWithSubscriptionExpiry(ctx, tx, commitNow)
			if confirmed != subscriptionExpiresMs {
				encryptedExpiry = nil
			}
		} else {
			encryptedExpiry = nil
			e = configurationFence.Lock(ctx, tx, commitNow)
		}
		if e != nil {
			return e
		}
	}
	if brokerFence != nil {
		if e = brokerFence.Lock(ctx, tx, commitNow); e != nil {
			return e
		}
	}
	encrypted := p.Store.Seal([]byte(bundle), "publication/v1/"+id+"/"+formatInt(payload.Revision))
	settings := payload.ConsoleSettings()
	if settings != nil && decisionProgram != nil {
		// This copy was the input to the signed decision envelope above. The
		// existing publication transaction binds the view to that same envelope.
		settings.DecisionProgramRevision = decisionProgram.Revision
	}
	view, e := json.Marshal(settings)
	if e != nil {
		return e
	}
	var sourcePolicyRevision int64
	if configurationSource.Revision > 0 {
		sourcePolicyRevision = payload.Revision
	}
	_, e = tx.ExecContext(ctx, `UPDATE identity_devices SET approved=true,publication=$2,revision=$3,refresh_after=$4,offline_until=$5,publication_error='',retry_after=0,publication_grant_hash=$6,publication_source_policy_revision=$7,publication_source_revision=$8,publication_source_hash=$9,publication_view=CASE WHEN $10::jsonb<>'null'::jsonb
			THEN jsonb_build_object('settings',$10::jsonb,'envelopeHash',encode(sha256($2::bytea),'hex'),'routeDiagnosticOptions',$12::jsonb) END,publication_measurement_scope=$11,publication_subscription_expiry=$13 WHERE id=$1`,
		id, encrypted, payload.Revision, payload.RefreshAfterMs/1000, payload.OfflineUntilMs/1000, s.Grant,
		sourcePolicyRevision, configurationSource.Revision, configurationSource.Hash, view, encryptedScope, routeOptionsRaw, encryptedExpiry)
	if e != nil {
		return e
	}
	return tx.Commit()
}
