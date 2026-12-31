package deviceprovisioning

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
	"github.com/nd4y/syn443-control-plane/internal/supportarchive"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

var configurationObjectID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
var configurationRequestID = regexp.MustCompile(`^[A-Za-z0-9_-]{24,128}$`)
var configurationBodyHash = regexp.MustCompile(`^[0-9a-f]{64}$`)
var errConfigurationReauthentication = errors.Join(enrollment.ErrDenied, catalog.ErrReauthentication)

func configurationTargetShape(kind, id string) bool {
	return configurationObjectID.MatchString(id) && (kind == "template" || kind == "group" || kind == "user" || kind == "device")
}

func validProposalEnvelope(p LayerProposal, now time.Time) bool {
	if !configurationTargetShape(p.TargetKind, p.TargetID) || !configurationObjectID.MatchString(p.DraftID) || p.DraftRevision < 1 || p.DraftRevision > 9007199254740991 || p.ApprovalUntilMs <= now.UnixMilli() || p.ApprovalUntilMs-now.UnixMilli() > 366*24*time.Hour.Milliseconds() || !networkMode(p.Mode) {
		return false
	}
	for _, b := range p.Bundles {
		if !configurationObjectID.MatchString(b.Device) || b.BaseRevision < 0 || b.BaseRevision > 9007199254740991 || b.BaseRevision == 0 && b.BaseHash != "" || b.BaseRevision > 0 && !configurationBodyHash.MatchString(b.BaseHash) {
			return false
		}
	}
	return true
}

func validateProposalShape(ctx context.Context, p LayerProposal, now time.Time) error {
	if !validProposalEnvelope(p, now) {
		return enrollment.ErrDenied
	}
	_, e := effectiveProposalHash(ctx, p)
	return e
}

func validatePublicationProposal(ctx context.Context, p LayerProposal, now time.Time) error {
	if !validProposalEnvelope(p, now) {
		return enrollment.ErrDenied
	}
	e := configuration.ValidateNetworkPlanProposal(ctx, p.Bundles)
	if e != nil && !errors.Is(e, configuration.ErrDNSRuleConflict) {
		return enrollment.ErrDenied
	}
	return e
}

// Original signed administrative input is independently reverified by the
// publisher. Larger portable proposals use the bounded configuration decoder;
// this does not widen the invitation or ordinary identity wire protocol.
func verifyConfigurationReceipt(ctx context.Context, verifier invitation.Verifier, receipt invitation.Receipt, origin, acr string, now time.Time) (string, invitation.Envelope, int64, error) {
	var envelope invitation.Envelope
	if ctx == nil || verifier == nil || len(receipt.Body) > 262144 || receipt.URI != origin+"/v1/control/action" || receipt.AcceptedAt > now.Unix() || receipt.AcceptedAt < now.Unix()-180 || len(receipt.Token) < 24 || len(receipt.Token) > 16384 || identity.DecodeConfiguration(receipt.Body, &envelope) != nil || !configurationVersion(envelope.Version, envelope.Action) || !configurationRequestID.MatchString(envelope.RequestID) {
		return "", envelope, 0, enrollment.ErrDenied
	}
	requiresFreshMFA := true
	switch envelope.Action {
	case "configuration.inventory.get", "configuration.devices.list", "configuration.users.list", "configuration.runtime.get", revocationReadAction, "configuration.layers.drafts.list", "configuration.protocol.get", rolloutPreflightAction:
		requiresFreshMFA = false
	case "configuration.preview.request", "configuration.publish", "configuration.request.get", "configuration.layers.draft.get", "configuration.layers.draft.put", "configuration.layers.draft.discard", "configuration.history.get":
	case revocationApplyAction:
		if len(receipt.Body) > 1024 {
			return "", envelope, 0, enrollment.ErrDenied
		}
	case promotionPrepareAction:
	case diagnosticWindowCreate, diagnosticWindowGet, diagnosticWindowCancel, diagnosticWindowResultRead:
	case supportstatus.RequestGrant, supportstatus.GetGrant, supportstatus.CancelGrant, supportstatus.ReadResultGrant:
	case supportstatus.ReconnectRequestGrant:
		if len(receipt.Body) > maxSupportStatusOperatorBody {
			return "", envelope, 0, enrollment.ErrDenied
		}
	default:
		return "", envelope, 0, enrollment.ErrDenied
	}
	return verifyConfigurationReceiptPrincipal(ctx, verifier, receipt, envelope, acr, now, requiresFreshMFA)
}

// Callers first validate their own closed purpose, envelope and receipt bounds.
// This shared primitive authenticates only the original principal and proof;
// it neither grants an action nor changes the existing action allowlist.
func verifyConfigurationReceiptPrincipal(ctx context.Context, verifier invitation.Verifier, receipt invitation.Receipt,
	envelope invitation.Envelope, acr string, now time.Time, requiresFreshMFA bool) (string, invitation.Envelope, int64, error) {
	p, e := verifier.Verify(ctx, receipt.Token, now)
	if e != nil || !p.HasScope("syn443.control") || p.Expires <= now.Unix() {
		return "", envelope, 0, enrollment.ErrDenied
	}
	authorityUntil := min(p.Expires, receipt.AcceptedAt+180)
	mfaUntil := p.ControlMFAUntil(acr, now)
	proof, e := identity.VerifyProof(receipt.Proof, identity.ProofContext{Method: "POST", URI: receipt.URI, Token: receipt.Token, BodyHash: identity.Hash(receipt.Body), Now: time.Unix(receipt.AcceptedAt, 0)})
	if e != nil || proof.Thumbprint != p.Thumbprint {
		return "", envelope, 0, enrollment.ErrDenied
	}
	actor := identity.Hash([]byte(p.Issuer + "\x00" + p.Subject))
	if requiresFreshMFA {
		if mfaUntil <= now.Unix() {
			return actor, envelope, authorityUntil, errConfigurationReauthentication
		}
		authorityUntil = min(authorityUntil, mfaUntil)
	}
	return actor, envelope, authorityUntil, nil
}

type ConfigurationRequestView struct {
	ID     string          `json:"id"`
	State  string          `json:"state"`
	Error  string          `json:"error,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
}

func (ConfigurationRequestView) String() string   { return "ConfigurationRequest([redacted])" }
func (ConfigurationRequestView) GoString() string { return "ConfigurationRequest([redacted])" }

// ConfigurationControl queues original receipts only. It has no signing key or
// head mutation method. A response describes queue state, never VPN activation.
type ConfigurationControl struct {
	Store                       *enrollment.Store
	Verifier                    invitation.Verifier
	Origin, AssuranceACR        string
	ConfigurationRequestVersion int
	SupportStatus               SupportStatusOperatorBackend
	SupportReconnect            ReconnectOperatorBackend
	SupportArchive              ArchiveOperatorBackend
	SupportRouteDiagnostic      RouteDiagnosticOperatorBackend
	LocalTrialAdmission         *LocalTrialAdmissionControl
	localTrialPreflight         *localTrialProtocolOwner
	localTrialPreparation       *localTrialPreparation
	localTrialLaunch            *localTrialLaunchDeclaration
}

func (*ConfigurationControl) String() string   { return "ConfigurationControl([redacted])" }
func (*ConfigurationControl) GoString() string { return "ConfigurationControl([redacted])" }

// Adapter for the catalog HTTP boundary. Internal receipt/SQL details never
// become response text, and no unknown action gains a generic callback route.
func (c *ConfigurationControl) ControlAction(ctx context.Context, token, proof string, raw []byte, now time.Time) (any, error) {
	v, e := c.Dispatch(ctx, token, proof, raw, now)
	switch {
	case e == nil:
		return v, nil
	case errors.Is(e, catalog.ErrQuota):
		return nil, catalog.ErrQuota
	case errors.Is(e, catalog.ErrReauthentication):
		return nil, catalog.ErrReauthentication
	case errors.Is(e, catalog.ErrDiagnosticResultUnavailable):
		return nil, catalog.ErrDiagnosticResultUnavailable
	case errors.Is(e, configuration.ErrDNSRuleConflict):
		return nil, catalog.ErrInvalid
	case errors.Is(e, enrollment.ErrDenied):
		return nil, catalog.ErrDenied
	case errors.Is(e, enrollment.ErrConflict):
		return nil, catalog.ErrConflict
	default:
		return nil, catalog.ErrUnavailable
	}
}

type configurationPublishInput struct {
	PreviewID string `json:"previewId"`
	Ticket    string `json:"ticket"`
}
type configurationPreviewInput struct {
	Proposal LayerProposal `json:"proposal"`
}

func configurationRequestAAD(id string) string { return "configuration-request/v1/" + id }

type configurationHistoryRequest struct {
	ID                        string          `json:"id"`
	Revision                  int64           `json:"revision"`
	Hash                      string          `json:"hash"`
	IncludePrevious           json.RawMessage `json:"includePrevious,omitempty"`
	IncludePublication        json.RawMessage `json:"includePublication,omitempty"`
	IncludePublicationComment json.RawMessage `json:"includePublicationComment,omitempty"`
}

func decodeConfigurationHistory(raw json.RawMessage) (configurationHistoryRequest, error) {
	var input configurationHistoryRequest
	if identity.DecodeConfiguration(raw, &input) != nil || !configurationObjectID.MatchString(input.ID) ||
		input.Revision < 1 || input.Revision > 9007199254740991 || !configurationBodyHash.MatchString(input.Hash) ||
		(input.IncludePrevious != nil && string(input.IncludePrevious) != "true") ||
		(input.IncludePublication != nil && string(input.IncludePublication) != "true") ||
		(input.IncludePublicationComment != nil && (input.IncludePublication == nil || string(input.IncludePublicationComment) != "true")) {
		return configurationHistoryRequest{}, enrollment.ErrDenied
	}
	return input, nil
}

// An omitted cursor and an empty cursor both start a new page. An explicit
// prefix must be nonempty. Each inventory enforces its own identifier bounds.
func inventoryPage(after, prefix json.RawMessage) (string, string, bool) {
	var cursor, search string
	if after != nil && (string(after) == "null" || json.Unmarshal(after, &cursor) != nil) ||
		prefix != nil && (json.Unmarshal(prefix, &search) != nil || search == "") {
		return "", "", false
	}
	return cursor, search, true
}

func (c *ConfigurationControl) Dispatch(ctx context.Context, token, proof string, raw []byte, now time.Time) (any, error) {
	started := time.Now()
	current := func() time.Time { return now.Add(time.Since(started)) }
	if c == nil || c.Store == nil {
		return nil, enrollment.ErrDenied
	}
	if e := ConfigurationRuntimeRole(ctx, c.Store.DB, false); e != nil {
		return nil, e
	}
	receipt := invitation.Receipt{Token: token, Proof: proof, URI: c.Origin + "/v1/control/action", Body: append([]byte(nil), raw...), AcceptedAt: now.Unix()}
	actor, envelope, authorityUntil, e := verifyConfigurationReceipt(ctx, c.Verifier, receipt, c.Origin, c.AssuranceACR, now)
	_, trialErr := localtrial.DecodeAdmissionEnvelope(raw)
	if c.LocalTrialAdmission != nil && trialErr == nil {
		defer clear(receipt.Body)
		return c.requestLocalTrialAdmission(ctx, receipt, current)
	}
	if c.SupportRouteDiagnostic != nil && envelope.Action == contract.RequestGrant {
		defer clear(receipt.Body)
		return c.requestRouteDiagnostic(ctx, receipt, current)
	}
	if c.SupportArchive != nil && envelope.Action == supportarchive.RequestGrant {
		defer clear(receipt.Body)
		return c.requestArchive(ctx, receipt, current)
	}
	if c.SupportArchive != nil && envelope.Action == supportarchive.GetGrant {
		defer clear(receipt.Body)
		return c.getArchive(ctx, receipt, current)
	}
	if supportstatus.IsAdminGrant(envelope.Action) && (e == nil || errors.Is(e, catalog.ErrReauthentication)) {
		return c.supportStatusOperator(ctx, actor, envelope, authorityUntil, current, receipt, e == nil)
	}
	if envelope.Action == supportstatus.ReconnectRequestGrant && (e == nil || errors.Is(e, catalog.ErrReauthentication)) {
		return c.supportReconnectOperator(ctx, actor, envelope, authorityUntil, current, receipt, e == nil)
	}
	if envelope.Action == revocationApplyAction && (e == nil || errors.Is(e, catalog.ErrReauthentication)) {
		defer clear(receipt.Body)
		return c.applyRevocation(ctx, actor, envelope, authorityUntil, current, identity.Hash(receipt.Body), e == nil)
	}
	if e != nil {
		if errors.Is(e, catalog.ErrReauthentication) {
			if envelope.Action == diagnosticWindowResultRead {
				if _, denied := c.diagnosticResult(ctx, actor, envelope, authorityUntil, current, false); denied != nil {
					return nil, denied
				}
				return nil, e
			}
			if diagnosticWindowAction(envelope.Action) {
				if _, denied := c.diagnosticWindow(ctx, actor, envelope, authorityUntil, now, nil); denied != nil {
					return nil, denied
				}
				return nil, e
			}
			if denied := c.reauthenticationAuthority(ctx, actor, envelope, authorityUntil, now); denied != nil {
				return nil, denied
			}
		}
		return nil, e
	}
	if envelope.Action == diagnosticWindowResultRead {
		return c.diagnosticResult(ctx, actor, envelope, authorityUntil, current, true)
	}
	if diagnosticWindowAction(envelope.Action) {
		return c.diagnosticWindow(ctx, actor, envelope, authorityUntil, now, &receipt)
	}
	if envelope.Action == "configuration.protocol.get" {
		return c.protocolInformation(ctx, envelope.Payload, authorityUntil, func() time.Time { return now.Add(time.Since(started)) })
	}
	if envelope.Action == promotionPrepareAction {
		var input promotionPrepareInput
		if len(raw) > 4096 || identity.DecodeConfiguration(envelope.Payload, &input) != nil || !input.valid() {
			return nil, enrollment.ErrDenied
		}
		return c.preparePromotion(ctx, actor, envelope.RequestID, input, authorityUntil, current())
	}
	if envelope.Action == rolloutPreflightAction {
		var input rolloutPreflightInput
		if len(raw) > 1024 || identity.DecodeConfiguration(envelope.Payload, &input) != nil {
			return nil, enrollment.ErrDenied
		}
		return c.rolloutPreflight(ctx, actor, envelope.RequestID, input, authorityUntil, now)
	}
	if envelope.Action == "configuration.layers.drafts.list" {
		var input struct {
			TargetKind string `json:"targetKind"`
			TargetID   string `json:"targetId"`
		}
		if identity.DecodeConfiguration(envelope.Payload, &input) != nil || !configurationTargetShape(input.TargetKind, input.TargetID) {
			return nil, enrollment.ErrDenied
		}
		return c.draftInventory(ctx, actor, input.TargetKind, input.TargetID, authorityUntil, now)
	}
	if envelope.Action == revocationReadAction {
		var input struct {
			ID string `json:"id"`
		}
		if identity.DecodeConfiguration(envelope.Payload, &input) != nil || !configurationObjectID.MatchString(input.ID) {
			return nil, enrollment.ErrDenied
		}
		return c.revocationStatus(ctx, actor, input.ID, envelope.RequestID, authorityUntil, current)
	}
	if envelope.Action == "configuration.runtime.get" {
		var input struct {
			ID                   string          `json:"id"`
			IncludeSelectedRoute json.RawMessage `json:"includeSelectedRoute"`
		}
		if identity.DecodeConfiguration(envelope.Payload, &input) != nil || !configurationObjectID.MatchString(input.ID) {
			return nil, enrollment.ErrDenied
		}
		include := string(input.IncludeSelectedRoute)
		if include != "" && include != "true" && include != "false" {
			return nil, enrollment.ErrDenied
		}
		return c.runtimeObservation(ctx, actor, input.ID, envelope.RequestID, authorityUntil, now, include == "true")
	}
	if envelope.Action == "configuration.layers.draft.get" {
		var input struct {
			ID string `json:"id"`
		}
		if identity.DecodeConfiguration(envelope.Payload, &input) != nil || !configurationObjectID.MatchString(input.ID) {
			return nil, enrollment.ErrDenied
		}
		return c.getDraft(ctx, actor, input.ID, authorityUntil, now)
	}
	if envelope.Action == "configuration.layers.draft.discard" {
		var input ConfigurationDraftDiscard
		if identity.DecodeConfiguration(envelope.Payload, &input) != nil {
			return nil, enrollment.ErrDenied
		}
		return c.discardDraftVersion(ctx, actor, envelope.RequestID, configurationHash(raw), input, authorityUntil, now, envelope.Version)
	}
	if envelope.Action == "configuration.layers.draft.put" {
		draft, promotion, err := decodeConfigurationDraftPut(envelope.Payload)
		if err != nil {
			return nil, enrollment.ErrDenied
		}
		return c.putDraftVersionGuarded(ctx, actor, envelope.RequestID, configurationHash(raw), draft, promotion, authorityUntil, now, envelope.Version)
	}
	if envelope.Action == "configuration.inventory.get" {
		var input struct {
			ID                            string          `json:"id"`
			IncludeReportExpiry           json.RawMessage `json:"includeReportExpiry"`
			IncludeRouteDiagnosticOptions json.RawMessage `json:"includeRouteDiagnosticOptions"`
		}
		if identity.DecodeConfiguration(envelope.Payload, &input) != nil || !configurationObjectID.MatchString(input.ID) {
			return nil, enrollment.ErrDenied
		}
		if input.IncludeReportExpiry != nil && string(input.IncludeReportExpiry) != "true" {
			return nil, enrollment.ErrDenied
		}
		if input.IncludeRouteDiagnosticOptions != nil {
			if string(input.IncludeRouteDiagnosticOptions) != "true" || c.SupportRouteDiagnostic == nil {
				return nil, enrollment.ErrDenied
			}
			return c.inventorySelected(ctx, actor, input.ID, 0, "", input.IncludeReportExpiry != nil, publicationOmitted, true, authorityUntil, now)
		}
		return c.inventory(ctx, actor, input.ID, input.IncludeReportExpiry != nil, authorityUntil, now)
	}
	if envelope.Action == "configuration.users.list" {
		var input struct {
			After  json.RawMessage `json:"after"`
			Prefix json.RawMessage `json:"prefix"`
		}
		if identity.DecodeConfiguration(envelope.Payload, &input) != nil {
			return nil, enrollment.ErrDenied
		}
		after, prefix, ok := inventoryPage(input.After, input.Prefix)
		if !ok {
			return nil, enrollment.ErrDenied
		}
		return c.userInventory(ctx, actor, after, prefix, envelope.RequestID, authorityUntil, current())
	}
	if envelope.Action == "configuration.devices.list" {
		var input struct {
			After               json.RawMessage `json:"after"`
			Prefix              json.RawMessage `json:"prefix"`
			Owner               json.RawMessage `json:"owner"`
			IncludeReportExpiry json.RawMessage `json:"includeReportExpiry"`
		}
		if identity.DecodeConfiguration(envelope.Payload, &input) != nil {
			return nil, enrollment.ErrDenied
		}
		after, prefix, ok := inventoryPage(input.After, input.Prefix)
		if !ok || input.IncludeReportExpiry != nil && string(input.IncludeReportExpiry) != "true" {
			return nil, enrollment.ErrDenied
		}
		if input.Owner != nil {
			var owner string
			if json.Unmarshal(input.Owner, &owner) != nil || owner == "" {
				return nil, enrollment.ErrDenied
			}
			return c.deviceInventoryForOwner(ctx, actor, after, prefix, owner, envelope.RequestID, input.IncludeReportExpiry != nil, authorityUntil, current())
		}
		return c.deviceInventory(ctx, actor, after, prefix, envelope.RequestID, input.IncludeReportExpiry != nil, authorityUntil, now)
	}
	if envelope.Action == "configuration.history.get" {
		input, err := decodeConfigurationHistory(envelope.Payload)
		if err != nil {
			return nil, err
		}
		publicationDetails := publicationOmitted
		switch {
		case input.IncludePublicationComment != nil:
			publicationDetails = publicationWithComment
		case input.IncludePublication != nil:
			publicationDetails = publicationFacts
		}
		view, err := c.inventoryAt(ctx, actor, input.ID, input.Revision, input.Hash, false, publicationDetails, authorityUntil, now)
		if err != nil {
			return nil, err
		}
		if input.IncludePrevious != nil && view.Revision > 1 {
			if !configurationBodyHash.MatchString(view.baseHash) {
				return nil, enrollment.ErrUnavailable
			}
			view.Previous = &ConfigurationRevision{Revision: view.Revision - 1, Hash: view.baseHash}
		}
		return view, nil
	}
	if envelope.Action == "configuration.request.get" {
		var input struct {
			ID string `json:"id"`
		}
		if identity.DecodeConfiguration(envelope.Payload, &input) != nil || !configurationRequestID.MatchString(input.ID) {
			return nil, enrollment.ErrDenied
		}
		return c.get(ctx, actor, input.ID, authorityUntil, now)
	}
	kind, id := "", ""
	var admissionErr error
	if envelope.Action == "configuration.preview.request" {
		var input configurationPreviewInput
		if identity.DecodeConfiguration(envelope.Payload, &input) != nil {
			return nil, enrollment.ErrDenied
		}
		admissionErr = validatePublicationProposal(ctx, input.Proposal, now)
		if admissionErr != nil && !errors.Is(admissionErr, configuration.ErrDNSRuleConflict) {
			return nil, admissionErr
		}
		kind, id = input.Proposal.TargetKind, input.Proposal.TargetID
	} else {
		input, _, decodeErr := decodeConfigurationPublish(envelope.Payload)
		if decodeErr != nil {
			return nil, enrollment.ErrDenied
		}
		var protected []byte
		var ticket string
		if e = c.Store.DB.QueryRowContext(ctx, `SELECT body,ticket FROM managed_configuration_previews WHERE id=$1 AND actor=$2`, input.PreviewID, actor).Scan(&protected, &ticket); e != nil || input.Ticket != ticket {
			return nil, enrollment.ErrDenied
		}
		body, e := c.Store.Open(protected, layerProposalAAD(input.PreviewID))
		var proposal LayerProposal
		if e != nil || identity.DecodeConfiguration(body, &proposal) != nil {
			return nil, enrollment.ErrUnavailable
		}
		kind, id = proposal.TargetKind, proposal.TargetID
	}
	switch kind {
	case "template", "group", "user", "device":
	default:
		return nil, enrollment.ErrDenied
	}
	if !configurationObjectID.MatchString(id) {
		return nil, enrollment.ErrDenied
	}
	return c.queue(ctx, actor, kind, id, envelope, receipt, authorityUntil, now, admissionErr)
}

func (c *ConfigurationControl) queue(ctx context.Context, actor, kind, target string, envelope invitation.Envelope, receipt invitation.Receipt, authorityUntil int64, now time.Time, admissionErr error) (ConfigurationRequestView, error) {
	started := time.Now()
	current := func() time.Time { return now.Add(time.Since(started)) }
	result := ConfigurationRequestView{ID: identity.Hash([]byte(actor + "\x00" + envelope.RequestID))}
	tx, e := c.Store.DB.BeginTx(ctx, nil)
	if e != nil {
		return result, enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	action := "configuration.preview"
	if envelope.Action == "configuration.publish" {
		action = "configuration.publish"
	}
	grantUntil, e := layerACLUntil(ctx, tx, actor, action, kind, target, current().Unix())
	if e != nil {
		return result, e
	}
	if _, e = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "configuration-requests/"+actor); e != nil {
		return result, enrollment.ErrUnavailable
	}
	hash := configurationHash(receipt.Body)
	wantOperation := configurationOperation{Actor: actor, Request: envelope.RequestID, Action: envelope.Action, Hash: hash, Version: envelope.Version, Kind: kind, Target: target, Disposition: "recorded", EffectID: result.ID}
	previousOperation, e := operationAdmission(ctx, tx, wantOperation)
	if e != nil {
		return result, e
	}
	var previous string
	var priorResult []byte
	e = tx.QueryRowContext(ctx, `SELECT body_hash,state,error_code,result FROM managed_configuration_requests WHERE id=$1 AND actor=$2`, result.ID, actor).Scan(&previous, &result.State, &result.Error, &priorResult)
	if e == nil {
		if previous != hash {
			return result, enrollment.ErrConflict
		}
		if current().Unix() >= authorityUntil {
			return result, enrollment.ErrDenied
		}
		if e = layerACL(ctx, tx, actor, action, kind, target, current().Unix()); e != nil {
			return result, e
		}
		if current().Unix() >= authorityUntil {
			return result, enrollment.ErrDenied
		}
		result.Result = append(json.RawMessage(nil), priorResult...)
		if e = tx.Commit(); e != nil {
			return result, enrollment.ErrUnavailable
		}
		return result, nil
	}
	if e != sql.ErrNoRows {
		return result, enrollment.ErrUnavailable
	}
	if previousOperation != nil {
		return result, enrollment.ErrConflict
	}
	// Exact older receipts remain replayable; only new jobs must satisfy the
	// current selector admission check.
	if admissionErr != nil {
		if current().Unix() >= min(authorityUntil, grantUntil) {
			return result, enrollment.ErrDenied
		}
		return result, admissionErr
	}
	var total, pending int
	if e = tx.QueryRowContext(ctx, `SELECT count(*),count(*) FILTER(WHERE state IN('queued','running')) FROM managed_configuration_requests WHERE actor=$1`, actor).Scan(&total, &pending); e != nil {
		return result, enrollment.ErrUnavailable
	}
	if total >= 256 || pending >= 64 {
		return result, enrollment.ErrDenied
	}
	protected, e := json.Marshal(receipt)
	if e != nil || len(protected) > 524288 {
		return result, enrollment.ErrDenied
	}
	deadline := time.Unix(receipt.AcceptedAt+180, 0).UnixMilli()
	if current().UnixMilli() >= deadline || current().Unix() >= authorityUntil {
		return result, enrollment.ErrDenied
	}
	if e = operationInsert(ctx, tx, wantOperation, current()); e != nil {
		return result, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO managed_configuration_requests(id,actor,request_id,action,target_kind,target_id,created_ms,deadline_ms,body_hash,receipt) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, result.ID, actor, envelope.RequestID, envelope.Action, kind, target, now.UnixMilli(), deadline, hash, c.Store.Seal(protected, configurationRequestAAD(result.ID))); e != nil {
		return result, enrollment.ErrUnavailable
	}
	if e = layerACL(ctx, tx, actor, action, kind, target, current().Unix()); e != nil {
		return result, e
	}
	if current().Unix() >= authorityUntil {
		return result, enrollment.ErrDenied
	}
	if e = tx.Commit(); e != nil {
		return result, enrollment.ErrUnavailable
	}
	result.State = "queued"
	return result, nil
}

func (c *ConfigurationControl) get(ctx context.Context, actor, id string, authorityUntil int64, now time.Time) (ConfigurationRequestView, error) {
	started := time.Now()
	current := func() time.Time { return now.Add(time.Since(started)) }
	tx, e := c.Store.DB.BeginTx(ctx, nil)
	if e != nil {
		return ConfigurationRequestView{}, enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	r := ConfigurationRequestView{ID: id}
	var kind, target, action string
	var rawResult []byte
	if e = tx.QueryRowContext(ctx, `SELECT target_kind,target_id,action,state,error_code,result FROM managed_configuration_requests WHERE id=$1 AND actor=$2`, id, actor).Scan(&kind, &target, &action, &r.State, &r.Error, &rawResult); e != nil {
		return r, enrollment.ErrDenied
	}
	grantUntil, e := layerACLUntil(ctx, tx, actor, "configuration.requests.read", kind, target, current().Unix())
	if e != nil {
		return r, e
	}
	r.Result = append(json.RawMessage(nil), rawResult...)
	if r.State == "rejected" && r.Error == "configuration_denied" && rawResult == nil && catalog.ConfigurationRejectionRequested(ctx) {
		unsupported, until, err := unsupportedChainReview(ctx, tx, actor, id, action, kind, target, current().Unix())
		if err != nil {
			return r, err
		}
		if unsupported {
			r.Error = "unsupported"
			grantUntil = min(grantUntil, until)
		}
	}
	if action == "configuration.preview.request" && r.State == "ready" && catalog.ConfigurationReviewRequested(ctx) {
		review, e := c.webReview(ctx, tx, actor, r, kind, target, current)
		if e != nil {
			return r, e
		}
		if len(review) > 0 {
			r.Result = review
		}
	}
	if current().Unix() >= min(authorityUntil, grantUntil) {
		return r, enrollment.ErrDenied
	}
	if e = tx.Commit(); e != nil {
		return r, enrollment.ErrUnavailable
	}
	return r, nil
}
