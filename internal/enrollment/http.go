package enrollment

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

const acceptSubscriptionExpiry = "X-SYN443-Accept-Subscription-Expiry"
const subscriptionExpiryHeader = "X-SYN443-Subscription-Expiry"
const acceptAdaptiveXMux = "X-SYN443-Accept-Adaptive-XMux"
const acceptCellularDetection = "X-SYN443-Accept-Cellular-Detection"
const acceptRestrictedNetBird = "X-SYN443-Accept-NetBird-Restricted"
const acceptHTTPSBody = "X-SYN443-Accept-HTTPS-Body"
const acceptExtendedCapabilities = "X-SYN443-Accept-Extended-Capabilities"
const deviceCapabilitySchemaHeader = "X-SYN443-Device-Capability-Schema"

func acceptedFeature(r *http.Request, header string) bool {
	values := r.Header.Values(header)
	return len(values) == 1 && values[0] == "1"
}

// A device downgrade can retain server-side approval for a newer client.
// Require its current reader to understand every marked representation.
func acceptsPolicyRepresentation(r *http.Request, required []string) bool {
	for _, marker := range [...]struct{ capability, header string }{
		{policy.RouteXHTTPXMux, acceptAdaptiveXMux},
		{policy.CellularDetectionCapability, acceptCellularDetection},
		{policy.NetBirdRestricted, acceptRestrictedNetBird},
		{policy.RouteHTTPSBody, acceptHTTPSBody},
	} {
		if hasCapability(required, marker.capability) && !acceptedFeature(r, marker.header) {
			return false
		}
	}
	return true
}

// Availability negotiation is distinct from the feature opt-ins on policy
// delivery. A reader can understand a larger inventory without saying that
// a particular overlay can start.
func extendedCapabilityReader(r *http.Request) bool {
	return acceptedFeature(r, acceptHTTPSBody) && acceptedFeature(r, acceptExtendedCapabilities)
}

func capabilityReceipt(r *http.Request, token, uri string, now time.Time) CapabilityReceipt {
	return CapabilityReceipt{
		legacyRead: r.Method == http.MethodGet && !acceptedFeature(r, acceptHTTPSBody),
		extended:   extendedCapabilityReader(r),
		Token:      token, Proof: r.Header.Get("DPoP"), URI: uri, AcceptedAt: now.Unix(),
	}
}

func deviceCapabilitySchema(r *http.Request) string {
	if r.URL != nil && r.URL.Path == "/v1/device/capabilities" && extendedCapabilityReader(r) {
		return "22/19"
	}
	if acceptedFeature(r, acceptHTTPSBody) {
		return "19/16"
	}
	return "18/15"
}

var errClientCapabilityRequired = errors.New("client capability required")

type Verifier interface {
	Verify(context.Context, string, time.Time) (identity.Principal, error)
}
type InvitationActions interface {
	Dispatch(context.Context, string, []byte, string, time.Time) (any, error)
}

type API struct {
	Invitations           InvitationActions
	ControlPanelDiscovery bool
	TelemetryStore        *Store
	ExternalTelemetry     bool
	DeviceFetch           *catalog.Store
	// Empty disables addressed credential delivery. Set only from owner configuration.
	OverlayServiceID string
	Store            *Store
	Verifier         Verifier
	Origin           string
	Roots            map[string]*ecdsa.PublicKey
	Clock            func() time.Time
	requests         requestAdmission
	refreshLog       *sessionRefreshLog
	uploads          requestAdmission
	chatSlots        chan struct{}
	deviceFetchSlots chan struct{}
	ChatEnabled      bool
	ChatVerifier     Verifier
	ChatWebOrigin    string
	// Nil by default: no owner/env wiring or production capability is added here.
	supportStatus           supportStatusDeviceBackend
	supportReconnect        supportReconnectDeviceBackend
	supportArchive          *supportArchiveDevice
	archiveDownload         archiveDownloadEndpoint
	assignedRouteDiagnostic *assignedRouteDevice
	localTrialWitness       *localTrialWitnessRuntime
	localTrialDelivery      *localTrialDeliveryRuntime
}
type bucket struct {
	minute int64
	count  int
}

type requestAdmission struct {
	mu      sync.Mutex
	buckets map[string]bucket
	slots   chan struct{}
}

func newAdmission(concurrent int) requestAdmission {
	return requestAdmission{buckets: make(map[string]bucket), slots: make(chan struct{}, concurrent)}
}

func NewAPI(store *Store, verifier Verifier, origin string, roots map[string]*ecdsa.PublicKey, fixture bool) (*API, error) {
	u, e := url.Parse(origin)
	if e != nil || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery || u.Host == "" || u.Scheme != "https" && !(fixture && u.Scheme == "http" && u.Hostname() == "127.0.0.1" && u.Port() != "") || len(roots) == 0 || len(roots) > 4 {
		return nil, identity.ErrInvalid
	}
	return &API{
		Store: store, Verifier: verifier, Origin: origin, Roots: roots, Clock: time.Now,
		requests: newAdmission(16), uploads: newAdmission(telemetryConnections),
		chatSlots: make(chan struct{}, 2), deviceFetchSlots: make(chan struct{}, 2),
	}, nil
}
func (a *requestAdmission) admit(ip string, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	minute := now.Unix() / 60
	for k, b := range a.buckets {
		if b.minute < minute-1 {
			delete(a.buckets, k)
		}
	}
	b, exists := a.buckets[ip]
	if !exists && len(a.buckets) >= 512 {
		return false
	}
	if b.minute != minute {
		b = bucket{minute: minute}
	}
	b.count++
	a.buckets[ip] = b
	return b.count <= 120
}

func (a *requestAdmission) acquire(w http.ResponseWriter, r *http.Request, now time.Time, retry string) bool {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		failure(w, identity.ErrInvalid)
		return false
	}
	if !a.admit(ip, now) {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "rate_limited", http.StatusTooManyRequests)
		return false
	}
	select {
	case a.slots <- struct{}{}:
		return true
	default:
		if retry != "" {
			w.Header().Set("Retry-After", retry)
		}
		http.Error(w, "capacity_unavailable", http.StatusServiceUnavailable)
		return false
	}
}

func requestToken(r *http.Request) (string, error) {
	if len(r.Header.Values("Authorization")) != 1 || len(r.Header.Values("DPoP")) != 1 {
		return "", identity.ErrInvalid
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "DPoP ")
	if !ok || len(token) < 24 || len(token) > 16384 {
		return "", identity.ErrInvalid
	}
	return token, nil
}

func boundRequestProof(r *http.Request, publicURI, token string, body []byte, now time.Time) (identity.Proof, error) {
	hash := ""
	if r.Method == http.MethodPost {
		hash = identity.Hash(body)
	}
	return identity.RequestProof(r.Header.Get("DPoP"), identity.ProofContext{Method: r.Method, URI: publicURI, Token: token, BodyHash: hash, Now: now})
}
func failure(w http.ResponseWriter, err error) {
	code, status := "temporarily_unavailable", http.StatusServiceUnavailable
	var nonce NonceRequired
	switch {
	case errors.As(err, &nonce):
		code, status = "use_dpop_nonce", 401
		w.Header().Set("DPoP-Nonce", nonce.Value)
		w.Header().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce"`)
	case errors.Is(err, identity.ErrInvalid):
		code, status = "identity_invalid", 401
	case errors.Is(err, ErrDenied):
		code, status = "access_denied", 403
	case errors.Is(err, ErrCapabilitiesUpdate):
		code, status = "capabilities_update_required", 409
	case errors.Is(err, errClientCapabilityRequired):
		code, status = "client_capability_required", 409
	case errors.Is(err, ErrConflict):
		code, status = "idempotency_conflict", 409
	case errors.Is(err, ErrReplay):
		code, status = "proof_replayed", 401
	case errors.Is(err, ErrReuse):
		code, status = "session_reuse", 401
	case errors.Is(err, ErrPending):
		code, status = "provisioning_pending", 202
		w.Header().Set("Retry-After", "2")
	case errors.Is(err, ErrReauth):
		code, status = "reauthentication_required", 409
	}
	if refresh, ok := w.(*refreshResponse); ok {
		refresh.code = code
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"code": code})
}
func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if len(r.URL.RawQuery) > 0 || r.URL.ForceQuery || r.URL.RawPath != "" || r.URL.Fragment != "" {
		http.NotFound(w, r)
		return
	}
	path := r.URL.Path
	if path == SupportArchiveDownloadPath {
		if a.archiveDownload == nil || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		a.serveSupportArchiveDownload(w, r)
		return
	}
	if a.supportArchive != nil && r.Method == http.MethodPost &&
		(path == supportArchiveUploadPath || path == supportArchiveOfferPath || path == supportArchiveAuthorityPath) {
		a.serveSupportArchiveDevice(w, r)
		return
	}
	if strings.HasPrefix(path, "/v1/chat/") || strings.HasPrefix(path, "/v1/admin/chat/") {
		a.chatHTTP(w, r)
		return
	}
	isOverlay := a.OverlayServiceID != "" && (path == "/v1/device/overlay/fetch" || path == "/v1/device/overlay/consume")
	isCapabilities := path == "/v1/device/capabilities" || path == "/v1/devices/capabilities"
	isActivation := path == activationStatusPath && r.Method == "POST"
	isRuntime := path == runtimeObservationPath && r.Method == "POST"
	isDiagnosticResult := path == diagnosticResultPath && r.Method == http.MethodPost
	isSupportStatus := a.supportStatus != nil && supportStatusDevicePath(path) && r.Method == http.MethodPost
	isSupportReconnect := a.supportReconnect != nil && supportReconnectDevicePath(path) && r.Method == http.MethodPost
	isAssignedRoute := a.assignedRouteDiagnostic != nil && assignedRouteDevicePath(path) && r.Method == http.MethodPost
	isLocalTrialDelivery := a.localTrialDelivery != nil && (path == localTrialDeviceDeliveryPath || path == localTrialDeviceReviewPath) && r.Method == http.MethodPost
	isLocalTrialWitness := a.localTrialWitness != nil && path == localTrialDeviceWitnessPath && r.Method == http.MethodPost
	isControlPanel := a.ControlPanelDiscovery && path == controlPanelPath && r.Method == "GET"
	if a.TelemetryStore != nil && path == telemetryPath && r.Method == http.MethodPost {
		serveTelemetry(w, r, a.TelemetryStore, a.Origin, a.Clock, &a.uploads)
		return
	}
	fetchV2 := path == deviceFetchV2ClaimPath || path == deviceFetchV2ResultPath
	isFetchClaim := a.DeviceFetch != nil && (path == deviceFetchClaimPath || path == deviceFetchV2ClaimPath) && r.Method == "GET"
	isFetchResult := a.DeviceFetch != nil && (path == deviceFetchResultPath || path == deviceFetchV2ResultPath) && r.Method == "POST"
	isInvite := path == "/v1/invitations/time" || path == "/v1/invitations/claim" || path == "/v1/invitations/status" || path == "/v1/invitations/complete" || path == "/v1/invitations/abandon"
	isRefresh := path == sessionRefreshPath && r.Method == http.MethodPost
	allowed := isCapabilities && (r.Method == "GET" || r.Method == "POST") || isOverlay && r.Method == "POST" || isInvite && a.Invitations != nil && (r.Method == "POST" && path != "/v1/invitations/time" || r.Method == "GET" && path == "/v1/invitations/time") || isRefresh || r.Method == "POST" && (path == "/v1/devices/enroll" || path == "/v1/identity/devices/revoke" || path == "/v1/device/revoke") || r.Method == "GET" && path == "/v1/device/policy"
	if !allowed && !isActivation && !isRuntime && !isDiagnosticResult && !isSupportStatus && !isSupportReconnect && !isAssignedRoute && !isLocalTrialWitness && !isLocalTrialDelivery && !isControlPanel && !isFetchClaim && !isFetchResult {
		http.NotFound(w, r)
		return
	}
	if trace := a.refreshLog; isRefresh && trace != nil {
		observed := &refreshResponse{ResponseWriter: w}
		w = observed
		defer func() { trace.record(observed.status, observed.code, time.Now()) }()
	}
	if !a.requests.acquire(w, r, a.Clock(), "") {
		return
	}
	defer func() { <-a.requests.slots }()
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	millisecondStarted := time.Now()
	wall := a.Clock()
	now, e := a.Store.Now(ctx, wall)
	if e != nil {
		failure(w, ErrUnavailable)
		return
	}
	if isSupportReconnect || isAssignedRoute || isLocalTrialWitness || isLocalTrialDelivery {
		// The durable clock stores whole seconds. A permit is bounded in
		// milliseconds, so retain the sampled fraction once that second is trusted.
		if now.Unix() != wall.Unix() {
			failure(w, ErrUnavailable)
			return
		}
		now = wall.UTC()
	}
	w.Header().Set("Date", now.Format(http.TimeFormat))
	if isInvite {
		if path == "/v1/invitations/time" {
			if r.Header.Get("Origin") != "" || len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("DPoP")) != 0 {
				failure(w, identity.ErrInvalid)
				return
			}
			raw, e := io.ReadAll(io.LimitReader(r.Body, 1))
			if e != nil || len(raw) != 0 {
				failure(w, identity.ErrInvalid)
				return
			}
			value, e := a.Invitations.Dispatch(ctx, path, nil, "", now)
			if e != nil {
				failure(w, e)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(value)
			return
		}
		if a.Invitations == nil || r.Header.Get("Origin") != "" || len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("DPoP")) != 1 || len(r.Header.Get("DPoP")) > 16384 || r.Header.Get("Content-Type") != "application/json" {
			failure(w, identity.ErrInvalid)
			return
		}
		raw, e := io.ReadAll(io.LimitReader(r.Body, 8193))
		if e != nil || len(raw) > 8192 {
			failure(w, identity.ErrInvalid)
			return
		}
		value, e := a.Invitations.Dispatch(ctx, path, raw, r.Header.Get("DPoP"), now)
		if e != nil {
			failure(w, e)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(value)
		return
	}

	token, e := requestToken(r)
	if e != nil {
		failure(w, e)
		return
	}
	maxBody := int64(8192)
	if isLocalTrialWitness || isLocalTrialDelivery {
		w.Header().Set("Cache-Control", "no-store")
		maxBody = maxLocalTrialDeviceWitnessBody
		if len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" {
			failure(w, identity.ErrInvalid)
			return
		}
	}
	if isAssignedRoute {
		maxBody = assignedRouteDeviceBodyLimit
		if len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" {
			assignedRouteDeviceBadRequest(w, http.StatusBadRequest)
			return
		}
	}
	if isSupportReconnect {
		maxBody = supportReconnectDeviceBodyLimit
		if len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" {
			supportReconnectBadRequest(w, http.StatusBadRequest)
			return
		}
	}
	if isSupportStatus {
		maxBody = supportStatusDeviceBodyLimit
		if len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" {
			supportStatusBadRequest(w, http.StatusBadRequest)
			return
		}
	}
	if isRuntime {
		maxBody = maxRuntimeObservationBody
	}
	if isDiagnosticResult {
		maxBody = maxDiagnosticResultBody
	}
	if isFetchResult {
		if r.Header.Get("Origin") != "" || r.Header.Get("Content-Type") != "application/octet-stream" {
			failure(w, identity.ErrInvalid)
			return
		}
		select {
		case a.deviceFetchSlots <- struct{}{}:
			defer func() { <-a.deviceFetchSlots }()
		default:
			http.Error(w, "capacity_unavailable", 503)
			return
		}
		maxBody = catalog.MaxDeviceFetchBytes + deviceFetchFrameSize
		if fetchV2 {
			maxBody = catalog.MaxDeviceFetchWireBytes + deviceFetchFrameSize
		}
	}
	raw, e := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if isAssignedRoute && int64(len(raw)) > maxBody {
		assignedRouteDeviceBadRequest(w, http.StatusRequestEntityTooLarge)
		return
	}
	if isAssignedRoute && e != nil {
		assignedRouteDeviceBadRequest(w, http.StatusBadRequest)
		return
	}
	if isSupportReconnect && int64(len(raw)) > maxBody {
		supportReconnectBadRequest(w, http.StatusRequestEntityTooLarge)
		return
	}
	if isSupportReconnect && e != nil {
		supportReconnectBadRequest(w, http.StatusBadRequest)
		return
	}
	if isSupportStatus && int64(len(raw)) > maxBody {
		supportStatusBadRequest(w, http.StatusRequestEntityTooLarge)
		return
	}
	if isSupportStatus && e != nil {
		supportStatusBadRequest(w, http.StatusBadRequest)
		return
	}
	if isFetchResult {
		defer func() { clear(raw) }()
	}
	if int64(len(raw)) > maxBody || r.Method == "GET" && len(raw) != 0 {
		failure(w, identity.ErrInvalid)
		return
	}
	if r.Method == "POST" && !isFetchResult && r.Header.Get("Content-Type") != "application/json" {
		failure(w, identity.ErrInvalid)
		return
	}
	if e != nil {
		// A broken upload cannot establish whether the bound proof is valid.
		// Never dispatch a partial body, even if it contains a complete JSON value.
		if strings.HasPrefix(path, "/v1/device/") {
			failure(w, ErrUnavailable)
		} else {
			failure(w, identity.ErrInvalid)
		}
		return
	}
	if isLocalTrialDelivery {
		defer clear(raw)
		a.serveLocalTrialDelivery(ctx, w, r, token, raw, now.Add(time.Since(millisecondStarted)))
		return
	}
	if isLocalTrialWitness {
		defer clear(raw)
		a.serveLocalTrialWitness(ctx, w, r, token, raw, now.Add(time.Since(millisecondStarted)))
		return
	}
	proof, e := boundRequestProof(r, a.Origin+path, token, raw, now)
	if e != nil {
		failure(w, e)
		return
	}
	if isCapabilities && (r.Header.Get("Origin") != "" || r.Method == "POST" && len(raw) == 0) {
		failure(w, identity.ErrInvalid)
		return
	}
	if path == "/v1/devices/capabilities" {
		principal, e := a.Verifier.Verify(ctx, token, now)
		if e != nil {
			failure(w, identity.ErrInvalid)
			return
		}
		value, e := a.Store.CapabilityOIDC(ctx, principal, proof, raw, capabilityReceipt(r, token, a.Origin+path, now), now)
		if e != nil {
			failure(w, e)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(value)
		return
	}
	if path == "/v1/devices/enroll" || path == "/v1/identity/devices/revoke" {
		principal, e := a.Verifier.Verify(ctx, token, now)
		if e != nil {
			failure(w, identity.ErrInvalid)
			return
		}
		if path == "/v1/identity/devices/revoke" {
			if e = a.Store.Cleanup(ctx, principal, proof, raw, now); e != nil {
				failure(w, e)
				return
			}
			w.WriteHeader(204)
			return
		}
		value, e := a.Store.Register(ctx, principal, proof, raw, Receipt{Token: token, Proof: r.Header.Get("DPoP"), URI: a.Origin + path, AcceptedAt: now.Unix()}, now)
		if e != nil {
			failure(w, e)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(value)
		return
	}
	binding, e := a.Store.Lookup(ctx, token, isRefresh)
	if e != nil {
		failure(w, e)
		return
	}
	if (!binding.Active && path != "/v1/device/revoke") || binding.Jkt != proof.Thumbprint {
		failure(w, ErrDenied)
		return
	}
	if isSupportStatus {
		a.serveSupportStatusDevice(ctx, w, r, binding, token, proof, raw, now)
		return
	}
	if isAssignedRoute {
		a.serveAssignedRouteDevice(ctx, w, path, binding, token, proof, raw, now.Add(time.Since(millisecondStarted)))
		return
	}
	if isSupportReconnect {
		// Include trusted-clock I/O, request-body/proof work and all later waits
		// in the original permit window; entering the handler never restarts it.
		a.serveSupportReconnectDevice(ctx, w, r, binding, token, proof, raw, now.Add(time.Since(millisecondStarted)))
		return
	}
	if isDiagnosticResult {
		if r.Header.Get("Origin") != "" {
			failure(w, identity.ErrInvalid)
			return
		}
		receipt, err := a.Store.recordDiagnosticResult(ctx, binding, token, proof, raw, a.Roots, now)
		if err != nil {
			failure(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(receipt)
		return
	}
	if isFetchClaim || isFetchResult {
		if r.Header.Get("Origin") != "" {
			failure(w, identity.ErrInvalid)
			return
		}
		lease, err := a.deviceFetch(ctx, binding, token, proof, raw, isFetchResult, fetchV2, now)
		if err != nil {
			failure(w, err)
			return
		}
		if lease.JobID == "" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(lease)
		return
	}
	if isControlPanel {
		if r.Header.Get("Origin") != "" {
			failure(w, identity.ErrInvalid)
			return
		}
		value, err := a.Store.ControlPanel(ctx, binding, token, proof, now)
		if err != nil {
			failure(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(value)
		return
	}
	if isRuntime {
		if r.Header.Get("Origin") != "" {
			failure(w, identity.ErrInvalid)
			return
		}
		e = a.Store.RecordRuntimeObservation(ctx, binding, token, proof, raw, now, a.TelemetryStore != nil || a.ExternalTelemetry)
		if errors.Is(e, ErrRuntimeObservationBudget) {
			w.Header().Set("Retry-After", "30")
			http.Error(w, "runtime_observation_budget_exhausted", http.StatusTooManyRequests)
			return
		}
		if e != nil {
			failure(w, e)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if isActivation {
		if r.Header.Get("Origin") != "" {
			failure(w, identity.ErrInvalid)
			return
		}
		if e = a.Store.RecordActivation(ctx, binding, token, proof, raw, a.Roots, now); e != nil {
			failure(w, e)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if path == "/v1/device/capabilities" {
		value, e := a.Store.CapabilityDevice(ctx, binding, token, proof, raw, capabilityReceipt(r, token, a.Origin+path, now), now)
		if e != nil {
			failure(w, e)
			return
		}
		if r.Method == http.MethodGet {
			w.Header().Set(deviceCapabilitySchemaHeader, deviceCapabilitySchema(r))
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(value)
		return
	}
	if isOverlay {
		if r.Header.Get("Origin") != "" {
			failure(w, identity.ErrInvalid)
			return
		}
		value, e := a.Store.OverlayCredential(ctx, binding, token, proof, raw, path == "/v1/device/overlay/consume", a.OverlayServiceID, a.Roots, now)
		if e != nil {
			failure(w, e)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(value)
		return
	}
	if isRefresh {
		var req struct {
			RequestID string `json:"requestId"`
		}
		if identity.Decode(raw, &req, true) != nil {
			failure(w, identity.ErrInvalid)
			return
		}
		value, e := a.Store.Refresh(ctx, binding, token, req.RequestID, proof.Claims.RequestHash, proof, now)
		if e != nil {
			failure(w, e)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(value)
		return
	}
	if path == "/v1/device/revoke" {
		var req struct {
			RequestID string `json:"requestId"`
		}
		if identity.Decode(raw, &req, true) != nil || !idPattern.MatchString(req.RequestID) {
			failure(w, identity.ErrInvalid)
			return
		}
		if e = a.Store.Revoke(ctx, binding, token, req.RequestID, proof.Claims.RequestHash, proof, now); e != nil {
			failure(w, e)
			return
		}
		w.WriteHeader(204)
		return
	}
	permitStarted := time.Now()
	publication, e := a.Store.publication(ctx, binding, token, proof, now, publicationRequest{
		measurement:        acceptedFeature(r, acceptMeasurementScope),
		diagnostic:         acceptedFeature(r, policy.DiagnosticWindowAcceptHeader),
		subscriptionExpiry: acceptedFeature(r, acceptSubscriptionExpiry) && now.Unix() == wall.Unix(),
	})
	if e != nil {
		failure(w, e)
		return
	}
	bundle, witness := publication.bundle, publication.witness
	assigned, e := policy.VerifyBound(bundle, a.Roots, binding.Device, binding.Jkt, now)
	if e != nil {
		failure(w, ErrUnavailable)
		return
	}
	// Recovery metadata describes this API generation, not the device's row or
	// an approval. Only the already authenticated and verified marked policy
	// may expose it, including its existing read-opt-in denial below.
	if hasCapability(assigned.RequiredCapabilities, policy.CellularDetectionCapability) || hasCapability(assigned.RequiredCapabilities, policy.RouteHTTPSBody) {
		w.Header().Set(deviceCapabilitySchemaHeader, deviceCapabilitySchema(r))
	}
	if !acceptsPolicyRepresentation(r, assigned.RequiredCapabilities) {
		failure(w, errClientCapabilityRequired)
		return
	}
	if witness != "" {
		if _, err := policy.VerifyMeasurementScope(witness, bundle, assigned, a.Roots, now); err == nil {
			w.Header().Set(measurementScopeHeader, witness)
		}
	}
	if publication.subscriptionExpiry != "" {
		// Only offer this label while the policy and delivery grant are both
		// live. Count fractional seconds and any time spent waiting for locks.
		at := wall.Add(time.Since(millisecondStarted))
		if err := policy.VerifySubscriptionExpiry(publication.subscriptionExpiry, bundle, assigned, a.Roots, at); err == nil &&
			wall.Add(time.Since(millisecondStarted)).UnixMilli() < min(assigned.OfflineUntilMs, publication.subscriptionAuthUntil*1000) {
			w.Header().Set(subscriptionExpiryHeader, publication.subscriptionExpiry)
		}
	}
	if publication.diagnostic != "" {
		if _, err := policy.VerifyDiagnosticPermit(publication.diagnostic, bundle, assigned, a.Roots, now.Add(time.Since(permitStarted))); err == nil {
			w.Header().Set(policy.DiagnosticWindowHeader, publication.diagnostic)
		}
	}
	w.Header().Set("ETag", `"`+identity.Hash([]byte(bundle))+`"`)
	if a.DeviceFetch != nil {
		w.Header().Set("X-SYN443-Device-Source-Fetch", "1")
		w.Header().Set("X-SYN443-Device-Source-Validators", "1")
	}
	if a.TelemetryStore != nil || a.ExternalTelemetry {
		w.Header().Set("X-SYN443-Telemetry", "1")
		w.Header().Set(runtimeObservationVersionHeader, "2")
	}
	w.Header().Set("Content-Type", "application/jose")
	_, _ = w.Write([]byte(bundle))
}
