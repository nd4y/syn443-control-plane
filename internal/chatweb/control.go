package chatweb

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportarchive"
	routediagnostic "github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

const consoleActionLimit = 278528
const consoleLayerDraftLimit = 262144 // Entire envelope, as in verifyConfigurationReceipt.
const consoleImportLimit = 14*1024*1024 + 65536

type consoleActionCapabilities struct{ status, reconnect, archive, routeDiagnostic bool }

type consoleActionEnvelope struct {
	Version   int             `json:"version"`
	Action    string          `json:"action"`
	RequestID string          `json:"requestId"`
	Payload   json.RawMessage `json:"payload"`
}

// This BFF exposes only explicitly allowed control actions. It cannot
// turn a browser draft into publication authority, accept arbitrary upstream
// paths, or use a support-chat session to access the control audience.
func validConsoleAction(raw []byte, sourceImport bool, capabilities consoleActionCapabilities) bool {
	var request consoleActionEnvelope
	limit := consoleActionLimit
	if sourceImport {
		limit = consoleImportLimit
	}
	if len(raw) > limit || identity.DecodeSourceUpload(raw, &request) != nil || request.Version != 1 || len(request.RequestID) < 16 || len(request.RequestID) > 128 || len(request.Payload) < 2 {
		return false
	}
	if sourceImport {
		return request.Action == "source.import"
	}
	switch request.Action {
	case supportstatus.RequestGrant, supportstatus.GetGrant, supportstatus.CancelGrant, supportstatus.ReadResultGrant:
		if !capabilities.status || len(raw) > 4096 || !supportConsoleRequestID.MatchString(request.RequestID) {
			return false
		}
		_, err := supportstatus.DecodeAdminAction(request.Action, request.Payload)
		return err == nil
	case supportstatus.ReconnectRequestGrant:
		if !capabilities.reconnect || len(raw) > 4096 || !supportConsoleRequestID.MatchString(request.RequestID) {
			return false
		}
		_, err := supportstatus.DecodeReconnectRequest(request.Payload)
		return err == nil
	case supportarchive.RequestGrant, supportarchive.GetGrant:
		if !capabilities.archive || len(raw) > 4096 || !supportConsoleRequestID.MatchString(request.RequestID) {
			return false
		}
		canonical, err := policy.Canonical(raw)
		if err != nil || !bytes.Equal(raw, canonical) {
			return false
		}
		if request.Action == supportarchive.GetGrant {
			_, err = supportarchive.DecodeGet(request.Payload)
		} else {
			_, err = supportarchive.DecodeRequest(request.Payload)
		}
		return err == nil
	case routediagnostic.RequestGrant:
		if !capabilities.routeDiagnostic || len(raw) > 4096 || !supportConsoleRequestID.MatchString(request.RequestID) {
			return false
		}
		canonical, err := policy.Canonical(raw)
		if err != nil || !bytes.Equal(raw, canonical) {
			return false
		}
		_, err = routediagnostic.DecodeRequest(request.Payload)
		return err == nil
	case "source.review":
		return len(raw) <= 2048 && validSourceReview(request.Payload)
	case "resource.put":
		return len(raw) <= 4096 && resourceEditProvider(request.Payload) == "panel.remnawave"
	case "invite.recipient.get":
		var fields map[string]string
		return len(raw) <= 1024 && supportConsoleRequestID.MatchString(request.RequestID) &&
			identity.Decode(request.Payload, &fields, true) == nil && len(fields) == 1 &&
			len(fields["owner"]) == 43 && promotionObjectID.MatchString(fields["owner"])
	case "invite.issue", "invite.get", "invite.approve", "invite.revoke":
		return len(raw) <= 8192
	case "telemetry.summary.get":
		return true
	case "configuration.revocation.apply":
		var input struct {
			ID              string `json:"id"`
			ConfirmDevice   string `json:"confirmDevice"`
			ReviewRequestID string `json:"reviewRequestId"`
		}
		return len(raw) <= 1024 && supportConsoleRequestID.MatchString(request.RequestID) &&
			identity.Decode(request.Payload, &input, true) == nil && promotionObjectID.MatchString(input.ID) &&
			input.ConfirmDevice == input.ID && supportConsoleRequestID.MatchString(input.ReviewRequestID) &&
			input.ReviewRequestID != request.RequestID
	case "configuration.revocation.get":
		// Revoked devices must never fall through to inventory or a wider
		// payload. The catalog separately enforces the current device ACL.
		var fields map[string]json.RawMessage
		var device string
		return len(raw) <= 1024 && supportConsoleRequestID.MatchString(request.RequestID) &&
			identity.Decode(request.Payload, &fields, true) == nil && len(fields) == 1 &&
			json.Unmarshal(fields["id"], &device) == nil && promotionObjectID.MatchString(device)
	case "configuration.layers.draft.put":
		return len(raw) <= consoleLayerDraftLimit
	case "configuration.protocol.get", "configuration.promotion.prepare":
		return len(raw) <= 1024 && supportConsoleRequestID.MatchString(request.RequestID) && validPromotionRead(request.Action, request.Payload)
	case "diagnostics.window.create", "diagnostics.window.get", "diagnostics.window.cancel", "diagnostics.window.result.read", "configuration.rollout.preflight":
		return len(raw) <= 1024
	case "source.list", "source.get", "source.snapshot", "source.shares.get", "source.shares.put", "source.put", "source.sync", "job.get", "job.list", "resource.get", "configuration.draft.get", "configuration.draft.put", "configuration.preview.request", "configuration.publish", "configuration.request.get", "configuration.inventory.get", "configuration.devices.list", "configuration.users.list", "configuration.runtime.get", "configuration.layers.draft.get", "configuration.layers.drafts.list", "configuration.layers.draft.discard", "configuration.history.get":
		return true
	}
	return false
}

func validPromotionRead(action string, payload json.RawMessage) bool {
	if action == "configuration.protocol.get" {
		var flags struct {
			Prepare bool `json:"includePromotionPrepare"`
			Create  bool `json:"includePromotionDraftCreate"`
		}
		return identity.Decode(payload, &flags, true) == nil && flags.Prepare && flags.Create
	}
	var selection struct {
		Device        string `json:"sourceDevice"`
		BaseRevision  int64  `json:"sourceBaseRevision"`
		BaseHash      string `json:"sourceBaseHash"`
		Draft         string `json:"sourceDraftId"`
		DraftRevision int64  `json:"sourceDraftRevision"`
		TargetKind    string `json:"targetKind"`
		Target        string `json:"targetId"`
		Copy          string `json:"targetDraftId"`
		Field         string `json:"field"`
		Value         string `json:"expectedValue"`
	}
	if identity.Decode(payload, &selection, true) != nil || selection.Field != "/network/dnsStrategy" ||
		(selection.TargetKind != "template" && selection.TargetKind != "group") ||
		!promotionObjectID.MatchString(selection.Device) || !promotionObjectID.MatchString(selection.Target) ||
		!promotionObjectID.MatchString(selection.Draft) || !promotionObjectID.MatchString(selection.Copy) ||
		selection.Draft == selection.Copy || !promotionBaseHash.MatchString(selection.BaseHash) ||
		selection.BaseRevision < 1 || selection.BaseRevision > 9007199254740991 ||
		selection.DraftRevision < 1 || selection.DraftRevision > 9007199254740991 {
		return false
	}
	switch selection.Value {
	case "prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only":
		return true
	}
	return false
}

var promotionObjectID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
var promotionBaseHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

var resourceEditID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,48}$`)
var snapshotReviewID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
var supportConsoleRequestID = regexp.MustCompile(`^[A-Za-z0-9_-]{24,128}$`)

func validSourceReview(raw json.RawMessage) bool {
	var body struct {
		SourceID       string  `json:"sourceId"`
		SourceRevision int64   `json:"sourceRevision"`
		Candidate      string  `json:"candidate"`
		Hash           string  `json:"hash"`
		Active         *string `json:"active"`
		Approve        *bool   `json:"approve"`
	}
	if identity.Decode(raw, &body, true) != nil || body.Active == nil || body.Approve == nil {
		return false
	}
	digest, err := base64.RawURLEncoding.Strict().DecodeString(body.Hash)
	return err == nil && len(digest) == 32 && base64.RawURLEncoding.EncodeToString(digest) == body.Hash &&
		resourceEditID.MatchString(body.SourceID) && snapshotReviewID.MatchString(body.Candidate) &&
		(*body.Active == "" || snapshotReviewID.MatchString(*body.Active)) && *body.Active != body.Candidate &&
		body.SourceRevision > 0 && body.SourceRevision <= 9007199254740991
}

var plannedRequestID = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)

// Classify a local rejection only. No reserved action becomes dispatchable.
func plannedConsoleAction(raw []byte) bool {
	var request consoleActionEnvelope
	if len(raw) > 4096 || identity.Decode(raw, &request, true) != nil || request.Version != 1 || !plannedRequestID.MatchString(request.RequestID) {
		return false
	}
	switch request.Action {
	case "x-ui.user.put", "3x-ui.user.put", "tailscale.peer.delete", "zerotier.network.put":
		return identity.Decode(request.Payload, &struct{}{}, true) == nil
	case "resource.put":
		switch resourceEditProvider(request.Payload) {
		case "panel.x-ui", "panel.3x-ui", "overlay.tailscale", "overlay.zerotier":
			return true
		}
	}
	return false
}

// The browser can change an existing resource's metadata. Credentials and
// provider construction remain behind the catalog's separate operator path.
func resourceEditProvider(raw json.RawMessage) string {
	var body struct {
		Resource struct {
			ID           string  `json:"id"`
			Name         string  `json:"name"`
			ProviderType string  `json:"providerType"`
			APIVersion   *string `json:"apiVersion"`
			Enabled      *bool   `json:"enabled"`
			Revision     int64   `json:"revision"`
		} `json:"resource"`
		Secret struct {
			Operation string `json:"operation"`
		} `json:"secret"`
		ImpactHash string `json:"impactHash"`
	}
	if identity.Decode(raw, &body, true) != nil {
		return ""
	}
	r := body.Resource
	hash, err := base64.RawURLEncoding.Strict().DecodeString(body.ImpactHash)
	if err != nil || len(hash) != 32 || base64.RawURLEncoding.EncodeToString(hash) != body.ImpactHash ||
		body.Secret.Operation != "keep" || !resourceEditID.MatchString(r.ID) ||
		r.APIVersion == nil || len(*r.APIVersion) > 64 || r.Enabled == nil ||
		r.Revision <= 0 || r.Revision >= 9007199254740991 || strings.TrimSpace(r.Name) == "" || len(r.Name) > 256 {
		return ""
	}
	if r.ProviderType == "panel.remnawave" && *r.APIVersion != "3.4" {
		return ""
	}
	return r.ProviderType
}
