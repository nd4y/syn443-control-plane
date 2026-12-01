package supportarchive

import (
	"encoding/json"
	"regexp"
	"slices"
	"strconv"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

const (
	maxAndroidInt = 2_147_483_647
	maxWireInt    = 9_007_199_254_740_991
	maxCountRows  = 64
)

var remoteMemberValidators = map[string]func([]byte) bool{
	"versions.json":     validRemoteVersions,
	"capabilities.json": validRemoteCapabilities,
	"health.json":       validRemoteHealth,
	"overlay.json":      validRemoteOverlay,
	"crashes.json":      validRemoteCrashes,
}

func validRemoteManifestComponent(part component) bool {
	if part.SHA256 != "" {
		return remoteMemberValidators[part.Name] != nil && part.Bytes > 0 &&
			part.State == "available" && part.Reason == "projection_only"
	}
	if remoteMemberValidators[part.Name] == nil {
		return part.State == "missing" && (part.Reason == "unsupported" || part.Reason == "unavailable")
	}
	return part.State == "missing" && part.Reason == "unavailable" ||
		part.State == "error" && (part.Reason == "invalid_source" || part.Reason == "over_limit")
}

type projectedObject map[string]json.RawMessage

func (o projectedObject) hasOnly(fields []string) bool {
	if o == nil {
		return false
	}
	for key := range o {
		if !slices.Contains(fields, key) {
			return false
		}
	}
	return true
}

func projectedDocument(raw []byte, fields ...string) (projectedObject, bool) {
	var o projectedObject
	if identity.Decode(raw, &o, true) != nil || !o.hasOnly(append([]string{"schemaVersion"}, fields...)) ||
		!projectedInteger(o["schemaVersion"], 1, 1) {
		return nil, false
	}
	return o, true
}

// The enclosing document decoder has already checked duplicates, depth and
// UTF-8 throughout the tree. Nested calls only restrict their exact fields.
func projectedSubset(raw json.RawMessage, fields ...string) (projectedObject, bool) {
	var o projectedObject
	if json.Unmarshal(raw, &o) != nil || !o.hasOnly(fields) {
		return nil, false
	}
	return o, true
}

func projectedString(raw json.RawMessage) string {
	var value string
	_ = json.Unmarshal(raw, &value)
	return value
}

func projectedNumber(raw json.RawMessage, low, high int64) (int64, bool) {
	value, err := strconv.ParseUint(string(raw), 10, 53)
	return int64(value), err == nil && int64(value) >= low && int64(value) <= high
}

func projectedInteger(raw json.RawMessage, low, high int64) bool {
	_, ok := projectedNumber(raw, low, high)
	return ok
}

func (o projectedObject) optionalNumbers(fields ...string) bool {
	for _, name := range fields {
		if value, exists := o[name]; exists && !projectedInteger(value, 0, maxWireInt) {
			return false
		}
	}
	return true
}

func (o projectedObject) optionalBooleans(fields ...string) bool {
	for _, name := range fields {
		if raw, exists := o[name]; exists && string(raw) != "true" && string(raw) != "false" {
			return false
		}
	}
	return true
}

var (
	remoteVersionName    = regexp.MustCompile(`^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(?:-[a-z][a-z0-9-]{0,63})?$`)
	remoteEngineRevision = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

func validRemoteVersions(raw []byte) bool {
	o, ok := projectedDocument(raw, "versionName", "versionCode", "sdk", "engineBuilds")
	if !ok || !remoteVersionName.MatchString(projectedString(o["versionName"])) ||
		!projectedInteger(o["versionCode"], 1, maxAndroidInt) || !projectedInteger(o["sdk"], 1, 9999) {
		return false
	}
	if builds, exists := o["engineBuilds"]; exists {
		projection, valid := projectedSubset(builds, "schemaVersion", "singBoxRevision", "netBirdRevision")
		return valid && projectedInteger(projection["schemaVersion"], 1, 1) &&
			remoteEngineRevision.MatchString(projectedString(projection["singBoxRevision"])) &&
			remoteEngineRevision.MatchString(projectedString(projection["netBirdRevision"]))
	}
	return true
}

func validRemoteCapabilities(raw []byte) bool {
	o, ok := projectedDocument(raw, "collection", "maxEvents", "effectiveConfig", "nativeStacks")
	return ok && projectedString(o["collection"]) == "offline_allowlist_projection" &&
		projectedInteger(o["maxEvents"], maxCountRows, maxCountRows) &&
		projectedString(o["effectiveConfig"]) == "ready_engine_projection" && projectedString(o["nativeStacks"]) == "unsupported"
}

// V1 enum values from Android a451d858f6634 DiagnosticProjection and RouteState.
// These lists constrain data; device-supplied labels and arbitrary strings
// never qualify as observations.
var (
	remotePhases = []string{
		"Off", "NeedsLogin", "NeedsPermission", "NeedsUnlock", "NeedsAction", "NoNetwork", "Portal",
		"Detecting", "Connecting", "Online", "Degraded", "Recovering", "BlockedByPolicy", "unknown",
	}
	remoteHealthReasons = []string{
		"awaiting_identity_release", "captive_portal", "configuration_invalid", "configuration_or_capability_invalid",
		"controller_recreated", "dns_resolution_failed", "dns_timeout", "explicit_resume_required",
		"health_policy_not_authorized", "managed_route_recheck", "native_bind_failed", "native_binding_died",
		"native_binding_timeout", "native_died", "native_disconnected", "native_handshake_failed", "native_ipc_failed",
		"native_late_start", "native_lease_update_failed", "native_null_binding", "native_progress_timeout",
		"native_restart_budget", "native_start", "native_start_failed", "network_changed", "network_unavailable",
		"network_update_failed", "overlay_credentials_pending", "overlay_material_changed", "policy_baseline_degraded",
		"policy_checks_unavailable", "policy_gate_pending", "policy_lease_time_or_scope_invalid", "policy_rollback",
		"policy_store_unavailable", "policy_waiting_restart_budget", "required_https_ok", "auth_access_denied",
		"required_route_unverified_or_failed", "retry_scheduled", "start_failed", "tcp_timeout", "tls_failed",
		"tls_timeout", "transport_eof", "user_stop", "vpn_permission_required", "vpn_permission_revoked", "unknown",
	}
	remoteRouteStates = []string{"off", "unavailable", "unverified", "checking", "working", "failed", "stale", "incomplete"}
	remotePeerStates  = []string{"connected", "connecting", "disconnected", "unknown"}
	remotePeerResults = []string{"queued", "checking", "reply", "no_reply", "cancelled", "invalid_target", "unknown", "limit"}
	remoteDiagnostics = []string{"idle", "preparing", "running", "completed", "partial", "cancelled", "unavailable", "no_peers"}
	remoteCrashKinds  = []string{"java_crash", "native_crash", "signal", "self_exit", "low_memory", "os_request", "anr", "other"}
)

func validRemoteCounts(raw json.RawMessage, states []string) bool {
	o, ok := projectedSubset(raw, "reported", "inspected", "unknown", "states")
	reported, reportedOK := projectedNumber(o["reported"], 0, maxAndroidInt)
	inspected, inspectedOK := projectedNumber(o["inspected"], 0, maxCountRows)
	unknown, unknownOK := projectedNumber(o["unknown"], 0, inspected)
	rows, rowsOK := projectedSubset(o["states"], states...)
	if !ok || !reportedOK || !inspectedOK || !unknownOK || !rowsOK || inspected != min(reported, maxCountRows) {
		return false
	}
	total := unknown
	for _, count := range rows {
		value, valid := projectedNumber(count, 1, inspected)
		if !valid {
			return false
		}
		total += value
	}
	return total == inspected
}

func validRemoteHealth(raw []byte) bool {
	o, ok := projectedDocument(raw, "phase", "reason", "generation", "networkEpoch", "activationGeneration", "eventSequence",
		"attempt", "desiredOn", "engineActive", "resumeRequired", "physicalLink", "policy", "routeHealth")
	if !ok || !slices.Contains(remotePhases, projectedString(o["phase"])) ||
		!slices.Contains(remoteHealthReasons, projectedString(o["reason"])) ||
		!o.optionalNumbers("generation", "networkEpoch", "activationGeneration", "eventSequence", "attempt") ||
		!o.optionalBooleans("desiredOn", "engineActive", "resumeRequired") {
		return false
	}
	if value, exists := o["physicalLink"]; exists {
		link, valid := projectedSubset(value, "transport", "ipv4Address", "ipv4Default", "ipv6Address", "ipv6Default", "homeProof")
		transport := projectedString(link["transport"])
		if !valid || string(o["desiredOn"]) != "true" || !slices.Contains([]string{"WIFI", "CELLULAR", "OTHER"}, transport) ||
			!link.optionalBooleans("ipv4Address", "ipv4Default", "ipv6Address", "ipv6Default") {
			return false
		}
		if proof, exists := link["homeProof"]; exists &&
			(transport != "WIFI" || !slices.Contains([]string{"verified", "unconfirmed"}, projectedString(proof))) {
			return false
		}
	}
	if value, exists := o["policy"]; exists {
		policy, valid := projectedSubset(value, "activationGeneration")
		if !valid || !projectedInteger(policy["activationGeneration"], 0, maxWireInt) {
			return false
		}
	}
	if value, exists := o["routeHealth"]; exists {
		routes, valid := projectedSubset(value, "running", "requiredReady", "counts")
		return valid && routes.optionalBooleans("running", "requiredReady") &&
			(routes["counts"] == nil || validRemoteCounts(routes["counts"], remoteRouteStates))
	}
	return true
}

func validRemoteOverlay(raw []byte) bool {
	o, ok := projectedDocument(raw, "active", "snapshotAgeMs", "sampled_at_ms", "mode", "peer_state", "diagnostics")
	if !ok || len(o) <= 1 || !o.optionalBooleans("active") || !o.optionalNumbers("snapshotAgeMs", "sampled_at_ms") {
		return false
	}
	if mode, exists := o["mode"]; exists && !slices.Contains([]string{"direct", "vless"}, projectedString(mode)) {
		return false
	}
	if value, exists := o["peer_state"]; exists {
		peers, valid := projectedSubset(value, "management_connected", "signal_connected", "connection_unknown", "metadata_unknown", "counts")
		if !valid || len(peers) == 0 || !peers.optionalBooleans("management_connected", "signal_connected", "connection_unknown", "metadata_unknown") ||
			string(peers["connection_unknown"]) == "true" && (peers["management_connected"] != nil || peers["signal_connected"] != nil) ||
			peers["counts"] != nil && (string(peers["metadata_unknown"]) == "true" || !validRemoteCounts(peers["counts"], remotePeerStates)) {
			return false
		}
	}
	if value, exists := o["diagnostics"]; exists {
		diagnostics, valid := projectedSubset(value, "stale", "metadata_unknown", "state", "counts")
		return valid && len(diagnostics) != 0 && diagnostics.optionalBooleans("stale", "metadata_unknown") &&
			(diagnostics["state"] == nil || slices.Contains(remoteDiagnostics, projectedString(diagnostics["state"]))) &&
			(diagnostics["counts"] == nil || string(diagnostics["metadata_unknown"]) != "true" &&
				validRemoteCounts(diagnostics["counts"], remotePeerResults))
	}
	return true
}

func validRemoteCrashes(raw []byte) bool {
	o, ok := projectedDocument(raw, "state", "exits")
	state := projectedString(o["state"])
	if !ok || !slices.Contains([]string{"available", "unsupported", "unavailable", "unknown"}, state) {
		return false
	}
	exits, hasExits := o["exits"]
	if !hasExits {
		return true
	}
	var rows []json.RawMessage
	if state != "available" || json.Unmarshal(exits, &rows) != nil || rows == nil || len(rows) > 4 {
		return false
	}
	for _, raw := range rows {
		row, valid := projectedSubset(raw, "kind", "at", "status")
		kind := projectedString(row["kind"])
		if !valid || !slices.Contains(remoteCrashKinds, kind) || !projectedInteger(row["at"], 1, maxWireInt) ||
			row["status"] != nil && (!slices.Contains([]string{"signal", "self_exit", "native_crash"}, kind) ||
				!projectedInteger(row["status"], 0, 255)) {
			return false
		}
	}
	return true
}
