// Package policy is the M1 bounded signed-policy publisher. It is not an enrollment service.
package policy

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/overlay/binding"
	"github.com/nd4y/syn443-control-plane/internal/routecheck"
)

const MaxBundle = 524288

type Check struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Target   string `json:"target"`
	Port     int    `json:"port"`
	Expected string `json:"expected"`
	Required bool   `json:"required"`
}
type Gate struct {
	TimeoutSeconds int     `json:"timeoutSeconds"`
	AllowDegraded  bool    `json:"allowDegraded"`
	Checks         []Check `json:"checks"`
}
type Payload struct {
	SchemaVersion        int      `json:"schemaVersion"`
	Revision             int64    `json:"revision"`
	SecurityEpoch        int64    `json:"securityEpoch"`
	RevocationFloor      int64    `json:"revocationFloor"`
	TargetDevice         string   `json:"targetDevice"`
	KeyThumbprint        string   `json:"keyThumbprint,omitempty"`
	Audience             string   `json:"audience"`
	IssuedAtMs           int64    `json:"issuedAtMs"`
	NotBeforeMs          int64    `json:"notBeforeMs"`
	RefreshAfterMs       int64    `json:"refreshAfterMs"`
	OfflineUntilMs       int64    `json:"offlineUntilMs"`
	RequiredCapabilities []string `json:"requiredCapabilities"`
	AlgorithmRevision    string   `json:"algorithmRevision"`
	EngineConfigB64      string   `json:"engineConfigB64"`
	ContentHash          string   `json:"contentHash"`
	DecisionBundle       string   `json:"decisionBundle,omitempty"`
	Activation           Gate     `json:"activation"`
	Operation            string   `json:"operation"`
}

var identifier = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
var safeHost = regexp.MustCompile(`^[a-zA-Z0-9.:-]{1,253}$`)

func ascii(s string) bool {
	for _, r := range s {
		if r < 32 || r > 126 {
			return false
		}
	}
	return true
}

const ReserveProbeCooldown = "route.reserve-cooldown.v1"
const RouteExitIP = "route.exit-ip.v1"
const RouteExitCountry = "route.exit-country.v1"
const RouteHTTPSStatus = "route.https-status.v1"
const RouteHTTPSBody = "route.https-body.v1"
const RouteCheckPlanV2 = "route.check-plan.v2"
const RouteDecision = "route.decision.v1"
const RouteAdaptiveTCP = "route.adaptive-tcp.v1"
const RouteXHTTPXMux = "route.xhttp.xmux.v1"
const BaselineAlgorithm = "m1-local-v1"
const ConfirmedFailoverAlgorithm = "m4-confirmed-v1"
const AdaptiveTCPAlgorithm = "m4-graph-tcp-v1"

func (p Payload) Validate(now time.Time) error {
	return p.validate(now, false)
}

func (p Payload) validate(now time.Time, signing bool) error {
	bad := errors.New("invalid policy")
	keyBytes, keyError := base64.RawURLEncoding.Strict().DecodeString(p.KeyThumbprint)
	if p.SchemaVersion == 1 && p.KeyThumbprint != "" || p.SchemaVersion == 2 && (keyError != nil || len(keyBytes) != 32 || base64.RawURLEncoding.EncodeToString(keyBytes) != p.KeyThumbprint) {
		return bad
	}
	if p.Operation != "configure" && p.Operation != "release" {
		return bad
	}
	if (p.SchemaVersion != 1 && p.SchemaVersion != 2) || p.Revision < 1 || p.Revision > 9007199254740991 || p.SecurityEpoch < 0 || p.SecurityEpoch > 9007199254740991 || p.RevocationFloor < 0 || p.RevocationFloor > p.Revision || !identifier.MatchString(p.TargetDevice) || len(p.TargetDevice) < 8 || p.Audience != "syn443-device" {
		return bad
	}
	n := now.UnixMilli()
	if p.IssuedAtMs < 1 || p.IssuedAtMs > n+300000 || p.NotBeforeMs < p.IssuedAtMs || p.NotBeforeMs > n || p.RefreshAfterMs < p.NotBeforeMs || p.RefreshAfterMs > p.OfflineUntilMs || p.OfflineUntilMs <= n || p.OfflineUntilMs-p.IssuedAtMs > 604800000 {
		return bad
	}
	caps := map[string]bool{}
	allowed := map[string]bool{"engine-config.v1": true, "policy.es256.v1": true, "policy.keybound.v2": true, "tun.lease.v1": true, "netbird.direct": true, "netbird.vless": true, "overlay.credentials.v1": true, "route.health.v1": true, "route.failover.v1": true, ReserveProbeCooldown: true, RouteExitIP: true, RouteExitCountry: true, RouteDecision: true, DecisionBundleCapability: true, RouteAdaptiveTCP: true, RouteXHTTPXMux: true, RouteCheckPlanV2: true, RouteHTTPSStatus: true, RouteHTTPSBody: true, HomeWiFiProof: true, NetworkModeSelection: true, CellularDetectionCapability: true, NetBirdRestricted: true}
	if len(p.RequiredCapabilities) < 1 || len(p.RequiredCapabilities) > 16 ||
		p.AlgorithmRevision != BaselineAlgorithm && p.AlgorithmRevision != ConfirmedFailoverAlgorithm && p.AlgorithmRevision != AdaptiveTCPAlgorithm {
		return bad
	}
	for _, c := range p.RequiredCapabilities {
		if !allowed[c] || caps[c] {
			return bad
		}
		caps[c] = true
	}
	if !caps["engine-config.v1"] || !caps["tun.lease.v1"] {
		return bad
	}
	if (p.SchemaVersion == 2) != caps["policy.keybound.v2"] {
		return bad
	}
	engine, err := base64.RawURLEncoding.Strict().DecodeString(p.EngineConfigB64)
	sum := sha256.Sum256(engine)
	if err != nil || len(engine) < 1 || len(engine) > 262144 || !utf8.Valid(engine) || !json.Valid(engine) || hex.EncodeToString(sum[:]) != p.ContentHash {
		return bad
	}
	if caps[DecisionBundleCapability] != (p.DecisionBundle != "") || len(p.DecisionBundle) > maxDecisionBundle ||
		p.DecisionBundle != "" && (p.SchemaVersion != 2 || p.Operation != "configure" || p.AlgorithmRevision != ConfirmedFailoverAlgorithm || !caps[RouteDecision]) {
		return bad
	}
	var extensions map[string]json.RawMessage
	if identity.DecodeConfiguration(engine, &extensions) != nil || extensions == nil {
		return bad
	}
	outbounds, err := binding.OutboundsV1(extensions)
	if err != nil || !routecheck.ValidOutboundCarriers(outbounds, extensions["route_checks"] != nil) || !validRestrictedPlan(extensions, outbounds, caps) {
		return bad
	}
	// Old owner templates may still need the broker to materialize the
	// capability. A newly signed assignment must bind the actual device.
	if signing && p.Operation == "configure" {
		for _, node := range outbounds {
			if _, managed := node["managed"]; managed && (p.SchemaVersion != 2 || !caps[binding.CredentialCapability] || !binding.MaterializedV1(node)) {
				return bad
			}
		}
	}
	proof, hasProof := extensions["home_proof"]
	if hasProof != caps[HomeWiFiProof] || hasProof && (p.SchemaVersion != 2 || p.Operation != "configure" || !caps[RouteAdaptiveTCP] || !ValidHomeProofJSON(proof)) {
		return bad
	}
	mode, hasMode := extensions["network_mode"]
	if hasMode != caps[NetworkModeSelection] || hasMode && (p.SchemaVersion != 2 || p.Operation != "configure" || !caps[RouteAdaptiveTCP] || !ValidNetworkModeJSON(mode, hasProof)) {
		return bad
	}
	detection, hasDetection := extensions["cellular_detection"]
	if hasDetection != caps[CellularDetectionCapability] || hasDetection &&
		(p.SchemaVersion != 2 || p.Operation != "configure" || !caps[RouteAdaptiveTCP] || !ValidCellularDetectionJSON(detection)) {
		return bad
	}
	var routePlans []routecheck.Plan
	var configErr error
	if raw, present := extensions["route_checks"]; present {
		routePlans, configErr = routecheck.DecodePlans(raw)
	}
	if configErr != nil {
		return bad
	}
	var hasExitCheck, hasExitCountry, hasProfile, hasHTTPSStatus, hasHTTPSBody bool
	for _, group := range routePlans {
		hasProfile = hasProfile || group.Profile != nil
		for _, check := range group.AllChecks() {
			hasExitCheck = hasExitCheck || check.Method == "https_exit_ip"
			hasExitCountry = hasExitCountry || check.Method == "https_exit_country"
			hasHTTPSStatus = hasHTTPSStatus || check.Method == "https_status"
			hasHTTPSBody = hasHTTPSBody || check.Method == "https_body"
		}
	}
	if hasProfile != caps[RouteCheckPlanV2] || hasProfile && (p.SchemaVersion != 2 || p.Operation != "configure" || !caps["route.health.v1"]) {
		return bad
	}
	if hasHTTPSStatus != caps[RouteHTTPSStatus] || hasHTTPSStatus && (p.SchemaVersion != 2 || p.Operation != "configure" || !caps["route.health.v1"]) {
		return bad
	}
	if hasHTTPSBody != caps[RouteHTTPSBody] || hasHTTPSBody && (p.SchemaVersion != 2 || p.Operation != "configure" || !caps["route.health.v1"]) {
		return bad
	}
	if hasExitCheck != caps[RouteExitIP] || hasExitCheck &&
		(configErr != nil || p.SchemaVersion != 2 || p.Operation != "configure" || !caps["route.health.v1"]) {
		return bad
	}
	if hasExitCountry != caps[RouteExitCountry] || hasExitCountry &&
		(configErr != nil || p.SchemaVersion != 2 || p.Operation != "configure" || !caps["route.health.v1"]) {
		return bad
	}
	if (p.AlgorithmRevision == ConfirmedFailoverAlgorithm || p.AlgorithmRevision == AdaptiveTCPAlgorithm) != caps[RouteDecision] {
		return bad
	}
	adaptive, hasAdaptive := extensions["adaptive_routes"]
	if hasAdaptive != caps[RouteAdaptiveTCP] || hasAdaptive != (p.AlgorithmRevision == AdaptiveTCPAlgorithm) {
		return bad
	}
	_, legacyFailover := extensions["route_failover"]
	if hasProfile && legacyFailover {
		return bad
	}
	if hasAdaptive && (p.SchemaVersion != 2 || p.Operation != "configure" || !caps["route.health.v1"] ||
		caps["route.failover.v1"] || caps[ReserveProbeCooldown] || legacyFailover || len(adaptive) == 0 || strings.TrimSpace(string(adaptive)) == "null") {
		return bad
	}
	if requiresXMux, err := adaptiveUsesXMux(extensions); err != nil || requiresXMux != caps[RouteXHTTPXMux] {
		return bad
	}
	if caps[ReserveProbeCooldown] || p.AlgorithmRevision == ConfirmedFailoverAlgorithm {
		var config struct {
			Failover map[string]json.RawMessage `json:"route_failover"`
		}
		if p.SchemaVersion != 2 || p.Operation != "configure" || !caps["route.health.v1"] || !caps["route.failover.v1"] ||
			json.Unmarshal(engine, &config) != nil || config.Failover == nil {
			return bad
		}
	}
	return p.Activation.Validate()
}

func validActivationPort(u *url.URL) bool {
	// Port() reports an empty string for both a missing port and a trailing colon.
	// Only bracketed IPv6 hosts can contain additional colons.
	if strings.HasSuffix(u.Host, ":") || strings.Contains(u.Hostname(), ":") && !strings.HasPrefix(u.Host, "[") {
		return false
	}
	if u.Port() == "" {
		return true
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	return err == nil && port > 0
}

// Validate checks the same bounded activation contract used by signed policies.
// A portable configuration cannot relax the required HTTPS or local deadlines.
func (g Gate) Validate() error {
	bad := errors.New("invalid policy")
	if g.TimeoutSeconds < 30 || g.TimeoutSeconds > 120 || len(g.Checks) < 1 || len(g.Checks) > 8 {
		return bad
	}
	ids := map[string]bool{}
	requiredHTTPS := false
	for _, c := range g.Checks {
		if !identifier.MatchString(c.ID) || len(c.ID) > 48 || ids[c.ID] {
			return bad
		}
		ids[c.ID] = true
		switch c.Type {
		case "https_204":
			u, e := url.Parse(c.Target)
			if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" ||
				!ascii(c.Target) || len(c.Target) > 2048 || c.Port != 0 || c.Expected != "" || !validActivationPort(u) {
				return bad
			}
			requiredHTTPS = requiredHTTPS || c.Required
		case "tcp_banner":
			if !safeHost.MatchString(c.Target) || c.Port < 1 || c.Port > 65535 || len(c.Expected) < 1 || len(c.Expected) > 64 || !ascii(c.Expected) {
				return bad
			}
		default:
			return bad
		}
	}
	if !requiredHTTPS {
		return bad
	}
	return nil
}

// Strict JSON preflight preserves duplicate keys, rejects floats and bounds all containers.
func read(d *json.Decoder, depth int) (any, error) {
	if depth > 24 {
		return nil, errors.New("JSON depth")
	}
	token, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch v := token.(type) {
	case json.Delim:
		if v == '{' {
			m := map[string]any{}
			for d.More() {
				k, e := d.Token()
				if e != nil {
					return nil, e
				}
				key, ok := k.(string)
				if !ok || len(m) >= 64 {
					return nil, errors.New("object limit")
				}
				if _, exists := m[key]; exists {
					return nil, errors.New("duplicate key")
				}
				x, e := read(d, depth+1)
				if e != nil {
					return nil, e
				}
				m[key] = x
			}
			t, e := d.Token()
			if e != nil || t != json.Delim('}') {
				return nil, errors.New("object end")
			}
			return m, nil
		}
		if v == '[' {
			a := []any{}
			for d.More() {
				if len(a) >= 128 {
					return nil, errors.New("array limit")
				}
				x, e := read(d, depth+1)
				if e != nil {
					return nil, e
				}
				a = append(a, x)
			}
			t, e := d.Token()
			if e != nil || t != json.Delim(']') {
				return nil, errors.New("array end")
			}
			return a, nil
		}
		return nil, errors.New("delimiter")
	case json.Number:
		n, e := v.Int64()
		if e != nil || n < -9007199254740991 || n > 9007199254740991 {
			return nil, errors.New("safe integers only")
		}
		return n, nil
	case string:
		if !ascii(v) {
			return nil, errors.New("M1 metadata strings are ASCII")
		}
		return v, nil
	case bool, nil:
		return v, nil
	}
	return nil, errors.New("JSON type")
}
func Canonical(raw []byte) ([]byte, error) {
	if len(raw) > MaxBundle || !utf8.Valid(raw) {
		return nil, errors.New("JSON size/encoding")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	v, e := read(d, 0)
	if e != nil {
		return nil, e
	}
	if _, e = d.Token(); e != io.EOF {
		return nil, errors.New("trailing JSON")
	}
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if e = encoder.Encode(v); e != nil {
		return nil, e
	}
	return bytes.TrimSuffix(out.Bytes(), []byte{10}), nil
}
func Decode(raw []byte, now time.Time) (Payload, error) {
	return decodePayload(raw, now, false)
}
func decodePayload(raw []byte, now time.Time, signing bool) (Payload, error) {
	var p Payload
	clean, e := Canonical(raw)
	if e != nil {
		return p, e
	}
	if e = validateSchema(clean); e != nil {
		return p, e
	}
	d := json.NewDecoder(bytes.NewReader(clean))
	d.DisallowUnknownFields()
	if e = d.Decode(&p); e != nil {
		return p, errors.New("policy schema")
	}
	return p, p.validate(now, signing)
}
func Sign(raw []byte, kid string, key *ecdsa.PrivateKey, device string, revision int64, now time.Time) (string, error) {
	p, e := decodePayload(raw, now, true)
	if e != nil {
		return "", e
	}
	if key == nil || key.Curve != elliptic.P256() || !identifier.MatchString(kid) || p.TargetDevice != device || p.Revision != revision {
		return "", errors.New("publication scope mismatch")
	}
	if err := verifyDecisionBundle(p, map[string]*ecdsa.PublicKey{kid: &key.PublicKey}, now); err != nil {
		return "", err
	}
	payload, _ := Canonical(raw)
	return signDocument(payload, kid, "syn443-policy+jws", key)
}

func signDocument(payload []byte, kid, kind string, key *ecdsa.PrivateKey) (string, error) {
	header, err := Canonical([]byte(fmt.Sprintf(`{"alg":"ES256","kid":%q,"typ":%q}`, kid, kind)))
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding
	input := enc.EncodeToString(header) + "." + enc.EncodeToString(payload)
	digest := sha256.Sum256([]byte(input))
	r, s, e := ecdsa.Sign(rand.Reader, key, digest[:])
	if e != nil {
		return "", e
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return input + "." + enc.EncodeToString(signature), nil
}
func Inspect(envelope, device string) (Payload, error) {
	var p Payload
	parts := strings.Split(envelope, ".")
	if len(envelope) > MaxBundle || len(parts) != 3 {
		return p, errors.New("bundle format")
	}
	raw, e := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if e != nil {
		return p, e
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e = d.Decode(&p); e != nil || p.TargetDevice != device {
		return p, errors.New("bundle audience")
	}
	return p, nil
}
