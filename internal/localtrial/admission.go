package localtrial

import (
	"bytes"
	"encoding/json"
	"net/url"
	"regexp"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

const MaxAdmissionBytes = 1024

var admissionRequestID = regexp.MustCompile(`^[A-Za-z0-9_-]{24,128}$`)

type AdmissionEnvelope struct {
	Version   int             `json:"version"`
	Action    string          `json:"action"`
	RequestID string          `json:"requestId"`
	Payload   json.RawMessage `json:"payload"`
}

func (AdmissionEnvelope) String() string     { return "LocalTrialAdmissionEnvelope([redacted])" }
func (e AdmissionEnvelope) GoString() string { return e.String() }

// DecodeAdmissionEnvelope is the single classification for replay ownership
// and dispatch. Exact reconstruction rejects duplicate/case-alias keys,
// alternate encodings, unknown fields and version/action disagreement.
func DecodeAdmissionEnvelope(raw []byte) (AdmissionEnvelope, error) {
	var e AdmissionEnvelope
	if len(raw) == 0 || len(raw) > 2048 || identity.Decode(raw, &e, true) != nil || e.Version != 1 || e.Action != Action || !admissionRequestID.MatchString(e.RequestID) {
		return AdmissionEnvelope{}, ErrInvalid
	}
	p, err := DecodeAdmissionRequest(e.Payload)
	if err != nil {
		return AdmissionEnvelope{}, ErrInvalid
	}
	canonical, err := json.Marshal(map[string]any{"version": 1, "action": Action, "requestId": e.RequestID, "payload": map[string]any{
		"schemaVersion": 1, "trialId": p.TrialID, "previewId": p.PreviewID, "previewHash": p.PreviewHash, "witnessId": p.WitnessID}})
	if err != nil || !bytes.Equal(canonical, raw) {
		return AdmissionEnvelope{}, ErrInvalid
	}
	return e, nil
}

// AdmissionRequest joins an explicit administrative intent to an independently
// authenticated enrolled-device witness. It is neither a trial permit nor a
// request to execute, publish, decrypt or deliver a configuration.
type AdmissionRequest struct {
	SchemaVersion int    `json:"schemaVersion"`
	TrialID       string `json:"trialId"`
	PreviewID     string `json:"previewId"`
	PreviewHash   string `json:"previewHash"`
	WitnessID     string `json:"witnessId"`
}

func (AdmissionRequest) String() string     { return "LocalTrialAdmissionRequest([redacted])" }
func (v AdmissionRequest) GoString() string { return v.String() }

func DecodeAdmissionRequest(raw []byte) (AdmissionRequest, error) {
	var v AdmissionRequest
	if len(raw) == 0 || len(raw) > MaxAdmissionBytes || identity.Decode(raw, &v, true) != nil ||
		v.SchemaVersion != 1 || !digest(v.TrialID) || !admissionRequestID.MatchString(v.PreviewID) ||
		!digest(v.PreviewHash) || !digest(v.WitnessID) {
		return AdmissionRequest{}, ErrInvalid
	}
	return v, nil
}

// AdmissionIntentHash deliberately excludes the subsequently issued witness
// reference, avoiding a circular commitment. The device's signed witness binds
// this intent plus its own device and exact acknowledged baseline. The final
// administrative DPoP proof covers the entire request including WitnessID.
func AdmissionIntentHash(origin, actor, requestID string, v AdmissionRequest) (string, error) {
	u, err := url.Parse(origin)
	if err != nil || len(origin) > 2048 || u.Scheme != "https" || u.Hostname() == "" ||
		u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		u.String() != origin || !digest(actor) || !admissionRequestID.MatchString(requestID) ||
		v.SchemaVersion != 1 || !digest(v.TrialID) || !admissionRequestID.MatchString(v.PreviewID) || !digest(v.PreviewHash) {
		return "", ErrInvalid
	}
	raw, err := json.Marshal(map[string]string{
		"domain": "syn443.local-trial-intent/v1", "origin": origin, "actor": actor, "action": Action,
		"requestId": requestID, "trialId": v.TrialID, "previewId": v.PreviewID, "previewHash": v.PreviewHash,
	})
	if err != nil {
		return "", ErrInvalid
	}
	return identity.Hash(raw), nil
}
