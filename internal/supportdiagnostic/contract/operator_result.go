package contract

const ReadResultGrant = "support.route-diagnostic.result.read"

const ResultReadPath = "/v1/control/route-diagnostic/result"

// ResultReadRequest addresses one original command, never an arbitrary probe.
type ResultReadRequest struct {
	SchemaVersion int    `json:"schemaVersion"`
	Action        string `json:"action"`
	TargetDevice  string `json:"targetDevice"`
	CommandID     string `json:"commandId"`
}

// RetainedResultView is an accepted historical observation, not current health.
// AcceptedAtMs is server acceptance time, not a client measurement timestamp.
// Checks retain their original profile order. No proof or endpoint is exposed.
type RetainedResultView struct {
	SchemaVersion   int            `json:"schemaVersion"`
	Action          string         `json:"action"`
	TargetDevice    string         `json:"targetDevice"`
	CommandID       string         `json:"commandId"`
	RouteRef        RouteReference `json:"routeRef"`
	State           string         `json:"state"`
	Observation     string         `json:"observation"`
	AcceptedAtMs    int64          `json:"acceptedAtMs"`
	RetainedUntilMs int64          `json:"retainedUntilMs"`
	Outcome         string         `json:"outcome"`
	Checks          []CheckResult  `json:"checks"`
}

func (ResultReadRequest) String() string      { return "RouteResultRead([redacted])" }
func (v ResultReadRequest) GoString() string  { return v.String() }
func (RetainedResultView) String() string     { return "RetainedRouteResult([redacted])" }
func (v RetainedResultView) GoString() string { return v.String() }

func (r ResultReadRequest) Validate() error {
	if r.SchemaVersion != 1 || r.Action != Action || !deviceID.MatchString(r.TargetDevice) || !canonicalDigest(r.CommandID) {
		return ErrInvalid
	}
	return nil
}
func DecodeResultReadRequest(raw []byte) (ResultReadRequest, error) {
	var r ResultReadRequest
	if decode(raw, &r) != nil {
		return ResultReadRequest{}, ErrInvalid
	}
	return r, nil
}

// ProjectRetainedResult accepts already verified original custody. It grants
// neither current read access nor permission to execute/retry the diagnostic.
func ProjectRetainedResult(c Command, result Result, receipt DeviceReceipt, retainedUntilMs int64) (RetainedResultView, error) {
	hash, err := CommandHash(c)
	if err != nil || result.Validate() != nil || receipt.Validate() != nil ||
		result.CommandID != c.CommandID || result.RequestHash != hash || receipt.CommandID != c.CommandID || receipt.RequestHash != hash ||
		receipt.AcceptedAtMs < c.RequestedAtMs || receipt.AcceptedAtMs >= c.ExpiresAtMs || !positive(retainedUntilMs) ||
		retainedUntilMs-c.ExpiresAtMs < 900000 || retainedUntilMs-c.ExpiresAtMs > 2592000000 {
		return RetainedResultView{}, ErrInvalid
	}
	return RetainedResultView{1, Action, c.TargetDevice, c.CommandID, c.RouteRef, "completed", "retained",
		receipt.AcceptedAtMs, retainedUntilMs, result.Outcome, append([]CheckResult(nil), result.Checks...)}, nil
}

// Validate checks only the closed retained projection, not current authority.
func (v RetainedResultView) Validate() error {
	if v.SchemaVersion != 1 || v.Action != Action || !deviceID.MatchString(v.TargetDevice) || !canonicalDigest(v.CommandID) || !v.RouteRef.valid() ||
		v.State != "completed" || v.Observation != "retained" || !positive(v.AcceptedAtMs) || !positive(v.RetainedUntilMs) || v.RetainedUntilMs <= v.AcceptedAtMs ||
		len(v.Checks) < 1 || len(v.Checks) > 4 || (v.Outcome != "TRUE" && v.Outcome != "FALSE" && v.Outcome != "UNKNOWN") {
		return ErrInvalid
	}
	decisive := false
	for _, check := range v.Checks {
		if !check.valid() {
			return ErrInvalid
		}
		decisive = decisive || check.Outcome == v.Outcome
	}
	if v.Outcome != "UNKNOWN" && !decisive {
		return ErrInvalid
	}
	return nil
}
