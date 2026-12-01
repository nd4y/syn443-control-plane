package contract

// Result contains an explicitly submitted, request-specific observation.
// Checks use the declared profile order. They do not carry names, network
// targets, timing, interface data or a local engine request ID.
type Result struct {
	SchemaVersion int           `json:"schemaVersion"`
	Action        string        `json:"action"`
	CommandID     string        `json:"commandId"`
	RequestHash   string        `json:"requestHash"`
	PermitHash    string        `json:"permitHash"`
	Outcome       string        `json:"outcome"`
	Checks        []CheckResult `json:"checks"`
}

type CheckResult struct {
	Outcome string `json:"outcome"`
	Code    string `json:"code"`
}

func (Result) String() string   { return "AssignedRouteResult([unverified,redacted])" }
func (Result) GoString() string { return "AssignedRouteResult([unverified,redacted])" }

func (r Result) Validate() error {
	if r.SchemaVersion != 1 || r.Action != Action || !canonicalDigest(r.CommandID) || !canonicalDigest(r.RequestHash) ||
		!canonicalDigest(r.PermitHash) || len(r.Checks) < 1 || len(r.Checks) > 4 ||
		(r.Outcome != "TRUE" && r.Outcome != "FALSE" && r.Outcome != "UNKNOWN") {
		return ErrInvalid
	}
	decisive := false
	for _, check := range r.Checks {
		if !check.valid() {
			return ErrInvalid
		}
		decisive = decisive || check.Outcome == r.Outcome
	}
	if r.Outcome != "UNKNOWN" && !decisive {
		return ErrInvalid
	}
	return nil
}

func (r CheckResult) valid() bool {
	switch r.Outcome {
	case "TRUE":
		return r.Code == "ok"
	case "FALSE":
		switch r.Code {
		case "dial_failed", "check_timeout", "tls_failed", "ssh_banner_mismatch", "request_failed", "response_failed",
			"http_response_mismatch", "exit_evidence_invalid", "exit_ip_mismatch", "exit_country_mismatch":
			return true
		}
	case "UNKNOWN":
		switch r.Code {
		case "probe_unavailable", "cancelled", "check_timeout", "unsupported", "outbound_unavailable":
			return true
		}
	case "SKIPPED":
		return r.Code == "not_checked"
	}
	return false
}

func DecodeResult(raw []byte) (Result, error) {
	var value Result
	if err := decode(raw, &value); err != nil {
		return Result{}, err
	}
	return value, nil
}

// MatchVerifiedPermit checks the report against previously verified current
// claims and the exact signed profile size. It does not verify a signature.
func (r Result) MatchVerifiedPermit(p PermitClaims, originalPermitHash string, checkCount int) error {
	if r.Validate() != nil || !canonicalDigest(originalPermitHash) || r.PermitHash != originalPermitHash ||
		r.CommandID != p.CommandID || r.RequestHash != p.RequestHash || len(r.Checks) != checkCount {
		return ErrInvalid
	}
	return nil
}
