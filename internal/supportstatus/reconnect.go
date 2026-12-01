package supportstatus

const (
	ReconnectAction           = "runtime.reconnect.suggest.v1"
	ReconnectRequestGrant     = "support.reconnect.suggest"
	ReconnectGetGrant         = "support.reconnect.get"
	ReconnectCancelGrant      = "support.reconnect.cancel"
	ReconnectReadResultGrant  = "support.reconnect.result.read"
	ReconnectApprovalType     = "syn443-support-reconnect-approval+jws"
	ReconnectApprovalAudience = "syn443-support-reconnect-publisher"
	ReconnectPermitType       = "syn443-support-reconnect+jws"
	ReconnectPermitAudience   = "syn443-support-reconnect"
)

// These types reuse existing field layouts without accepting the status purpose.
type ReconnectRequest Request
type ReconnectCommand Command
type ReconnectPermitClaims PermitClaims

// ReconnectApprovalClaims is internal to CONFIG/POLICY. The opaque requester
// digest and exact grant incarnation stay out of the device permit and result.
type ReconnectApprovalClaims struct {
	SchemaVersion           int    `json:"schemaVersion"`
	Audience                string `json:"audience"`
	CommandID               string `json:"commandId"`
	RequestHash             string `json:"requestHash"`
	RequestedBy             string `json:"requestedBy"`
	RequestGrantIncarnation int64  `json:"requestGrantIncarnation"`
	ApprovedAtMs            int64  `json:"approvedAtMs"`
	ExpiresAtMs             int64  `json:"expiresAtMs"`
}

type ReconnectDisposition string

const (
	ReconnectAcknowledged ReconnectDisposition = "acknowledged"
	ReconnectDismissed    ReconnectDisposition = "dismissed"
)

type ReconnectResult struct {
	SchemaVersion int                  `json:"schemaVersion"`
	Action        string               `json:"action"`
	CommandID     string               `json:"commandId"`
	RequestHash   string               `json:"requestHash"`
	PermitHash    string               `json:"permitHash"`
	Disposition   ReconnectDisposition `json:"disposition"`
}

// ReconnectReceipt records only a user's response to the suggestion. It cannot
// describe a VPN state or certify an attempt to reconnect.
type ReconnectReceipt struct {
	SchemaVersion int    `json:"schemaVersion"`
	Action        string `json:"action"`
	CommandID     string `json:"commandId"`
	RequestHash   string `json:"requestHash"`
	State         string `json:"state"`
	ResultHash    string `json:"resultHash"`
	AcceptedAtMs  int64  `json:"acceptedAtMs"`
}

// ReconnectBinding and ReconnectOperatorBinding are trusted caller inputs, never
// decoded from the wire. Read the current bindings under the same transaction
// as the proposed effect and enforce the original request grant on every effect.
type ReconnectBinding struct {
	TargetDevice         string
	KeyThumbprint        string
	AuthorizationBinding string
	SecurityEpoch        int64
	RevocationFloor      int64
	UntilMs              int64
}

type ReconnectOperatorBinding struct {
	RequesterHash    string
	GrantIncarnation int64
	UntilMs          int64
}

func (ReconnectRequest) String() string        { return "ReconnectRequest([redacted])" }
func (ReconnectRequest) GoString() string      { return "ReconnectRequest([redacted])" }
func (ReconnectCommand) String() string        { return "ReconnectCommand([redacted])" }
func (ReconnectCommand) GoString() string      { return "ReconnectCommand([redacted])" }
func (ReconnectPermitClaims) String() string   { return "ReconnectPermitClaims([unverified,redacted])" }
func (ReconnectPermitClaims) GoString() string { return "ReconnectPermitClaims([unverified,redacted])" }
func (ReconnectApprovalClaims) String() string {
	return "ReconnectApprovalClaims([unverified,redacted])"
}
func (ReconnectApprovalClaims) GoString() string {
	return "ReconnectApprovalClaims([unverified,redacted])"
}
func (ReconnectResult) String() string          { return "ReconnectResult([redacted])" }
func (ReconnectResult) GoString() string        { return "ReconnectResult([redacted])" }
func (ReconnectReceipt) String() string         { return "ReconnectReceipt([redacted])" }
func (ReconnectReceipt) GoString() string       { return "ReconnectReceipt([redacted])" }
func (ReconnectBinding) String() string         { return "ReconnectBinding([redacted])" }
func (ReconnectBinding) GoString() string       { return "ReconnectBinding([redacted])" }
func (ReconnectOperatorBinding) String() string { return "ReconnectOperatorBinding([redacted])" }
func (ReconnectOperatorBinding) GoString() string {
	return "ReconnectOperatorBinding([redacted])"
}

func (r ReconnectRequest) Validate() error {
	if r.SchemaVersion != 1 || r.Action != ReconnectAction || !deviceID.MatchString(r.TargetDevice) ||
		r.TTLSeconds < MinTTLSeconds || r.TTLSeconds > MaxTTLSeconds {
		return ErrInvalid
	}
	return nil
}

// ValidateReconnectCommandForRequest checks the admitted request before the
// server persists the original command and expiry. Do not rebuild it on retry.
func ValidateReconnectCommandForRequest(c ReconnectCommand, r ReconnectRequest) error {
	if c.Validate() != nil || r.Validate() != nil || c.TargetDevice != r.TargetDevice ||
		c.ExpiresAtMs-c.RequestedAtMs != int64(r.TTLSeconds)*1000 {
		return ErrInvalid
	}
	return nil
}

func (c ReconnectCommand) Validate() error {
	lifetime := c.ExpiresAtMs - c.RequestedAtMs
	if c.SchemaVersion != 1 || c.Action != ReconnectAction || !digest(c.CommandID) || !deviceID.MatchString(c.TargetDevice) ||
		!digest(c.KeyThumbprint) || !digest(c.AuthorizationBinding) || !timestamp(c.SecurityEpoch) ||
		!timestamp(c.RevocationFloor) || !timestamp(c.RequestedAtMs) || !timestamp(c.ExpiresAtMs) ||
		lifetime < MinTTLSeconds*1000 || lifetime > MaxTTLSeconds*1000 || lifetime%1000 != 0 {
		return ErrInvalid
	}
	return nil
}

func (p ReconnectPermitClaims) Validate() error {
	if p.SchemaVersion != 1 || p.Audience != ReconnectPermitAudience || p.Scope != ReconnectAction ||
		!digest(p.CommandID) || !digest(p.RequestHash) || !deviceID.MatchString(p.TargetDevice) ||
		!digest(p.KeyThumbprint) || !digest(p.AuthorizationBinding) || !timestamp(p.SecurityEpoch) ||
		!timestamp(p.RevocationFloor) || !timestamp(p.RequestedAtMs) || !timestamp(p.IssuedAtMs) ||
		!timestamp(p.ExpiresAtMs) || p.IssuedAtMs < p.RequestedAtMs || p.ExpiresAtMs <= p.IssuedAtMs ||
		p.ExpiresAtMs-p.RequestedAtMs > MaxTTLSeconds*1000 {
		return ErrInvalid
	}
	return nil
}

func (a ReconnectApprovalClaims) Validate() error {
	if a.SchemaVersion != 1 || a.Audience != ReconnectApprovalAudience || !digest(a.CommandID) || !digest(a.RequestHash) ||
		!digest(a.RequestedBy) || !timestamp(a.RequestGrantIncarnation) || !timestamp(a.ApprovedAtMs) ||
		!timestamp(a.ExpiresAtMs) || a.ExpiresAtMs <= a.ApprovedAtMs || a.ExpiresAtMs-a.ApprovedAtMs > MaxTTLSeconds*1000 {
		return ErrInvalid
	}
	return nil
}

func (r ReconnectResult) Validate() error {
	if r.SchemaVersion != 1 || r.Action != ReconnectAction ||
		!digest(r.CommandID) || !digest(r.RequestHash) || !digest(r.PermitHash) ||
		r.Disposition != ReconnectAcknowledged && r.Disposition != ReconnectDismissed {
		return ErrInvalid
	}
	return nil
}

func (r ReconnectReceipt) Validate() error {
	if r.SchemaVersion != 1 || r.Action != ReconnectAction || !digest(r.CommandID) || !digest(r.RequestHash) {
		return ErrInvalid
	}
	switch r.State {
	case "requested":
		if r.ResultHash != "" || r.AcceptedAtMs != 0 {
			return ErrInvalid
		}
	case string(ReconnectAcknowledged), string(ReconnectDismissed):
		if !digest(r.ResultHash) || !timestamp(r.AcceptedAtMs) {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	return nil
}

func ReconnectRequestHash(c ReconnectCommand) (string, error) {
	if err := c.Validate(); err != nil {
		return "", err
	}
	return canonicalHash(c), nil
}

func ReconnectResultHash(r ReconnectResult) (string, error) {
	if err := r.Validate(); err != nil {
		return "", err
	}
	return canonicalHash(r), nil
}

// ValidateReconnectOriginalOperator compares the original, independently
// verified approval to the exact current requester grant for this command.
// This check can also run after the approval's signing window, for readback.
func ValidateReconnectOriginalOperator(a ReconnectApprovalClaims, c ReconnectCommand, operator ReconnectOperatorBinding, nowMs int64) error {
	hash, err := ReconnectRequestHash(c)
	if err != nil || a.Validate() != nil || !timestamp(nowMs) || !timestamp(operator.UntilMs) || nowMs >= operator.UntilMs ||
		a.CommandID != c.CommandID || a.RequestHash != hash || a.RequestedBy != operator.RequesterHash ||
		a.RequestGrantIncarnation != operator.GrantIncarnation || a.ApprovedAtMs < c.RequestedAtMs ||
		a.ApprovedAtMs > nowMs || a.ExpiresAtMs > c.ExpiresAtMs {
		return ErrInvalid
	}
	return nil
}

// ValidateReconnectApprovalForCommand checks claims supplied by a separate
// trusted signature verifier at issuance time. It never verifies a signature.
func ValidateReconnectApprovalForCommand(a ReconnectApprovalClaims, c ReconnectCommand, operator ReconnectOperatorBinding, nowMs int64) error {
	if ValidateReconnectOriginalOperator(a, c, operator, nowMs) != nil ||
		nowMs-a.ApprovedAtMs > 180_000 || a.ExpiresAtMs > operator.UntilMs || nowMs >= a.ExpiresAtMs {
		return ErrInvalid
	}
	return nil
}

// ValidateReconnectPermitForCommand only checks untrusted claims against a
// verified command and a live device binding. The caller separately verifies
// the exact JWS type, trusted key, signature and canonical payload.
func ValidateReconnectPermitForCommand(p ReconnectPermitClaims, c ReconnectCommand, live ReconnectBinding, nowMs int64) error {
	hash, err := ReconnectRequestHash(c)
	if err != nil || p.Validate() != nil || !timestamp(nowMs) || !timestamp(live.UntilMs) ||
		nowMs < p.IssuedAtMs || nowMs >= p.ExpiresAtMs || p.ExpiresAtMs > c.ExpiresAtMs || p.ExpiresAtMs > live.UntilMs ||
		p.CommandID != c.CommandID || p.RequestHash != hash || p.RequestedAtMs != c.RequestedAtMs ||
		p.TargetDevice != c.TargetDevice || p.TargetDevice != live.TargetDevice ||
		p.KeyThumbprint != c.KeyThumbprint || p.KeyThumbprint != live.KeyThumbprint ||
		p.AuthorizationBinding != c.AuthorizationBinding || p.AuthorizationBinding != live.AuthorizationBinding ||
		p.SecurityEpoch != c.SecurityEpoch || p.SecurityEpoch != live.SecurityEpoch ||
		p.RevocationFloor != c.RevocationFloor || p.RevocationFloor != live.RevocationFloor {
		return ErrInvalid
	}
	return nil
}

// ValidateReconnectIssuance binds the independently verified CONFIG approval to
// the proposed POLICY permit. The command, device and operator inputs must come
// from the same revalidated authority scope. Time is the permit signing time.
func ValidateReconnectIssuance(p ReconnectPermitClaims, a ReconnectApprovalClaims, c ReconnectCommand, live ReconnectBinding, operator ReconnectOperatorBinding, nowMs int64) error {
	if ValidateReconnectApprovalForCommand(a, c, operator, nowMs) != nil ||
		ValidateReconnectPermitForCommand(p, c, live, nowMs) != nil ||
		p.IssuedAtMs != nowMs || p.IssuedAtMs < a.ApprovedAtMs || p.ExpiresAtMs > a.ExpiresAtMs {
		return ErrInvalid
	}
	return nil
}

// ValidateReconnectResultForCommand requires the digest of the original
// independently verified compact permit. DPoP and original/current grants are
// separate checks. A response never constitutes permission to reconnect.
func ValidateReconnectResultForCommand(r ReconnectResult, p ReconnectPermitClaims, c ReconnectCommand, live ReconnectBinding, permitHash string, nowMs int64) error {
	if r.Validate() != nil || ValidateReconnectPermitForCommand(p, c, live, nowMs) != nil || !digest(permitHash) ||
		r.PermitHash != permitHash || r.CommandID != c.CommandID || r.RequestHash != p.RequestHash {
		return ErrInvalid
	}
	return nil
}

func NewReconnectReceipt(c ReconnectCommand) (ReconnectReceipt, error) {
	hash, err := ReconnectRequestHash(c)
	if err != nil {
		return ReconnectReceipt{}, err
	}
	return ReconnectReceipt{
		SchemaVersion: 1, Action: ReconnectAction, CommandID: c.CommandID, RequestHash: hash, State: "requested",
	}, nil
}

// TransitionReconnect settles one device response. An exact semantic replay
// before expiry returns the original receipt, once the caller separately
// verifies its exact authenticated input and current original requester grant.
// Backend cancellation and historical receipt access are separate operations.
func TransitionReconnect(c ReconnectCommand, p ReconnectPermitClaims, live ReconnectBinding, permitHash string, prior ReconnectReceipt, result ReconnectResult, nowMs int64) (ReconnectReceipt, error) {
	if ValidateReconnectResultForCommand(result, p, c, live, permitHash, nowMs) != nil ||
		prior.Validate() != nil || prior.CommandID != c.CommandID || prior.RequestHash != p.RequestHash {
		return ReconnectReceipt{}, ErrInvalid
	}
	hash := canonicalHash(result)
	state := string(result.Disposition)
	if prior.State == "requested" {
		prior.State, prior.ResultHash, prior.AcceptedAtMs = state, hash, nowMs
		return prior, nil
	}
	if prior.AcceptedAtMs < p.IssuedAtMs || prior.AcceptedAtMs > nowMs {
		return ReconnectReceipt{}, ErrInvalid
	}
	if prior.State == state && prior.ResultHash == hash {
		return prior, nil
	}
	return ReconnectReceipt{}, ErrConflict
}

type reconnectDocument interface{ Validate() error }

func decodeReconnect[T reconnectDocument](raw []byte) (T, error) {
	value, err := decode[T](raw)
	if err == nil {
		err = value.Validate()
	}
	return value, err
}

func DecodeReconnectRequest(raw []byte) (ReconnectRequest, error) {
	return decodeReconnect[ReconnectRequest](raw)
}
func DecodeReconnectCommand(raw []byte) (ReconnectCommand, error) {
	return decodeReconnect[ReconnectCommand](raw)
}
func DecodeReconnectApprovalClaims(raw []byte) (ReconnectApprovalClaims, error) {
	return decodeReconnect[ReconnectApprovalClaims](raw)
}
func DecodeReconnectPermitClaims(raw []byte) (ReconnectPermitClaims, error) {
	return decodeReconnect[ReconnectPermitClaims](raw)
}
func DecodeReconnectResult(raw []byte) (ReconnectResult, error) {
	return decodeReconnect[ReconnectResult](raw)
}
func DecodeReconnectReceipt(raw []byte) (ReconnectReceipt, error) {
	return decodeReconnect[ReconnectReceipt](raw)
}
