package contract

import "github.com/nd4y/syn443-control-plane/internal/supportstatus"

const (
	ApprovalType     = "syn443-support-route-diagnostic-approval+jws"
	ApprovalAudience = "syn443-support-route-diagnostic-publisher"
	PermitType       = "syn443-support-route-diagnostic+jws"
	PermitAudience   = "syn443-support-route-diagnostic"
)

// These layouts match the existing support command family. Their action,
// audience, signed-document type and validation are specific to a named check.
type ApprovalClaims supportstatus.ReconnectApprovalClaims
type PermitClaims supportstatus.PermitClaims
type OperatorBinding supportstatus.ReconnectOperatorBinding

// LiveBinding comes from independently verified current account, device and
// active policy state. UntilMs includes the verified policy cutoff and the
// device authority deadline. A request's fields are not authority evidence.
type LiveBinding struct {
	supportstatus.ReconnectBinding
	RouteRef   RouteReference
	CheckCount int
}

func (ApprovalClaims) String() string    { return "AssignedRouteApproval([unverified,redacted])" }
func (ApprovalClaims) GoString() string  { return "AssignedRouteApproval([unverified,redacted])" }
func (PermitClaims) String() string      { return "AssignedRoutePermit([unverified,redacted])" }
func (PermitClaims) GoString() string    { return "AssignedRoutePermit([unverified,redacted])" }
func (OperatorBinding) String() string   { return "AssignedRouteOperatorBinding([redacted])" }
func (OperatorBinding) GoString() string { return "AssignedRouteOperatorBinding([redacted])" }
func (LiveBinding) String() string       { return "AssignedRouteBinding([redacted])" }
func (LiveBinding) GoString() string     { return "AssignedRouteBinding([redacted])" }

func (a ApprovalClaims) Validate() error {
	if a.SchemaVersion != 1 || a.Audience != ApprovalAudience || !canonicalDigest(a.CommandID) ||
		!canonicalDigest(a.RequestHash) || !canonicalDigest(a.RequestedBy) || !positive(a.RequestGrantIncarnation) ||
		!positive(a.ApprovedAtMs) || !positive(a.ExpiresAtMs) || a.ExpiresAtMs <= a.ApprovedAtMs ||
		a.ExpiresAtMs-a.ApprovedAtMs > MaxTTLSeconds*1000 {
		return ErrInvalid
	}
	return nil
}

func (p PermitClaims) Validate() error {
	if p.SchemaVersion != 1 || p.Audience != PermitAudience || p.Scope != Action || !canonicalDigest(p.CommandID) ||
		!canonicalDigest(p.RequestHash) || !deviceID.MatchString(p.TargetDevice) || !canonicalDigest(p.KeyThumbprint) ||
		!canonicalDigest(p.AuthorizationBinding) || !positive(p.SecurityEpoch) || !positive(p.RevocationFloor) ||
		!positive(p.RequestedAtMs) || !positive(p.IssuedAtMs) || !positive(p.ExpiresAtMs) ||
		p.IssuedAtMs < p.RequestedAtMs || p.ExpiresAtMs <= p.IssuedAtMs || p.ExpiresAtMs-p.RequestedAtMs > MaxTTLSeconds*1000 {
		return ErrInvalid
	}
	return nil
}

func DecodeApprovalClaims(raw []byte) (ApprovalClaims, error) {
	var value ApprovalClaims
	if err := decode(raw, &value); err != nil {
		return ApprovalClaims{}, err
	}
	return value, nil
}

func DecodePermitClaims(raw []byte) (PermitClaims, error) {
	var value PermitClaims
	if err := decode(raw, &value); err != nil {
		return PermitClaims{}, err
	}
	return value, nil
}

func ValidateApprovalForCommand(a ApprovalClaims, c Command, operator OperatorBinding, nowMs int64) error {
	hash, err := CommandHash(c)
	if err != nil || a.Validate() != nil || !positive(nowMs) || !positive(operator.UntilMs) ||
		nowMs < a.ApprovedAtMs || nowMs >= a.ExpiresAtMs || nowMs >= operator.UntilMs ||
		a.CommandID != c.CommandID || a.RequestHash != hash || a.RequestedBy != operator.RequesterHash ||
		a.RequestGrantIncarnation != operator.GrantIncarnation || a.ApprovedAtMs < c.RequestedAtMs ||
		a.ExpiresAtMs > c.ExpiresAtMs || a.ExpiresAtMs > operator.UntilMs {
		return ErrInvalid
	}
	return nil
}

// ValidatePermitAuthority compares the first verified CONFIG and POLICY claims
// with the same current subject and exact route. This checks data, not signer
// trust or whether the user authorized the foreground check.
func ValidatePermitAuthority(p PermitClaims, a ApprovalClaims, c Command, live LiveBinding, operator OperatorBinding, nowMs int64) error {
	if ValidateApprovalForCommand(a, c, operator, nowMs) != nil || p.Validate() != nil || !positive(live.UntilMs) ||
		nowMs < p.IssuedAtMs || nowMs >= p.ExpiresAtMs || p.IssuedAtMs < a.ApprovedAtMs ||
		p.ExpiresAtMs > a.ExpiresAtMs || p.ExpiresAtMs > live.UntilMs || c.RouteRef != live.RouteRef ||
		p.CommandID != c.CommandID || p.RequestHash != a.RequestHash || p.RequestedAtMs != c.RequestedAtMs ||
		p.TargetDevice != c.TargetDevice || p.TargetDevice != live.TargetDevice ||
		p.KeyThumbprint != c.KeyThumbprint || p.KeyThumbprint != live.KeyThumbprint ||
		p.AuthorizationBinding != c.AuthorizationBinding || p.AuthorizationBinding != live.AuthorizationBinding ||
		p.SecurityEpoch != c.SecurityEpoch || p.SecurityEpoch != live.SecurityEpoch ||
		p.RevocationFloor != c.RevocationFloor || p.RevocationFloor != live.RevocationFloor {
		return ErrInvalid
	}
	return nil
}

func ValidateIssuance(p PermitClaims, a ApprovalClaims, c Command, live LiveBinding, operator OperatorBinding, nowMs int64) error {
	if ValidatePermitAuthority(p, a, c, live, operator, nowMs) != nil || p.IssuedAtMs != nowMs || nowMs-a.ApprovedAtMs > 180_000 {
		return ErrInvalid
	}
	return nil
}
