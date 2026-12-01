package supportstatus

// AdminAction is the exact device scope parsed from an authenticated control
// envelope's payload. Its grant name identifies the permission to check.
type AdminAction struct {
	Grant        string
	TargetDevice string
	CommandID    string
	TTLSeconds   int
}

type adminCommandAddress struct {
	SchemaVersion int    `json:"schemaVersion"`
	TargetDevice  string `json:"targetDevice"`
	CommandID     string `json:"commandId"`
}

func IsAdminGrant(grant string) bool {
	switch grant {
	case RequestGrant, GetGrant, CancelGrant, ReadResultGrant:
		return true
	default:
		return false
	}
}

func DecodeAdminAction(grant string, raw []byte) (AdminAction, error) {
	switch grant {
	case RequestGrant:
		value, err := DecodeRequest(raw)
		if err != nil {
			return AdminAction{}, err
		}
		return AdminAction{Grant: grant, TargetDevice: value.TargetDevice, TTLSeconds: value.TTLSeconds}, nil
	case GetGrant, CancelGrant, ReadResultGrant:
		value, err := decode[adminCommandAddress](raw)
		if err != nil || value.SchemaVersion != 1 || !deviceID.MatchString(value.TargetDevice) || !digest(value.CommandID) {
			return AdminAction{}, ErrInvalid
		}
		return AdminAction{Grant: grant, TargetDevice: value.TargetDevice, CommandID: value.CommandID}, nil
	default:
		return AdminAction{}, ErrInvalid
	}
}

func (AdminAction) String() string   { return "SupportStatusAdminAction([redacted])" }
func (AdminAction) GoString() string { return "SupportStatusAdminAction([redacted])" }

// Metadata is the projection for request, inspect and cancel. A separate grant
// protects the result, including its digest and exact capture window.
type Metadata struct {
	SchemaVersion int    `json:"schemaVersion"`
	TargetDevice  string `json:"targetDevice"`
	CommandID     string `json:"commandId"`
	State         string `json:"state"`
	RequestedAtMs int64  `json:"requestedAtMs"`
	ExpiresAtMs   int64  `json:"expiresAtMs"`
}

type AdminResult struct {
	SchemaVersion    int      `json:"schemaVersion"`
	TargetDevice     string   `json:"targetDevice"`
	CommandID        string   `json:"commandId"`
	CapturedAfterMs  int64    `json:"capturedAfterMs"`
	CapturedBeforeMs int64    `json:"capturedBeforeMs"`
	AcceptedAtMs     int64    `json:"acceptedAtMs"`
	Snapshot         Snapshot `json:"snapshot"`
}

func (Metadata) String() string      { return "SupportStatusMetadata([redacted])" }
func (Metadata) GoString() string    { return "SupportStatusMetadata([redacted])" }
func (AdminResult) String() string   { return "SupportStatusAdminResult([redacted])" }
func (AdminResult) GoString() string { return "SupportStatusAdminResult([redacted])" }

// ProjectMetadata verifies the stored receipt's immutable binding before
// projecting the fields available with the metadata grant.
func ProjectMetadata(command Command, receipt Receipt) (Metadata, error) {
	if !validReceiptForCommand(command, receipt) {
		return Metadata{}, ErrInvalid
	}
	return Metadata{
		SchemaVersion: 1, TargetDevice: command.TargetDevice, CommandID: command.CommandID,
		State: receipt.State, RequestedAtMs: command.RequestedAtMs, ExpiresAtMs: command.ExpiresAtMs,
	}, nil
}

// ProjectAdminResult verifies stored data before returning it to a caller whose
// original and read scopes have already been checked in the transaction.
func ProjectAdminResult(command Command, receipt Receipt, result Result) (AdminResult, error) {
	if !validReceiptForCommand(command, receipt) || receipt.State != "completed" ||
		ValidateResultCaptureAt(result, receipt.AcceptedAtMs) != nil || result.CommandID != command.CommandID ||
		result.RequestHash != receipt.RequestHash || canonicalHash(result) != receipt.ResultHash ||
		result.CapturedAfterMs < command.RequestedAtMs || result.CapturedBeforeMs >= command.ExpiresAtMs {
		return AdminResult{}, ErrInvalid
	}
	return AdminResult{
		SchemaVersion: 1, TargetDevice: command.TargetDevice, CommandID: command.CommandID,
		CapturedAfterMs: result.CapturedAfterMs, CapturedBeforeMs: result.CapturedBeforeMs,
		AcceptedAtMs: receipt.AcceptedAtMs, Snapshot: result.Snapshot,
	}, nil
}
