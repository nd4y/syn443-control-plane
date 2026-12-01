package enrollment

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

const supportStatusOfferPath = "/v1/device/support-status/offer"
const supportStatusResultPath = "/v1/device/support-status/result"
const supportStatusDeviceBodyLimit = supportstatus.MaxDocumentBytes

// This private, nil-by-default seam requires trusted API initialization.
// The backend locks the original request and revalidates
// approved-device authority, current operator grant/epoch/floor and the stored
// signed permit in this tx.
// Result must distinguish first acceptance from an exact historical retry itself;
// there is deliberately no caller-supplied historical/bypass permission.
type supportStatusDeviceBackend interface {
	Offer(context.Context, *sql.Tx, DeviceAuthority, time.Time) (*supportStatusDeviceOffer, error)
	Result(context.Context, *sql.Tx, DeviceAuthority, supportstatus.Result, []byte, time.Time) (supportStatusDeviceReceipt, error)
}

type supportStatusDeviceOffer struct {
	Command supportstatus.Command `json:"command"`
	Permit  string                `json:"permit"`
	// Finite current original-request authority, checked again before commit.
	UntilMs int64 `json:"-"`
}

type supportStatusDeviceReceipt struct {
	Receipt supportstatus.Receipt
	// Current backend authorization, not an expired historical command lease.
	UntilMs int64
}

func (supportStatusDeviceOffer) String() string     { return "SupportStatusDeviceOffer([redacted])" }
func (supportStatusDeviceOffer) GoString() string   { return "SupportStatusDeviceOffer([redacted])" }
func (supportStatusDeviceReceipt) String() string   { return "SupportStatusDeviceReceipt([redacted])" }
func (supportStatusDeviceReceipt) GoString() string { return "SupportStatusDeviceReceipt([redacted])" }

type supportStatusDeviceReply struct {
	status  int
	body    []byte
	untilMs int64
}

func supportStatusDevicePath(path string) bool {
	return path == supportStatusOfferPath || path == supportStatusResultPath
}

func supportStatusBadRequest(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`{"code":"invalid_support_status"}`))
}

func supportStatusCanonical(value any, limit int) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, ErrUnavailable
	}
	raw, err = policy.Canonical(raw)
	if err != nil || len(raw) > limit {
		return nil, ErrUnavailable
	}
	return raw, nil
}

func (a *API) serveSupportStatusDevice(ctx context.Context, w http.ResponseWriter, r *http.Request, binding Binding,
	token string, proof identity.Proof, raw []byte, now time.Time) {
	var input supportstatus.Result
	if r.URL.Path == supportStatusOfferPath {
		var empty map[string]json.RawMessage
		if identity.Decode(raw, &empty, true) != nil || empty == nil || len(empty) != 0 {
			supportStatusBadRequest(w, http.StatusBadRequest)
			return
		}
	} else {
		var err error
		input, err = supportstatus.DecodeResult(raw)
		if err != nil {
			supportStatusBadRequest(w, http.StatusBadRequest)
			return
		}
	}
	started := time.Now()
	current := func() time.Time { return now.Add(time.Since(started)) }
	value, err := a.Store.WithDeviceSession(ctx, binding, token, proof, now,
		func(ctx context.Context, tx *sql.Tx, authority DeviceAuthority) (DeviceResult, error) {
			sessionUntil := min(authority.AccountUntilMs, authority.Binding.AccessUntil*1000, authority.Binding.RefreshUntil*1000)
			if r.URL.Path == supportStatusOfferPath {
				offer, err := a.supportStatus.Offer(ctx, tx, authority, current())
				if err != nil {
					return DeviceResult{}, err
				}
				if offer == nil {
					return DeviceResult{Value: supportStatusDeviceReply{status: http.StatusNoContent, untilMs: sessionUntil}, UntilMs: sessionUntil}, nil
				}
				command := offer.Command
				if command.TargetDevice != authority.Binding.Device || command.KeyThumbprint != authority.Binding.Jkt ||
					command.AuthorizationBinding != identity.Hash([]byte(authority.Binding.Jkt+"\x00"+authority.GrantHash)) {
					return DeviceResult{}, ErrDenied
				}
				permit, err := policy.VerifySupportStatusPermit(offer.Permit, command, a.Roots, current())
				if err != nil {
					return DeviceResult{}, ErrDenied
				}
				body, err := supportStatusCanonical(*offer, 4096)
				until := min(sessionUntil, permit.ExpiresAtMs, offer.UntilMs)
				return DeviceResult{Value: supportStatusDeviceReply{status: http.StatusOK, body: body, untilMs: until}, UntilMs: until}, err
			}
			backendRaw := append([]byte(nil), raw...)
			defer clear(backendRaw)
			result, err := a.supportStatus.Result(ctx, tx, authority, input, backendRaw, current())
			if err != nil {
				return DeviceResult{}, err
			}
			if !bytes.Equal(backendRaw, raw) {
				return DeviceResult{}, ErrUnavailable
			}
			hash, err := supportstatus.ResultHash(input)
			receipt := result.Receipt
			if err != nil || receipt.Validate() != nil || receipt.State != "completed" || receipt.CommandID != input.CommandID ||
				receipt.RequestHash != input.RequestHash || receipt.ResultHash != hash || receipt.AcceptedAtMs > current().UnixMilli() ||
				supportstatus.ValidateResultCaptureAt(input, receipt.AcceptedAtMs) != nil {
				return DeviceResult{}, ErrUnavailable
			}
			body, err := supportStatusCanonical(receipt, supportstatus.MaxDocumentBytes)
			until := min(sessionUntil, result.UntilMs)
			return DeviceResult{Value: supportStatusDeviceReply{status: http.StatusOK, body: body, untilMs: until}, UntilMs: until}, err
		})
	if err != nil {
		if errors.Is(err, supportstatus.ErrConflict) {
			err = ErrConflict
		}
		failure(w, err)
		return
	}
	response, ok := value.(supportStatusDeviceReply)
	if !ok {
		failure(w, ErrUnavailable)
		return
	}
	if current().UnixMilli() >= response.untilMs {
		if r.URL.Path == supportStatusResultPath {
			// A tight deadline can elapse while COMMIT is already in flight.
			// The exact signed request can be reconciled under fresh authority.
			failure(w, ErrUnavailable)
		} else {
			failure(w, ErrDenied)
		}
		return
	}
	if response.status == http.StatusOK {
		w.Header().Set("Content-Type", "application/json")
	}
	w.WriteHeader(response.status)
	_, _ = w.Write(response.body)
}
