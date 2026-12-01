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

const supportReconnectOfferPath = "/v1/device/support-reconnect/offer"
const supportReconnectResultPath = "/v1/device/support-reconnect/result"
const supportReconnectDeviceBodyLimit = supportstatus.MaxDocumentBytes

// Private and nil by default. The SQL backend locks/revalidates original
// protected request authority, exact grant incarnation and external epoch/floor,
// and audit delivery/acceptance in this same restricted device transaction.
// Live comes from that authority, never from untrusted command claims. Result
// returns the first stored permit/receipt and enforces exact raw-byte retries.
// This seam supplies no owner connection, SQL grant, worker or VPN effect.
type supportReconnectDeviceBackend interface {
	Offer(context.Context, *sql.Tx, DeviceAuthority, time.Time) (*supportReconnectDeviceOffer, error)
	Result(context.Context, *sql.Tx, DeviceAuthority, supportstatus.ReconnectResult, []byte, time.Time) (supportReconnectDeviceReceipt, error)
}

// Real SQL replies require one final bounded external head comparison after
// commit. Optional synthetic test backends preserve their existing contract.
type supportReconnectReplyFence interface {
	RevalidateReply(context.Context, int64) error
}

type supportReconnectDeviceOffer struct {
	Command supportstatus.ReconnectCommand `json:"command"`
	Permit  string                         `json:"permit"`
	Live    supportstatus.ReconnectBinding `json:"-"`
}
type supportReconnectDeviceReceipt struct {
	Offer   supportReconnectDeviceOffer
	Receipt supportstatus.ReconnectReceipt
}

func (supportReconnectDeviceOffer) String() string { return "SupportReconnectDeviceOffer([redacted])" }
func (supportReconnectDeviceOffer) GoString() string {
	return "SupportReconnectDeviceOffer([redacted])"
}
func (supportReconnectDeviceReceipt) String() string {
	return "SupportReconnectDeviceReceipt([redacted])"
}
func (supportReconnectDeviceReceipt) GoString() string {
	return "SupportReconnectDeviceReceipt([redacted])"
}

type supportReconnectDeviceReply struct {
	status  int
	body    []byte
	untilMs int64
	epoch   int64
}

func supportReconnectDevicePath(path string) bool {
	return path == supportReconnectOfferPath || path == supportReconnectResultPath
}
func supportReconnectBadRequest(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`{"code":"invalid_support_reconnect"}`))
}
func (a *API) verifySupportReconnectOffer(offer supportReconnectDeviceOffer, authority DeviceAuthority, at time.Time) (supportstatus.ReconnectPermitClaims, error) {
	if offer.Live.TargetDevice != authority.Binding.Device || offer.Live.KeyThumbprint != authority.Binding.Jkt ||
		offer.Live.AuthorizationBinding != identity.Hash([]byte(authority.Binding.Jkt+"\x00"+authority.GrantHash)) {
		return supportstatus.ReconnectPermitClaims{}, ErrDenied
	}
	permit, err := policy.VerifySupportReconnectPermit(offer.Permit, offer.Command, offer.Live, a.Roots, at)
	if err != nil {
		return supportstatus.ReconnectPermitClaims{}, ErrDenied
	}
	return permit, nil
}

func (a *API) serveSupportReconnectDevice(ctx context.Context, w http.ResponseWriter, r *http.Request, binding Binding,
	token string, proof identity.Proof, raw []byte, now time.Time) {
	started := time.Now()
	current := func() time.Time { return now.Add(time.Since(started)) }
	var input supportstatus.ReconnectResult
	if r.URL.Path == supportReconnectOfferPath {
		var empty map[string]json.RawMessage
		if identity.Decode(raw, &empty, true) != nil || empty == nil || len(empty) != 0 {
			supportReconnectBadRequest(w, http.StatusBadRequest)
			return
		}
	} else {
		var err error
		input, err = supportstatus.DecodeReconnectResult(raw)
		if err != nil {
			supportReconnectBadRequest(w, http.StatusBadRequest)
			return
		}
	}
	value, err := a.Store.WithDeviceSession(ctx, binding, token, proof, current(), func(ctx context.Context, tx *sql.Tx, authority DeviceAuthority) (DeviceResult, error) {
		sessionUntil := min(authority.AccountUntilMs, authority.Binding.AccessUntil*1000, authority.Binding.RefreshUntil*1000)
		if r.URL.Path == supportReconnectOfferPath {
			offer, err := a.supportReconnect.Offer(ctx, tx, authority, current())
			if err != nil {
				return DeviceResult{}, err
			}
			if offer == nil {
				return DeviceResult{Value: supportReconnectDeviceReply{status: http.StatusNoContent, untilMs: sessionUntil}, UntilMs: sessionUntil}, nil
			}
			permit, err := a.verifySupportReconnectOffer(*offer, authority, current())
			if err != nil {
				return DeviceResult{}, err
			}
			body, err := supportStatusCanonical(*offer, 4096)
			until := min(sessionUntil, permit.ExpiresAtMs, offer.Live.UntilMs)
			return DeviceResult{Value: supportReconnectDeviceReply{status: http.StatusOK, body: body, untilMs: until, epoch: offer.Command.SecurityEpoch}, UntilMs: until}, err
		}
		backendRaw := append([]byte(nil), raw...)
		defer clear(backendRaw)
		result, err := a.supportReconnect.Result(ctx, tx, authority, input, backendRaw, current())
		if err != nil {
			return DeviceResult{}, err
		}
		if !bytes.Equal(backendRaw, raw) {
			return DeviceResult{}, ErrUnavailable
		}
		permit, err := a.verifySupportReconnectOffer(result.Offer, authority, current())
		if err != nil {
			return DeviceResult{}, err
		}
		if supportstatus.ValidateReconnectResultForCommand(input, permit, result.Offer.Command, result.Offer.Live,
			identity.Hash([]byte(result.Offer.Permit)), current().UnixMilli()) != nil {
			return DeviceResult{}, ErrDenied
		}
		hash, err := supportstatus.ReconnectResultHash(input)
		receipt := result.Receipt
		if err != nil || receipt.Validate() != nil || receipt.Action != input.Action || receipt.State != string(input.Disposition) ||
			receipt.CommandID != input.CommandID || receipt.RequestHash != input.RequestHash || receipt.ResultHash != hash ||
			receipt.AcceptedAtMs < permit.IssuedAtMs || receipt.AcceptedAtMs >= permit.ExpiresAtMs || receipt.AcceptedAtMs > current().UnixMilli() {
			return DeviceResult{}, ErrUnavailable
		}
		body, err := supportStatusCanonical(receipt, supportstatus.MaxDocumentBytes)
		until := min(sessionUntil, permit.ExpiresAtMs, result.Offer.Live.UntilMs)
		return DeviceResult{Value: supportReconnectDeviceReply{status: http.StatusOK, body: body, untilMs: until, epoch: result.Offer.Command.SecurityEpoch}, UntilMs: until}, err
	})
	if err != nil {
		if errors.Is(err, supportstatus.ErrConflict) {
			err = ErrConflict
		}
		failure(w, err)
		return
	}
	response, ok := value.(supportReconnectDeviceReply)
	if !ok {
		failure(w, ErrUnavailable)
		return
	}
	if fence, required := a.supportReconnect.(supportReconnectReplyFence); required && response.epoch != 0 {
		if err := fence.RevalidateReply(ctx, response.epoch); err != nil {
			if r.URL.Path == supportReconnectResultPath {
				failure(w, ErrUnavailable)
			} else {
				failure(w, ErrDenied)
			}
			return
		}
	}
	if current().UnixMilli() >= response.untilMs {
		if r.URL.Path == supportReconnectResultPath {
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
	if response.status != http.StatusNoContent {
		_, _ = w.Write(response.body)
	}
}
