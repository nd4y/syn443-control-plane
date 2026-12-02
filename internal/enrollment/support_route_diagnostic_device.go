package enrollment

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"database/sql"
	"net/http"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

const assignedRouteDeviceBodyLimit = contract.MaxDocumentBytes

// This adapter remains disabled without restricted, audited storage.
// The backend locks current command authority in the existing device
// transaction, and cannot receive or change the device session proof.
type assignedRouteDeviceBackend interface {
	Load(context.Context, *sql.Tx, DeviceAuthority, string, time.Time) (*assignedRouteDeviceRecord, error)
	RecordOffer(context.Context, *sql.Tx, DeviceAuthority, contract.Command, time.Time) error
	AcceptResult(context.Context, *sql.Tx, DeviceAuthority, contract.Command, []byte, time.Time) (contract.DeviceReceipt, error)
	RevalidateReply(context.Context, DeviceAuthority, contract.Command, string, int64, time.Time) error
}

type assignedRouteDeviceRecord struct {
	Offer    contract.DeviceOffer
	Approval string
	Operator contract.OperatorBinding
	Binding  supportstatus.ReconnectBinding
	// Private SQL fence context. An empty candidate still carries its epoch.
	empty bool
	epoch int64
}

type assignedRouteDevice struct {
	backend     assignedRouteDeviceBackend
	configRoots map[string]*ecdsa.PublicKey
}

type assignedRouteDeviceReply struct {
	code       int
	body       []byte
	until      int64
	authority  DeviceAuthority
	command    contract.Command
	resultHash string
	epoch      int64
}

func assignedRouteDevicePath(path string) bool {
	return path == contract.DeviceOfferPath || path == contract.DeviceResultPath
}

func assignedRouteDeviceBadRequest(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`{"code":"invalid_assigned_route_diagnostic"}`))
}

func (a *API) serveAssignedRouteDevice(ctx context.Context, w http.ResponseWriter, path string,
	binding Binding, token string, proof identity.Proof, raw []byte, now time.Time) {
	started := time.Now()
	current := func() time.Time { return now.Add(time.Since(started)) }
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	offerRequest := path == contract.DeviceOfferPath
	var input contract.Result
	var err error
	if offerRequest {
		err = contract.DecodeDeviceOfferRequest(raw)
	} else {
		input, err = contract.DecodeResult(raw)
	}
	if err != nil {
		assignedRouteDeviceBadRequest(w, http.StatusBadRequest)
		return
	}

	delivery := a.assignedRouteDiagnostic
	value, err := a.Store.WithDeviceSession(ctx, binding, token, proof, current(),
		func(ctx context.Context, tx *sql.Tx, authority DeviceAuthority) (DeviceResult, error) {
			sessionUntil := min(authority.AccountUntilMs, authority.Binding.AccessUntil*1000, authority.Binding.RefreshUntil*1000)
			record, err := delivery.backend.Load(ctx, tx, authority, input.CommandID, current())
			if err != nil {
				return DeviceResult{}, err
			}
			if record == nil || record.empty {
				if !offerRequest {
					return DeviceResult{}, ErrDenied
				}
				var epoch int64
				if record != nil {
					epoch = record.epoch
				}
				return DeviceResult{Value: assignedRouteDeviceReply{code: http.StatusNoContent, until: sessionUntil, authority: authority, epoch: epoch}, UntilMs: sessionUntil}, nil
			}
			offer := record.Offer
			if offer.Validate() != nil || record.Binding.AuthorizationBinding != identity.Hash([]byte(authority.Binding.Jkt+"\x00"+authority.GrantHash)) {
				return DeviceResult{}, ErrDenied
			}
			activation, err := a.Store.loadActiveSupportPolicy(ctx, tx, authority, offer.Command.RouteRef.PolicyRevision, a.Roots, current())
			if err != nil {
				return DeviceResult{}, err
			}
			active := supportdiagnostic.ActivePolicy{DeviceID: authority.Binding.Device, KeyThumbprint: authority.Binding.Jkt,
				Revision: activation.payload.Revision, ContentHash: activation.payload.ContentHash}
			live, err := supportdiagnostic.VerifyActiveRouteForPermit(activation.envelope, a.Roots, active, offer.Command, record.Binding, current())
			if err != nil {
				return DeviceResult{}, ErrDenied
			}
			permit, err := policy.VerifySupportRouteDiagnosticPermit(offer.Permit, record.Approval, offer.Command,
				live, record.Operator, delivery.configRoots, a.Roots, current())
			if err != nil {
				return DeviceResult{}, ErrDenied
			}
			until := min(sessionUntil, activation.until, live.UntilMs, permit.ExpiresAtMs)
			reply := assignedRouteDeviceReply{code: http.StatusOK, until: until, authority: authority, command: offer.Command, epoch: record.epoch}
			if offerRequest {
				if err := delivery.backend.RecordOffer(ctx, tx, authority, offer.Command, current()); err != nil {
					return DeviceResult{}, err
				}
				reply.body, err = supportStatusCanonical(offer, contract.MaxOfferBytes)
				return DeviceResult{Value: reply, UntilMs: until}, err
			}

			permitHash := identity.Hash([]byte(offer.Permit))
			if input.MatchVerifiedPermit(permit, permitHash, live.CheckCount) != nil {
				return DeviceResult{}, ErrDenied
			}
			firstRaw := append([]byte(nil), raw...)
			defer clear(firstRaw)
			receipt, err := delivery.backend.AcceptResult(ctx, tx, authority, offer.Command, firstRaw, current())
			if err != nil {
				return DeviceResult{}, err
			}
			if !bytes.Equal(firstRaw, raw) || receipt.MatchVerifiedResult(raw, permit, permitHash, live.CheckCount, current().UnixMilli()) != nil {
				return DeviceResult{}, ErrUnavailable
			}
			reply.body, err = supportStatusCanonical(receipt, contract.MaxDocumentBytes)
			reply.resultHash = identity.Hash(raw)
			return DeviceResult{Value: reply, UntilMs: until}, err
		})
	if err != nil {
		failure(w, err)
		return
	}

	reply, ok := value.(assignedRouteDeviceReply)
	if !ok || current().UnixMilli() >= reply.until {
		failure(w, ErrUnavailable)
		return
	}
	defer clear(reply.body)
	if delivery.backend.RevalidateReply(ctx, reply.authority, reply.command, reply.resultHash, reply.epoch, current()) != nil ||
		current().UnixMilli() >= reply.until || ctx.Err() != nil {
		failure(w, ErrUnavailable)
		return
	}
	if reply.code == http.StatusOK {
		w.Header().Set("Content-Type", "application/json")
	}
	w.WriteHeader(reply.code)
	if reply.code == http.StatusOK {
		_, _ = w.Write(reply.body)
	}
}
