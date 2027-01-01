package main

import (
	"io"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

const overlayReviewInputLimit = 524288
const overlayReviewOutputLimit = 49152 // JSON bytes, excluding the final LF.

type overlayReviewInput struct {
	ServiceID string                            `json:"serviceId"`
	Resources []enrollment.BrokerPolicyResource `json:"resources"`
	Grants    []enrollment.Grant                `json:"grants"`
}

// This offline command takes a single operator document. Do not initialize a
// store or emit a prefix of the review while validating individual grants.
func fingerprintOverlayReview(input io.Reader, output io.Writer, clock func() time.Time) error {
	if input == nil || output == nil || clock == nil {
		return identity.ErrInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(input, overlayReviewInputLimit+1))
	defer clear(raw)
	var request overlayReviewInput
	if err != nil || len(raw) > overlayReviewInputLimit || identity.DecodeOperatorDocument(raw, &request) != nil {
		return identity.ErrInvalid
	}
	// Validate against the live time after the entire stdin snapshot arrived.
	encoded, err := enrollment.FingerprintOverlayReview(request.ServiceID, request.Resources, request.Grants, clock())
	if err != nil || len(encoded) == 0 || len(encoded) > overlayReviewOutputLimit {
		return identity.ErrInvalid
	}
	encoded = append(encoded, '\n')
	if n, err := output.Write(encoded); err != nil || n != len(encoded) {
		return identity.ErrInvalid
	}
	return nil
}
