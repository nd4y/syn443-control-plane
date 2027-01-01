package enrollment

import (
	"encoding/json"
	"slices"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/overlay"
)

// OverlayReview only narrows publication. The issuer always performs its
// own live checks. Nothing here can reserve a key, issue an identity or
// turn a configuration worker into an enrollment publisher.
type OverlayReview struct {
	assignments map[string]string
}

func (*OverlayReview) String() string   { return "OverlayReview([redacted])" }
func (*OverlayReview) GoString() string { return "OverlayReview([redacted])" }

type overlayReviewRow struct {
	Binding    string `json:"binding"`
	Dependency string `json:"dependency"`
}

type overlayReviewDocument struct {
	Version     int                `json:"version"`
	Assignments []overlayReviewRow `json:"assignments"`
}

const overlayReviewLimit = 49152

// The installed account hash binds the entire grant, including the owner
// and exact assigned groups. A reviewed target cannot borrow another
// recipient's permission even if the two use the same named resource.
func overlayReviewKey(owner, grantHash, resource, network, origin string) string {
	encoded, _ := json.Marshal([6]string{"syn443-overlay-review-v1", owner, grantHash, resource, network, origin})
	return identity.Hash(encoded)
}

// Dependency is included in the existing signed preview commitment.
// A broker revision or account change invalidates a prepared publication
// even when neither the portable policy nor the account grant changed.
func overlayReviewDependency(key, service string, resource BrokerPolicyResource) string {
	resource.Groups = slices.Clone(resource.Groups)
	slices.Sort(resource.Groups)
	encoded, _ := json.Marshal(struct {
		Binding, Service string
		Resource         BrokerPolicyResource
	}{key, service, resource})
	return identity.Hash(encoded)
}

func (r *OverlayReview) Check(target ConfigurationTarget, resource, network, management string) (string, error) {
	if r == nil || !overlayDigest(target.Owner) || !overlayDigest(target.GrantHash) || target.Device == "" {
		return "", ErrDenied
	}
	origin, err := overlay.ManagementOrigin(management)
	if err != nil {
		return "", ErrDenied
	}
	key := overlayReviewKey(target.Owner, target.GrantHash, resource, network, origin)
	dep, ok := r.assignments[key]
	if !ok || !overlayDigest(dep) {
		return "", ErrDenied
	}
	return dep, nil
}

// The normal worker already owns the validated broker catalog and grants.
// Copy only digests into the administrative queue. Ignore unassigned resources
// on unrelated grants so their absence can never disable other customers.
func (p *Publisher) OverlayReview() (*OverlayReview, error) {
	if p == nil {
		return nil, ErrDenied
	}
	if p.Brokers == nil {
		return nil, nil
	}
	return p.Brokers.recipientReview(p.Grants, false)
}

func (m *BrokerPolicies) recipientReview(grants map[string]Grant, strict bool) (*OverlayReview, error) {
	if m == nil || len(grants) > 128 {
		return nil, ErrDenied
	}
	result := &OverlayReview{assignments: make(map[string]string)}
	for owner, grant := range grants {
		if owner != Owner(grant.Issuer, grant.Subject) || len(grant.OverlayGroups) > 16 {
			return nil, ErrDenied
		}
		if len(grant.OverlayGroups) == 0 {
			continue
		}
		hash := grant.Hash()
		for id, groups := range grant.OverlayGroups {
			resource, ok := m.resources[id]
			if !ok || !permittedOverlayGroups(resource.Groups, groups) {
				if strict {
					return nil, ErrDenied
				}
				continue
			}
			key := overlayReviewKey(owner, hash, id, resource.NetworkID, resource.ManagementOrigin)
			result.assignments[key] = overlayReviewDependency(key, m.service, resource)
		}
	}
	return result, nil
}

// FingerprintOverlayReview produces a closed, deterministic input for the
// standalone configuration worker. The operator runs this independently of
// the worker. No raw membership, resource metadata or device key is exported.
func FingerprintOverlayReview(service string, resources []BrokerPolicyResource, grants []Grant, now time.Time) ([]byte, error) {
	if now.IsZero() || len(grants) < 1 || len(grants) > 128 {
		return nil, identity.ErrInvalid
	}
	catalog, err := brokerPolicyMetadata(service, resources)
	if err != nil {
		return nil, identity.ErrInvalid
	}
	owners := make(map[string]Grant, len(grants))
	for _, grant := range grants {
		if grant.ValidateFingerprint(now) != nil {
			return nil, identity.ErrInvalid
		}
		owner := Owner(grant.Issuer, grant.Subject)
		if _, ok := owners[owner]; ok {
			return nil, identity.ErrInvalid
		}
		owners[owner] = grant
	}
	index, err := catalog.recipientReview(owners, true)
	if err != nil || len(index.assignments) < 1 || len(index.assignments) > 256 {
		return nil, identity.ErrInvalid
	}
	doc := overlayReviewDocument{Version: 1}
	keys := make([]string, 0, len(index.assignments))
	for key := range index.assignments {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		doc.Assignments = append(doc.Assignments, overlayReviewRow{key, index.assignments[key]})
	}
	encoded, err := json.Marshal(doc)
	if err != nil || len(encoded) > overlayReviewLimit {
		return nil, identity.ErrInvalid
	}
	return encoded, nil
}

// ParseOverlayReview accepts only versioned digests. The caller must load
// the data from the operator's private configuration, never a draft or API.
func ParseOverlayReview(raw []byte) (*OverlayReview, error) {
	var doc overlayReviewDocument
	if len(raw) == 0 || len(raw) > overlayReviewLimit+1 || identity.Decode(raw, &doc, true) != nil || doc.Version != 1 || len(doc.Assignments) < 1 || len(doc.Assignments) > 256 {
		return nil, ErrDenied
	}
	result := &OverlayReview{assignments: make(map[string]string, len(doc.Assignments))}
	var previous string
	for _, row := range doc.Assignments {
		if !overlayDigest(row.Binding) || !overlayDigest(row.Dependency) || row.Binding <= previous {
			return nil, ErrDenied
		}
		result.assignments[row.Binding] = row.Dependency
		previous = row.Binding
	}
	return result, nil
}
