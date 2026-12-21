// Package resources defines server-side provider boundaries, not device protocols.
package resources

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"
)

const Remnawave = "panel.remnawave"

type Instance struct {
	ResourceID    string `json:"resourceId"`
	ProviderType  string `json:"providerType"`
	APIVersion    string `json:"apiVersion"`
	Endpoint      string `json:"-"`
	CredentialRef string `json:"-"`
	Enabled       bool   `json:"enabled"`
}

func (Instance) String() string     { return "ResourceInstance([redacted])" }
func (i Instance) GoString() string { return i.String() }

var resourceID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,48}$`)

func (i Instance) Validate() error {
	if !resourceID.MatchString(i.ResourceID) || !i.Enabled || i.CredentialRef == "" {
		return Failure("invalid_resource", false)
	}
	if i.ProviderType != Remnawave || i.APIVersion != "3.4" {
		return Failure("adapter_not_implemented", false)
	}
	return nil
}

// A Binding comes from owner-authorized assignment state, never a device-supplied ID.
type Binding struct {
	ResourceID     string
	ExternalUserID string
}

type ObjectRef struct {
	ResourceID       string `json:"resourceId"`
	ExternalObjectID string `json:"externalObjectId"`
}

type CatalogScope uint8
type SyncMode uint8
type ConnectionCheck uint8

const (
	AssignedProfiles CatalogScope    = 1
	FullSync         SyncMode        = 1
	CheckOnRead      ConnectionCheck = 1
)

// Capabilities describes the local adapter contract. It grants no access.
// ReadAssignment returns only the bound user's links and quota metadata.
type Capabilities struct {
	Catalog    CatalogScope
	Sync       SyncMode
	Connection ConnectionCheck
}

func (c Capabilities) SupportsAssignmentRead() bool {
	return c == (Capabilities{Catalog: AssignedProfiles, Sync: FullSync, Connection: CheckOnRead})
}

// A checkpoint identifies one full observation, not a cursor or a durable
// acknowledgement. The catalog commits its own source and resource revisions.
type SyncCheckpoint struct {
	Mode       SyncMode  `json:"-"`
	Ref        ObjectRef `json:"ref"`
	ObservedAt time.Time `json:"observedAt"`
}

func (SyncCheckpoint) String() string     { return "ResourceCheckpoint([redacted])" }
func (c SyncCheckpoint) GoString() string { return c.String() }

type Snapshot struct {
	SyncCheckpoint
	ExpiresAt         time.Time `json:"expiresAt"`
	TrafficUsedBytes  uint64    `json:"trafficUsedBytes"`
	TrafficLimitBytes uint64    `json:"trafficLimitBytes"`
	Links             []string  `json:"links"`
}

func (Snapshot) String() string     { return "ResourceSnapshot([redacted])" }
func (s Snapshot) GoString() string { return s.String() }

type Adapter interface {
	// Discovery is local. The authorized read itself checks connectivity.
	Capabilities() Capabilities
	ReadAssignment(context.Context, Binding) (Snapshot, error)
	Close()
}

// ValidateRead binds the result to the caller's assignment before either
// quota or profiles can affect the source. A failure carries no partial data.
func (s Snapshot) ValidateRead(b Binding, err error) error {
	if err != nil {
		if s.SyncCheckpoint != (SyncCheckpoint{}) || !s.ExpiresAt.IsZero() || s.TrafficUsedBytes != 0 ||
			s.TrafficLimitBytes != 0 || s.Links != nil {
			return Failure("invalid_response", false)
		}
		// Do not propagate raw errors, wrappers, provider strings or joined
		// errors that could be mistaken for an authoritative revocation.
		if e, ok := err.(*Error); ok && e != nil {
			switch e.Code {
			case "access_denied", "adapter_closed", "address_not_allowed", "assignment_expired",
				"assignment_not_found", "assignment_revoked", "cancelled", "identity_mismatch",
				"invalid_binding", "invalid_request", "invalid_response", "tls_validation_failed",
				"unexpected_response", "unsupported_api_version":
				return Failure(e.Code, false)
			case "adapter_busy", "empty_snapshot", "inconsistent_snapshot", "provider_unavailable", "rate_limited":
				return Failure(e.Code, true)
			}
		}
		return Failure("provider_unavailable", true)
	}
	if !resourceID.MatchString(b.ResourceID) || b.ExternalUserID == "" ||
		s.Ref.ResourceID != b.ResourceID || s.Ref.ExternalObjectID != b.ExternalUserID {
		return Failure("identity_mismatch", false)
	}
	if s.Mode != FullSync || s.ObservedAt.Unix() <= 0 || s.ExpiresAt.Unix() <= 0 || len(s.Links) > 4096 {
		return Failure("invalid_response", false)
	}
	if len(s.Links) == 0 {
		return Failure("empty_snapshot", true)
	}
	for _, link := range s.Links {
		if len(link) == 0 || len(link) > 8192 || strings.ContainsAny(link, "\x00\r\n") {
			return Failure("invalid_response", false)
		}
	}
	return nil
}

// Validation intentionally does not enable multiple panels or planned provider types.
func ValidateRegistry(instances []Instance) error {
	n := 0
	seen := map[string]bool{}
	for _, i := range instances {
		if !resourceID.MatchString(i.ResourceID) || seen[i.ResourceID] {
			return Failure("invalid_resource", false)
		}
		seen[i.ResourceID] = true
		if !i.Enabled {
			continue
		}
		if err := i.Validate(); err != nil {
			return err
		}
		n++
	}
	if n != 1 {
		return Failure("single_resource_required", false)
	}
	return nil
}

type Error struct {
	Code      string
	Retryable bool
}

func (e *Error) Error() string                  { return e.Code }
func Failure(code string, retryable bool) error { return &Error{Code: code, Retryable: retryable} }
func (b Binding) String() string                { return "ResourceBinding([redacted])" }
func (b Binding) GoString() string              { return b.String() }

// Namespace never flattens identifiers from different resources into one key.
func (r ObjectRef) Namespace() string {
	return fmt.Sprintf("%d:%s%s", len(r.ResourceID), r.ResourceID, r.ExternalObjectID)
}
