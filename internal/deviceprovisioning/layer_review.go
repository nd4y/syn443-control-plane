package deviceprovisioning

import (
	"context"
	"database/sql"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

const (
	configurationWorkResultLimit = 100000
	publicationReviewLayerLimit  = 16
	publicationReviewFieldLimit  = 24
)

type storedConfigurationPreview struct {
	ConfigurationPreviewResult
	Review *publicationReview `json:"review"`
}

func storeConfigurationPreview(base ConfigurationPreviewResult, review *publicationReview) (json.RawMessage, error) {
	if review != nil {
		raw, e := json.Marshal(storedConfigurationPreview{base, review})
		if e != nil {
			return nil, e
		}
		if len(raw) <= configurationWorkResultLimit {
			return raw, nil
		}
	}
	return json.Marshal(base)
}

// Historical receipts are opaque and keep their exact bytes. Extract the new
// sidecar only when present on a ready preview, and project the original shape.
func splitConfigurationReview(action string, raw []byte) (json.RawMessage, *storedConfigurationPreview, error) {
	if action != "configuration.preview.request" || len(raw) == 0 {
		return raw, nil, nil
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields["review"] == nil {
		return raw, nil, nil
	}
	var stored storedConfigurationPreview
	if identity.DecodeConfiguration(raw, &stored) != nil || stored.Review == nil {
		return nil, nil, enrollment.ErrUnavailable
	}
	base, e := json.Marshal(stored.ConfigurationPreviewResult)
	if e != nil {
		return nil, nil, enrollment.ErrUnavailable
	}
	return base, &stored, nil
}

func (r *storedConfigurationPreview) visible(ctx context.Context, tx *sql.Tx, actor, id, kind, target string, now func() time.Time) bool {
	if r.PreviewID != id || r.Preview.Actor != actor || r.Preview.TargetKind != kind || r.Preview.TargetID != target ||
		now().UnixMilli() >= r.Preview.ExpiresAtMs ||
		layerACL(ctx, tx, actor, "configuration.preview", kind, target, now().Unix()) != nil {
		return false
	}
	for _, layer := range r.Review.Layers {
		if layerACL(ctx, tx, actor, "configuration.layers.read", layer.Kind, layer.ID, now().Unix()) != nil {
			return false
		}
	}
	for _, assignment := range r.Review.Assignments {
		if layerACL(ctx, tx, actor, "configuration.assignments.write", "device", assignment.Device, now().Unix()) != nil {
			return false
		}
	}
	return now().UnixMilli() < r.Preview.ExpiresAtMs
}

// This is display metadata for the existing authorized preview receipt.
// The publisher's signed ticket and dependency fences remain independent.
type publicationReview struct {
	Layers        []publicationLayerReview      `json:"layers"`
	OmittedLayers int                           `json:"omittedLayers"`
	Assignments   []publicationAssignmentReview `json:"assignments"`
}

type publicationAssignmentReview struct {
	Device  string `json:"device"`
	Before  int    `json:"before"`
	After   int    `json:"after"`
	Added   int    `json:"added"`
	Removed int    `json:"removed"`
	Changed int    `json:"changed"`
}

type publicationLayerReview struct {
	Kind           string                   `json:"kind"`
	ID             string                   `json:"id"`
	BeforeRevision int64                    `json:"beforeRevision"`
	AfterRevision  int64                    `json:"afterRevision"`
	Fields         []publicationFieldReview `json:"fields"`
	OmittedFields  int                      `json:"omittedFields"`
	Priority       *publicationPriority     `json:"priority,omitempty"`
}

type publicationPriority struct {
	Before int `json:"before"`
	After  int `json:"after"`
}

type publicationFieldReview struct {
	Section    string `json:"section"`
	Permission bool   `json:"permission"`
	Before     string `json:"before"`
	After      string `json:"after"`
}

// Only counts are displayed. A detached layer's ID can be outside the
// administrator's read grants even when they may update the assignments.
func (r *publicationReview) addAssignments(device string, before []configurationAssignment, after []configuration.Layer) {
	prior := make(map[[2]string]configurationAssignment, len(before))
	for _, assignment := range before {
		prior[[2]string{assignment.Kind, assignment.ID}] = assignment
	}
	delta := publicationAssignmentReview{Device: device, Before: len(before), After: len(after)}
	for position, layer := range after {
		key := [2]string{layer.Kind, layer.ID}
		old, exists := prior[key]
		if !exists {
			delta.Added++
		} else if old.Position != position || old.Revision != layer.Revision {
			delta.Changed++
		}
		delete(prior, key)
	}
	delta.Removed = len(prior)
	r.Assignments = append(r.Assignments, delta)
}

func (r *publicationReview) add(before, after configuration.Layer) {
	if len(r.Layers) == publicationReviewLayerLimit {
		r.OmittedLayers++
		return
	}
	review := publicationLayerReview{
		Kind: after.Kind, ID: after.ID, BeforeRevision: before.Revision,
		AfterRevision: after.Revision, Fields: []publicationFieldReview{},
	}
	if before.Revision > 0 && before.Priority != after.Priority {
		review.Priority = &publicationPriority{Before: before.Priority, After: after.Priority}
	}
	for _, changes := range []bool{true, false} {
		prior := publicationEntries(before, changes)
		next := publicationEntries(after, changes)
		paths := make([]string, 0, len(prior)+len(next))
		for path := range prior {
			paths = append(paths, path)
		}
		for path := range next {
			if _, exists := prior[path]; !exists {
				paths = append(paths, path)
			}
		}
		slices.Sort(paths)
		for _, path := range paths {
			old, current := prior[path], next[path]
			if reflect.DeepEqual(old, current) {
				continue
			}
			if len(review.Fields) == publicationReviewFieldLimit {
				review.OmittedFields++
				continue
			}
			review.Fields = append(review.Fields, publicationFieldReview{
				Section: publicationSection(path), Permission: !changes,
				Before: publicationDisplay(path, old), After: publicationDisplay(path, current),
			})
		}
	}
	r.Layers = append(r.Layers, review)
}

func publicationEntries(layer configuration.Layer, changes bool) map[string]any {
	entries := make(map[string]any)
	if changes {
		for _, change := range layer.Changes {
			entries[change.Path] = change
		}
	} else {
		for _, permission := range layer.Permissions {
			entries[permission.Path] = permission
		}
	}
	return entries
}

// Fixed section names avoid returning user-controlled path components, which
// could contain profile names or other private data.
func publicationSection(path string) string {
	parts := strings.SplitN(path, "/", 4)
	if len(parts) >= 3 {
		switch section := parts[1] + "/" + parts[2]; section {
		case "graph/profiles", "graph/netbird", "graph/chains", "graph/balancers",
			"network/dnsServers", "network/dnsRules", "network/dnsFinal", "network/dnsStrategy",
			"network/homeProof", "network/rules", "network/routeChecks", "network/routeFailover", "network/modeSelection":
			return section
		}
	}
	if len(parts) >= 2 {
		switch parts[1] {
		case "graph", "network", "adaptive", "activation":
			return parts[1]
		}
	}
	return "other"
}

func publicationDisplay(path string, entry any) string {
	switch value := entry.(type) {
	case nil:
		return "absent"
	case configuration.Change:
		if value.Operation == "delete" {
			return "delete"
		}
		if path == "/network/dnsStrategy" {
			var strategy string
			if json.Unmarshal(value.Value, &strategy) == nil {
				switch strategy {
				case "prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only":
					return strategy
				}
			}
		}
	case configuration.Permission:
		switch value.Mode {
		case "free", "locked":
			return value.Mode
		}
	}
	return "redacted"
}
