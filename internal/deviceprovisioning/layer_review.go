package deviceprovisioning

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"

	"github.com/nd4y/syn443-control-plane/internal/configuration"
)

const (
	publicationReviewLayerLimit = 16
	publicationReviewFieldLimit = 24
)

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
