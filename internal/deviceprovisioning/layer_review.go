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

type webConfigurationPreview struct {
	PreviewID string                `json:"previewId"`
	Ticket    string                `json:"ticket"`
	Preview   configuration.Preview `json:"preview"`
	Review    *publicationReview    `json:"review"`
}

func publicationReviewAAD(id string) string { return "configuration-preview-review/v1/" + id }

// Old schemas and partially upgraded roles still support the legacy receipt.
func unsupportedChainColumn(ctx context.Context, tx *sql.Tx, privilege string) (bool, error) {
	var present bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_attribute
		WHERE attrelid='public.managed_configuration_requests'::regclass AND attname='unsupported_chain' AND NOT attisdropped
		AND has_column_privilege(current_user,attrelid,attnum,$1::text))`, privilege).Scan(&present)
	if err != nil {
		return false, enrollment.ErrUnavailable
	}
	return present, nil
}

// A job reader alone cannot inspect why a particular graph was incompatible.
// Recheck the original action and target, without returning names or inputs.
func unsupportedChainReview(ctx context.Context, tx *sql.Tx, actor, id, action, kind, target string, now int64) (bool, int64, error) {
	var permission string
	switch action {
	case "configuration.preview.request":
		permission = "configuration.preview"
	case "configuration.publish":
		permission = "configuration.publish"
	default:
		return false, 0, nil
	}
	until, err := layerACLUntil(ctx, tx, actor, permission, kind, target, now)
	if err == enrollment.ErrDenied {
		return false, 0, nil
	}
	if err != nil {
		return false, 0, err
	}
	present, err := unsupportedChainColumn(ctx, tx, "SELECT")
	if err != nil || !present {
		return false, 0, err
	}
	var unsupported bool
	err = tx.QueryRowContext(ctx, `SELECT unsupported_chain FROM managed_configuration_requests
		WHERE id=$1 AND actor=$2 AND action=$3 AND target_kind=$4 AND target_id=$5
		AND state='rejected' AND error_code='configuration_denied' AND result IS NULL`,
		id, actor, action, kind, target).Scan(&unsupported)
	if err != nil {
		return false, 0, enrollment.ErrUnavailable
	}
	return unsupported, until, nil
}

func marshalWebConfigurationPreview(base ConfigurationPreviewResult, review *publicationReview) (json.RawMessage, error) {
	if review == nil {
		return nil, nil
	}
	raw, e := json.Marshal(webConfigurationPreview{base.PreviewID, base.Ticket, base.Preview, review})
	if e != nil || len(raw) > configurationWorkResultLimit {
		return nil, e
	}
	return raw, nil
}

// Old-schema workers and API replicas can still write and read original jobs.
// Deployment of the additive column can be independent of the optional view.
func configurationPreviewReviewColumn(ctx context.Context, tx *sql.Tx, privilege string) (bool, error) {
	var present bool
	e := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_attribute
		WHERE attrelid='public.managed_configuration_previews'::regclass AND attname='review' AND NOT attisdropped
		AND has_column_privilege(current_user,attrelid,attnum,$1::text))`, privilege).Scan(&present)
	if e != nil {
		return false, enrollment.ErrUnavailable
	}
	return present, nil
}

func (c *ConfigurationControl) webReview(ctx context.Context, tx *sql.Tx, actor string, view ConfigurationRequestView, kind, target string, now func() time.Time) (json.RawMessage, error) {
	var base ConfigurationPreviewResult
	if identity.DecodeConfiguration(view.Result, &base) != nil || base.PreviewID != view.ID || now().UnixMilli() >= base.Preview.ExpiresAtMs {
		return nil, nil
	}
	present, e := configurationPreviewReviewColumn(ctx, tx, "SELECT")
	if e != nil || !present {
		return nil, e
	}
	var protected []byte
	e = tx.QueryRowContext(ctx, `SELECT review FROM managed_configuration_previews WHERE id=$1 AND actor=$2 AND ticket=$3`,
		view.ID, actor, base.Ticket).Scan(&protected)
	if e == sql.ErrNoRows || e == nil && len(protected) == 0 {
		return nil, nil
	}
	if e != nil {
		return nil, enrollment.ErrUnavailable
	}
	raw, e := c.Store.Open(protected, publicationReviewAAD(view.ID))
	var review publicationReview
	if e != nil || identity.DecodeConfiguration(raw, &review) != nil {
		return nil, nil
	}
	if !review.visible(ctx, tx, base.Preview, actor, kind, target, now) {
		return nil, nil
	}
	return marshalWebConfigurationPreview(base, &review)
}

func (r *publicationReview) visible(ctx context.Context, tx *sql.Tx, preview configuration.Preview, actor, kind, target string, now func() time.Time) bool {
	if preview.Actor != actor || preview.TargetKind != kind || preview.TargetID != target ||
		now().UnixMilli() >= preview.ExpiresAtMs {
		return false
	}
	grantUntil, e := layerACLUntil(ctx, tx, actor, "configuration.preview", kind, target, now().Unix())
	if e != nil {
		return false
	}
	for _, layer := range r.Layers {
		until, e := layerACLUntil(ctx, tx, actor, "configuration.layers.read", layer.Kind, layer.ID, now().Unix())
		if e != nil {
			return false
		}
		grantUntil = min(grantUntil, until)
	}
	for _, assignment := range r.Assignments {
		until, e := layerACLUntil(ctx, tx, actor, "configuration.assignments.write", "device", assignment.Device, now().Unix())
		if e != nil {
			return false
		}
		grantUntil = min(grantUntil, until)
	}
	at := now()
	return at.UnixMilli() < preview.ExpiresAtMs && at.Unix() < grantUntil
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
