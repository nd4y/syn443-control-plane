package deviceprovisioning

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestPublicationReviewShowsOnlyChangedSafeFields(t *testing.T) {
	previous := configuration.Layer{
		Kind: "group", ID: "fixture-group", Revision: 4,
		Permissions: []configuration.Permission{{Path: "/network/dnsStrategy", Mode: "free"}},
		Changes: []configuration.Change{
			{Path: "/graph/profiles/privateBefore", Operation: "set", Value: json.RawMessage(`"private-before-value"`)},
			{Path: "/network/dnsStrategy", Operation: "set", Value: json.RawMessage(`"prefer_ipv4"`)},
			{Path: "/network/rules", Operation: "set", Value: json.RawMessage(`[]`)},
			{Path: "/network/dnsFinal", Operation: "set", Value: json.RawMessage(`"system"`)},
		},
	}
	next := previous
	next.Revision++
	next.Priority = 12
	next.Permissions = []configuration.Permission{{Path: "/network/dnsStrategy", Mode: "locked"}}
	next.Changes = []configuration.Change{
		{Path: "/graph/profiles/privateBefore", Operation: "set", Value: json.RawMessage(`"private-after-value"`)},
		{Path: "/network/dnsStrategy", Operation: "set", Value: json.RawMessage(`"ipv4_only"`)},
		{Path: "/network/dnsFinal", Operation: "set", Value: json.RawMessage(`"system"`)},
		{Path: "/network/dnsRules", Operation: "delete"},
	}
	var review publicationReview
	review.add(previous, next)
	if len(review.Layers) != 1 {
		t.Fatal("missing changed layer")
	}
	only := review.Layers[0]
	want := []publicationFieldReview{
		{Section: "graph/profiles", Before: "redacted", After: "redacted"},
		{Section: "network/dnsRules", Before: "absent", After: "delete"},
		{Section: "network/dnsStrategy", Before: "prefer_ipv4", After: "ipv4_only"},
		{Section: "network/rules", Before: "redacted", After: "absent"},
		{Section: "network/dnsStrategy", Permission: true, Before: "free", After: "locked"},
	}
	if only.Kind != "group" || only.ID != "fixture-group" || only.BeforeRevision != 4 ||
		only.AfterRevision != 5 || only.OmittedFields != 0 || !slices.Equal(only.Fields, want) ||
		only.Priority == nil || *only.Priority != (publicationPriority{Before: 0, After: 12}) {
		t.Fatal("incorrect publication diff")
	}
	body, err := json.Marshal(review)
	if err != nil || strings.Contains(string(body), "private") || strings.Contains(string(body), "system") {
		t.Fatal("publication display exposed a raw path or value")
	}
}

func TestPublicationReviewPreservesOriginalShapeWithinExistingResultBudget(t *testing.T) {
	base := ConfigurationPreviewResult{PreviewID: "fixture-preview", Ticket: strings.Repeat("a", 87900)}
	original, err := json.Marshal(base)
	if err != nil || len(original) > configurationWorkResultLimit {
		t.Fatal("fixture does not fit the original result budget")
	}
	field := publicationFieldReview{Section: "network/routeFailover", Before: "redacted", After: "absent"}
	layer := publicationLayerReview{Kind: "device", ID: "fixture-device", Fields: make([]publicationFieldReview, publicationReviewFieldLimit)}
	for i := range layer.Fields {
		layer.Fields[i] = field
	}
	review := &publicationReview{Layers: []publicationLayerReview{layer}}
	small, err := marshalWebConfigurationPreview(base, review)
	if err != nil {
		t.Fatal("small review failed")
	}
	var projection webConfigurationPreview
	if identity.DecodeConfiguration(small, &projection) != nil || projection.Review == nil || projection.Ticket != base.Ticket {
		t.Fatal("small opt-in result did not include the review")
	}
	for range publicationReviewLayerLimit - 1 {
		review.Layers = append(review.Layers, layer)
	}
	large, err := marshalWebConfigurationPreview(base, review)
	if err != nil || len(large) != 0 {
		t.Fatal("oversized review changed an otherwise valid legacy preview")
	}
}

func TestPublicationReviewBoundsUnsupportedPathsAndValues(t *testing.T) {
	next := configuration.Layer{Kind: "device", ID: "fixture-device", Revision: 1}
	next.Changes = append(next.Changes, configuration.Change{
		Path: "/network/dnsStrategy", Operation: "set", Value: json.RawMessage(`"other-value"`),
	})
	for i := range publicationReviewFieldLimit {
		next.Changes = append(next.Changes, configuration.Change{
			Path: fmt.Sprintf("/unknown/field%d", i), Operation: "set", Value: json.RawMessage(`123`),
		})
	}
	var review publicationReview
	for range publicationReviewLayerLimit + 1 {
		review.add(configuration.Layer{}, next)
	}
	if len(review.Layers) != publicationReviewLayerLimit || review.OmittedLayers != 1 {
		t.Fatal("publication layer review limit was not enforced")
	}
	only := review.Layers[0]
	if only.BeforeRevision != 0 || only.AfterRevision != 1 ||
		len(only.Fields) != publicationReviewFieldLimit || only.OmittedFields != 1 ||
		only.Fields[0] != (publicationFieldReview{Section: "network/dnsStrategy", Before: "absent", After: "redacted"}) ||
		only.Fields[1] != (publicationFieldReview{Section: "other", Before: "absent", After: "redacted"}) {
		t.Fatal("publication field review lost its bounds or redaction")
	}
}

func TestPublicationReviewReportsAssignmentsWithoutDetachedLayerIdentifiers(t *testing.T) {
	before := []configurationAssignment{
		{Position: 0, Kind: "template", ID: "fixture-template", Revision: 2},
		{Position: 1, Kind: "group", ID: "unreadable-layer", Revision: 1},
		{Position: 2, Kind: "device", ID: "fixture-device", Revision: 3},
	}
	after := []configuration.Layer{
		{Kind: "template", ID: "fixture-template", Revision: 3},
		{Kind: "device", ID: "fixture-device", Revision: 3},
		{Kind: "local", ID: "fixture-device", Revision: 1},
	}
	var review publicationReview
	review.addAssignments("fixture-device", before, after)
	want := []publicationAssignmentReview{{Device: "fixture-device", Before: 3, After: 3, Added: 1, Removed: 1, Changed: 2}}
	if !slices.Equal(review.Assignments, want) {
		t.Fatal("assignment counts did not distinguish attachment, detachment and changes")
	}
	body, err := json.Marshal(review)
	if err != nil || strings.Contains(string(body), "unreadable-layer") {
		t.Fatal("assignment review disclosed a detached layer identifier")
	}
}
