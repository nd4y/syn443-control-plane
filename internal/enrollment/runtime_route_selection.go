package enrollment

import (
	"encoding/json"
	"slices"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

const runtimeRouteTTL = 60_000

// Indices refer to the order of the exact redacted publication's Outbounds.
// One report describes one engine-confirmed selector, not all traffic.
type RuntimeRouteSelection struct {
	SelectorIndex int   `json:"selectorIndex"`
	MemberIndex   int   `json:"memberIndex"`
	ObservedAtMs  int64 `json:"observedAtMs"`
}

func (s RuntimeRouteSelection) validFor(r RuntimeObservation) bool {
	return r.Phase == "online" && r.EngineKnown && r.EngineActive && r.PolicyRevision > 0 &&
		s.SelectorIndex >= 0 && s.SelectorIndex <= 255 && s.MemberIndex >= 0 && s.MemberIndex <= 255 &&
		s.SelectorIndex != s.MemberIndex && s.ObservedAtMs > 0 && s.ObservedAtMs <= r.SampledAtMs &&
		r.SampledAtMs-s.ObservedAtMs <= runtimeRouteTTL
}

func (s RuntimeRouteSelection) inIssuedSettings(raw []byte, revision int64) bool {
	var issued policy.IssuedSettings
	if identity.DecodeConfiguration(raw, &issued) != nil || issued.Revision != revision || len(issued.Outbounds) > 256 ||
		s.SelectorIndex < 0 || s.MemberIndex < 0 || s.SelectorIndex == s.MemberIndex ||
		s.SelectorIndex >= len(issued.Outbounds) || s.MemberIndex >= len(issued.Outbounds) {
		return false
	}
	selector, member := issued.Outbounds[s.SelectorIndex], issued.Outbounds[s.MemberIndex]
	if selector.Type != "selector" || selector.Tag == "" || member.Tag == "" || selector.Tag == member.Tag ||
		!slices.Contains(selector.Members, member.Tag) {
		return false
	}
	selectors, members := 0, 0
	for _, node := range issued.Outbounds {
		switch node.Tag {
		case selector.Tag:
			selectors++
		case member.Tag:
			members++
		}
	}
	return selectors == 1 && members == 1
}

// The anchors also fence a rolling old writer that updates a v1 report but
// does not know about the separate optional durable selection.
type storedRuntimeRoute struct {
	Selection       RuntimeRouteSelection `json:"selection"`
	Sequence        int64                 `json:"sequence"`
	ReceivedAtMs    int64                 `json:"receivedAtMs"`
	PublicationHash string                `json:"publicationHash"`
}

func (s RuntimeRouteSelection) stored(r RuntimeObservation, receivedAtMs int64, publicationHash string) ([]byte, error) {
	return json.Marshal(storedRuntimeRoute{Selection: s, Sequence: r.Sequence, ReceivedAtMs: receivedAtMs, PublicationHash: publicationHash})
}

// CurrentRuntimeRoute returns only the wire-safe part of a route observation.
// The caller supplies the current in-grant, unexpired, same-key publication's
// checked hash and redacted settings under its existing device/account locks.
func CurrentRuntimeRoute(raw []byte, report RuntimeObservation, receivedAtMs, nowMs int64, publicationHash string, issued []byte) (*RuntimeRouteSelection, int64) {
	var s storedRuntimeRoute
	if len(raw) > 512 || len(publicationHash) != 64 || identity.Decode(raw, &s, true) != nil ||
		s.Sequence != report.Sequence || s.ReceivedAtMs != receivedAtMs || s.PublicationHash != publicationHash ||
		nowMs >= min(receivedAtMs, s.Selection.ObservedAtMs)+runtimeRouteTTL ||
		!s.Selection.validFor(report) || !s.Selection.inIssuedSettings(issued, report.PolicyRevision) {
		return nil, 0
	}
	return &s.Selection, min(receivedAtMs, s.Selection.ObservedAtMs) + runtimeRouteTTL
}
