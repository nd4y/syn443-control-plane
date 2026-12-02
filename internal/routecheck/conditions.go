package routecheck

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
)

const ConditionsPreviewMaxBytes = 1024

// ConditionsPreview describes the submitted definition, not route availability
// or permission to apply it. Ordinals use the normal canonical leaf-ID order.
type ConditionsPreview struct {
	SchemaVersion int                    `json:"schemaVersion"`
	RequestHash   string                 `json:"requestHash"`
	LeafCount     int                    `json:"leafCount"`
	Gates         []int                  `json:"gates"`
	Stages        []ConditionPreviewNode `json:"stages"`
}

type ConditionPreviewNode struct {
	Leaf     int                    `json:"leaf,omitempty"`
	Required int                    `json:"required,omitempty"`
	Of       []ConditionPreviewNode `json:"of,omitempty"`
}

// PreviewConditions uses exactly the same strict Profile decoder as validation.
// No target, method, identifier or submitted string is returned in the preview.
func PreviewConditions(raw []byte) (ConditionsPreview, error) {
	var profile Profile
	if json.Unmarshal(raw, &profile) != nil {
		return ConditionsPreview{}, ErrInvalid
	}
	leaves := append([]Leaf(nil), profile.Leaves...)
	sort.Slice(leaves, func(i, j int) bool { return leaves[i].ID < leaves[j].ID })
	ordinals := make(map[string]int, len(leaves))
	for index, leaf := range leaves {
		ordinals[leaf.ID] = index + 1
	}
	var project func(Expr) ConditionPreviewNode
	project = func(expr Expr) ConditionPreviewNode {
		if expr.Leaf != "" {
			return ConditionPreviewNode{Leaf: ordinals[expr.Leaf]}
		}
		children, required := expr.All, len(expr.All)
		if expr.Any != nil {
			children, required = expr.Any, 1
		} else if expr.Quorum != nil {
			children, required = expr.Quorum.Of, expr.Quorum.K
		}
		node := ConditionPreviewNode{Required: required, Of: make([]ConditionPreviewNode, 0, len(children))}
		for _, child := range children {
			node.Of = append(node.Of, project(child))
		}
		return node
	}
	hash := sha256.Sum256(raw)
	preview := ConditionsPreview{
		SchemaVersion: 1,
		RequestHash:   hex.EncodeToString(hash[:]),
		LeafCount:     len(leaves),
		Gates:         make([]int, 0, len(profile.Gates)),
		Stages:        make([]ConditionPreviewNode, 0, len(profile.Stages)),
	}
	for _, gate := range profile.Gates {
		preview.Gates = append(preview.Gates, ordinals[gate])
	}
	for _, stage := range profile.Stages {
		preview.Stages = append(preview.Stages, project(stage))
	}
	encoded, err := json.Marshal(preview)
	if err != nil || len(encoded)+1 > ConditionsPreviewMaxBytes {
		return ConditionsPreview{}, ErrInvalid
	}
	return preview, nil
}
