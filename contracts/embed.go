// Package contracts embeds the immutable normative M0 contract.
package contracts

import "embed"

// Files contains synthetic fixtures and the request schema.
//
//go:embed v1/*.json
var Files embed.FS

// ConfigurationReviewHeader opts into display metadata on the existing
// authenticated configuration job read. It grants no additional access.
// "1" includes the web preview. "reasons" keeps the exact native preview
// shape and opts in only to the unsupported-chain rejection reason.
const ConfigurationReviewHeader = "X-SYN443-Configuration-Review"
