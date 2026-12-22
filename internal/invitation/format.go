package invitation

import (
	"fmt"
	"io"
)

func (Approval) String() string       { return "InvitationApproval([redacted])" }
func (v Approval) GoString() string   { return v.String() }
func (Envelope) String() string       { return "InvitationEnvelope([redacted])" }
func (v Envelope) GoString() string   { return v.String() }
func (KeyReceipt) String() string     { return "InvitationKeyReceipt([redacted])" }
func (v KeyReceipt) GoString() string { return v.String() }

func (IssueRequest) String() string     { return "InvitationIssueRequest([redacted])" }
func (v IssueRequest) GoString() string { return v.String() }

// Numeric verbs can bypass String and print each field, including raw bytes.
// Value receivers cover both values and pointers without changing JSON.
func (v IssueRequest) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, v.String()) }
func (v Store) Format(s fmt.State, _ rune)        { _, _ = io.WriteString(s, v.String()) }
func (v Approval) Format(s fmt.State, _ rune)     { _, _ = io.WriteString(s, v.String()) }
func (v Envelope) Format(s fmt.State, _ rune)     { _, _ = io.WriteString(s, v.String()) }
func (v KeyReceipt) Format(s fmt.State, _ rune)   { _, _ = io.WriteString(s, v.String()) }
func (v Receipt) Format(s fmt.State, _ rune)      { _, _ = io.WriteString(s, v.String()) }
func (v Issued) Format(s fmt.State, _ rune)       { _, _ = io.WriteString(s, v.String()) }
func (v Claim) Format(s fmt.State, _ rune)        { _, _ = io.WriteString(s, v.String()) }
func (v ClaimState) Format(s fmt.State, _ rune)   { _, _ = io.WriteString(s, v.String()) }
func (v View) Format(s fmt.State, _ rune)         { _, _ = io.WriteString(s, v.String()) }
func (v Completion) Format(s fmt.State, _ rune)   { _, _ = io.WriteString(s, v.String()) }
func (v Publication) Format(s fmt.State, _ rune)  { _, _ = io.WriteString(s, v.String()) }
func (v Config) Format(s fmt.State, _ rune)       { _, _ = io.WriteString(s, v.String()) }
