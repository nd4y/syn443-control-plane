package catalog

import (
	"crypto/sha256"
	"database/sql"
	"slices"
)

// TrialSourceReady checks the private state populated by NewStore. A DB
// handle alone cannot authenticate or open a retained catalog entry.
func (s *Store) TrialSourceReady(db *sql.DB) bool {
	return s != nil && db != nil && s.DB == db && s.box != nil && len(s.macKey) == sha256.Size
}

// TrialLockOnly preserves the exact dependencies used by Lock without keeping
// a second reference to the decoded profiles after CONFIG has compiled them.
// It does not change the original selection's lifetime or contents.
func (p *PreparedSelection) TrialLockOnly() *PreparedSelection {
	if p == nil {
		return nil
	}
	return &PreparedSelection{
		store: p.store, target: p.target, mode: p.mode, until: p.until, validationLimit: p.validationLimit,
		refs: slices.Clone(p.refs), dependencies: slices.Clone(p.dependencies),
	}
}
