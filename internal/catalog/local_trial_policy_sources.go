package catalog

import "slices"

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
