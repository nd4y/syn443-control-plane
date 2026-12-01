package deviceprovisioning

import "github.com/nd4y/syn443-control-plane/internal/supportdiagnosticstore"

// SupportRouteDiagnosticOwnerDefinitions returns only the explicit owner
// storage and restricted Control admission upgrade, in dependency order.
// Its caller installs every definition in one protected owner transaction.
// It installs no backend, worker loop, POLICY or device operations.
func SupportRouteDiagnosticOwnerDefinitions() []string {
	return []string{
		supportdiagnosticstore.Schema,
		RouteDiagnosticAdmissionSchema,
		RouteDiagnosticControlSchema,
		routeDiagnosticConfigSchema,
	}
}
