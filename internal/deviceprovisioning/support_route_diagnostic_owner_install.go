package deviceprovisioning

import (
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnosticstore"
)

// SupportRouteDiagnosticOwnerDefinitions returns only the explicit owner
// storage and restricted Control/CONFIG/POLICY/DEVICE/activation/result entries, in dependency order.
// Its caller installs every definition in one protected owner transaction.
// It enables no backend, worker loop or device operation.
func SupportRouteDiagnosticOwnerDefinitions() []string {
	return []string{
		supportdiagnosticstore.Schema,
		RouteDiagnosticAdmissionSchema,
		RouteDiagnosticControlSchema,
		routeDiagnosticConfigSchema,
		routeDiagnosticPolicySchema,
		routeDiagnosticDeviceSchema,
		enrollment.RouteDiagnosticActivationReadSchema,
		routeDiagnosticResultReadSchema,
	}
}
