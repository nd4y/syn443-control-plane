package deviceprovisioning

import _ "embed"

// The owner configuration migration installs these after the status session
// helper and the reconnect CONFIG and POLICY functions.
//
//go:embed support_reconnect_device_schema.sql
var SupportReconnectDeviceSchema string

//go:embed support_reconnect_device_roles.sql
var SupportReconnectDeviceRoles string
