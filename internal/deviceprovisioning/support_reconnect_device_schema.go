package deviceprovisioning

import _ "embed"

// These schemas are explicit owner migration inputs, not ordinary boot hooks.
// They require the installed status session helper and reconnect CONFIG lineage.
//
//go:embed support_reconnect_device_schema.sql
var SupportReconnectDeviceSchema string

//go:embed support_reconnect_device_roles.sql
var SupportReconnectDeviceRoles string
