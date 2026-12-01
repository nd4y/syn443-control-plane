package deviceprovisioning

import _ "embed"

// Explicit owner prerequisites only. No startup installer or runtime backend
// consumes these. Existing legacy owner receipts are never rewritten/adopted.
//
//go:embed support_archive_device_storage.sql
var SupportArchiveDeviceStorageSchema string

//go:embed support_archive_device_schema.sql
var SupportArchiveDeviceSchema string

//go:embed support_archive_device_roles.sql
var SupportArchiveDeviceRoles string
