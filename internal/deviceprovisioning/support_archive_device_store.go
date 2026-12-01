package deviceprovisioning

import _ "embed"

// Explicit owner migration only, after archive device read prerequisites.
// No startup caller or live migration is added by importing this package.
//
//go:embed support_archive_device_store.sql
var SupportArchiveDeviceStoreSchema string
