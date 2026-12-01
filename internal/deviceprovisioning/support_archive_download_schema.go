package deviceprovisioning

import _ "embed"

// SupportArchiveDownloadSchema is an explicit owner prerequisite. Importing it
// adds no installation, operator grant, HTTP route or background action.
//
//go:embed support_archive_download_schema.sql
var SupportArchiveDownloadSchema string
