package localtrial

import _ "embed"

// AdmissionSchema is an explicit owner installation after enrollment, catalog,
// configuration and the existing trial ACL-incarnation schema. No startup calls
// it, and its records cannot authorize CONFIG, POLICY or candidate execution.
//
//go:embed admission_schema.sql
var AdmissionSchema string
