# Runtime status API startup

`SYN443_SUPPORT_STATUS_EPOCH_FILE` is an optional owner-managed absolute path on
both `control-api` and `enrollment-api`. Leaving it empty keeps the feature
disabled in that process. When set, startup checks the file within a five-second
context before opening the database connection. It retains the file reader so
later operations observe atomic rotations.

Control API also requires its existing `SYN443_CONFIGURATION_CONFIG` and validated
configuration roots and role. Enrollment API uses its existing validated policy
roots and identity role. Each process checks execution privileges on its exact
status functions before installing the backend. A missing file, malformed epoch
or missing configuration, root or function privilege fails explicit startup.
The restricted roles still have no direct access to the epoch or command tables.
Per-operation authorization checks the current external epoch against the
database, session, device and applicable action permissions.

Keep the epoch file outside PostgreSQL backups and mount its containing directory
read-only so each process can observe atomic replacement. See
[the restore procedure](support-status-authority.md#restores) for rotation and
recovery requirements. This opt-in configures API entrypoints. The CONFIG approval
worker, POLICY permit issuance and the console have their own enablement and
acceptance boundaries.
