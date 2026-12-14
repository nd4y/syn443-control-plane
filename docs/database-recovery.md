# Control plane database recovery

The enrollment and administrative APIs expose two probes on their existing
loopback HTTP or HTTPS listener. Configure the local container supervisor to
use `GET /livez` for liveness and `GET /readyz` for readiness. Both also accept
`HEAD`. Keep these paths internal at the reverse proxy.

Liveness returns 200 when the process can serve HTTP. Readiness uses the API's
own PostgreSQL pool with a one-second deadline. It returns 200 on success and
503 after a failed check or once shutdown starts. Concurrent checks share a
result for up to two seconds. Responses have an empty body. After a restore,
also check policy retrieval, role restrictions and file integrity as described
below. These probes cover the primary database connection only.

The enrollment CI job restores a PostgreSQL custom-format dump into a new
database inside its own disposable container. It reopens the API using the
restricted runtime role and the original synthetic store encryption key.
The drill compares the exact device-bound signed policy, message history and
idempotency receipt, verifies the restored file and its digest, and checks
that another account still cannot download it. A message created on the
source after the snapshot is absent from the restored history. The API role
still cannot truncate the chat tables. The fixture archive never leaves
the container.

A second drill takes the backup midway through a 25 MiB upload. It checks
which of the 100 chunks were committed at the snapshot, resumes the missing
chunks through the restored API and retries the message. The original owner
then downloads the whole attachment and verifies its digest. An unrelated
account is denied. Both drills use disposable synthetic data.

For a real recovery, keep the database backup, encrypted key backups, and
the versioned role/migration definitions separate. The database dump includes
chat content and attachments and must be encrypted, access restricted and
retained under the service's backup policy. Recover the corresponding
encryption, signing and identity provider material through their approved
paths; these values do not belong in the dump, repository or CI.

1. Record the source backup timestamp, application/schema version, backup
   checksum, and which authorizations and data erasures changed after the
   snapshot. Keep the running service and its rollback point intact.
2. Prepare an isolated target with the matching PostgreSQL major version,
   expected owners and roles. Leave device API traffic, provisioning,
   scheduled jobs and external workers disabled. Restore to an empty database
   with `pg_restore --single-transaction --exit-on-error`, preserving object
   ownership and ACLs. Do not restore in place over a running database.
3. Apply any required owner migrations in isolation. With the APIs and
   workers stopped, reconcile post-snapshot account, session, grant and
   overlay withdrawals and device telemetry erasures. Reconcile external
   operations with uncertain results before enabling workers. Start the
   matching service version in isolation and check readiness, least
   privilege, a device's signed assignment and chat message/file integrity.
4. Record actual data loss, elapsed recovery time and the rollback route.
   Switch traffic only after the security and application checks pass. Keep
   the original environment available for rollback until the restored
   installation is accepted.

The CI drill does not recreate cluster roles, recover Keycloak or external
provider state, measure production RPO/RTO, verify retention of backup copies,
or accept an Android APK/data migration.

## Upgrade from a prior schema

The enrollment job reads the public identity and chat SQL from revision
`136537e496fe` and populates a separate database with a synthetic binding,
issued policy, chat attachment and hourly route counts. PostgreSQL restores
the same custom-format dump into two empty databases. The current owner
schema and roles are applied twice to one database. The test verifies the
original key and bytes, the new column defaults and the aggregate reader's
access. The second restore preserves the previous schema and data for rollback.

The invitations job also reconstructs the public `5ffc6e2a` schema, preserves
synthetic policy, device, session and console grant rows across two owner
upgrades and runs ordinary queries and writes as the existing runtime roles
before and after the upgrade. It verifies the new diagnostic role boundaries.

### Upgrading an existing control plane

Use the released `enrollment-admin upgrade-control-plane` with the existing
private owner configuration in `SYN443_ENROLLMENT_CONFIG`. The command requires
the database owner, the existing identity, catalog and managed configuration
tables, and the separately provisioned runtime roles. It installs the bundled
identity, catalog, invitation and configuration definitions and their SQL grants
in one transaction. A late failure rolls back earlier DDL and grants. The
command takes a transaction-scoped upgrade lock and has a two-minute deadline.
It leaves operator assignments, device keys and revocations in place.

Rehearse with a restored copy first. Before cutover, stop all application
writers, verify that their database connections have drained and take a final
encrypted checkpoint. Use the same owner command on the live database, verify
existing records and role boundaries, then admit matching runtime binaries.
After writes resume, recover forward or reconcile changes made since the
checkpoint, including revocations, before considering any restore.

### Retiring device sessions after a restore

An older backup may contain a device session that was replaced or revoked
later. When session continuity cannot be established, keep the restored
database isolated and the API and workers stopped. Apply the current owner
schema first. Set `SYN443_ENROLLMENT_CONFIG` to the restored database's owner
configuration. Record a fresh lowercase UUIDv4 for this recovery operation
in the incident record. Run the packaged command with that UUID and the
exact target database name.

```sh
enrollment-admin retire-restored-device-sessions "$restore_database" "$recovery_operation_id"
```

The command checks the database name and owner. It closes every active
device session in that database and records the count in a single transaction.
Use the same operation ID after a lost response. A retry returns the original
count and preserves sessions opened since that transaction. Each separate
recovery needs a fresh ID. Device keys, approvals, assignments and chat data
are preserved. An eligible device signs in again with its existing key.

Also reconcile account and device withdrawals, console grants, invitations
and external provider state against a trusted record newer than the backup
before admitting clients. Closing old sessions cannot identify a withdrawn
account or device whose binding still appears eligible in the backup.

### Reconciling a confirmed enrollment account withdrawal

Keep the restored database isolated with application traffic and workers
stopped. Check the trusted post-backup withdrawal record against the
[original grant fingerprint](owner-grant-fingerprint.md). Use the SYN443
`owner` and the exact previous `grantHash` from that record. Both values
are canonical unpadded base64url SHA-256 strings. Put only these two string
fields in an owner-only JSON file and set `SYN443_RESTORE_ACCOUNT_WITHDRAWAL`
to its path. Use the restored database's owner configuration through
`SYN443_ENROLLMENT_CONFIG`.

Remove this owner from the grant sources used for cutover, including any
automated owner authorization step. Point `SYN443_ENROLLMENT_GRANTS` at the
reviewed private source to check it during the command. If set, the command
rejects a source that still contains the owner, even with a different grant.
Without this variable the command checks only the restored database.
Review all deployment copies separately. The publisher checks the enabled
flag. A later `enrollment-admin authorize` can enable the account again.
Reissuing a byte-identical grant leaves the same fingerprint. Resolve that
case against the external operation history before replaying a withdrawal.

```sh
enrollment-admin revoke-restored-account "$restore_database"
```

The login must own the exact named database and the three identity tables.
One transaction disables only the matching enrollment account and retires
active sessions of all its devices. Device IDs, keys, approvals, policies,
other owners and chat data are preserved. An exact retry after a lost reply
returns `already_revoked` for the disabled account. The only successful
outcomes are `revoked` and `already_revoked`. A missing owner returns
`not_found`. A different grant, inconsistent owner binding or web-only
account returns `binding_mismatch`. Both return a nonzero status without
changing data. Stop and reconcile any mismatch before restarting services.

Web-only operators, console grants, invitation credentials, external
providers and separately withdrawn devices require their own reconciliation.
An account withdrawal does not revoke a cached signed offline lease on
a disconnected handset.

### Reconciling a confirmed device withdrawal

A device withdrawal recorded after the backup can be replayed against the
isolated database. Obtain the exact `deviceId`, `owner` and `keyThumbprint`
from a trusted post-backup record. The `owner` is the SYN443 account identifier.
Put those three JSON string fields in an owner-only file and set
`SYN443_RESTORE_DEVICE_WITHDRAWAL` to its path. Keep
`SYN443_ENROLLMENT_CONFIG` pointed at the restored database with its owner
credentials.

```sh
enrollment-admin revoke-restored-device "$restore_database"
```

The command checks that the connected database has the exact name supplied.
It also checks that the current login owns the database and the identity
tables it modifies. The matching device and its sessions become inactive
in one transaction. The original device identifier, enrolled key, approval
and policy are retained. Enrollment with the withdrawn key is denied, even
if the device signed in again after the backup was restored.

The JSON result contains only an `outcome`. Both `revoked` and
`already_revoked` are successful. `not_found` means the device identifier
is absent from the restored snapshot. `binding_mismatch` means the found
device has a different owner or key. Both mismatches exit with an error
and leave the database unchanged. Investigate either outcome before opening
access. This step covers one confirmed device withdrawal. Reconcile account
and console grants, invitations and external peer or proxy credentials
separately.

### Replaying a confirmed device telemetry erasure

Keep a protected record of completed device erasures independently of the
SQL snapshots. It needs the exact device binding, the time and the count-only
receipts. Protect the binding like the owner-only withdrawal input and keep
telemetry, credentials and keys out of the recovery record. A backup from
before the erasure can contain both active sessions and technical telemetry.
Its own receipt table cannot identify an erasure that happened later.

Keep the restored database isolated with the APIs, scheduled jobs and workers
stopped. Apply the current owner schema first, then replay the confirmed
device withdrawal as above. Only continue on `revoked` or `already_revoked`
for the exact recorded binding. A missing or mismatched binding needs
reconciliation before traffic is admitted.

Use the same protected three-field binding as
`SYN443_TELEMETRY_ERASURE_TARGET_FILE` and the restored database's private
owner connection file as `SYN443_TELEMETRY_ERASURE_DSN_FILE`. Start a fresh
operation for the restored database and record its UUID before invoking the
packaged command.

```sh
enrollment-admin erase-device-telemetry "$restore_database" "$recovery_erasure_operation_id"
```

Use the same operation ID after a lost response. When the receipt has
`remaining: true`, run another batch with a fresh UUID. Keep traffic closed
until each recorded erasure has been replayed and its final receipt reports
`remaining: false`. A command error, incomplete record or uncertain
post-snapshot scope requires reconciliation before readmission. The commands
do not edit historical backups. Handle retention of those copies separately.

The enrollment CI drill takes a synthetic backup before withdrawal and
erasure, then runs both packaged commands against a separate restored
database. It checks that the restored active or mismatched binding cannot
erase data, that an exact replay removes only the retired device's details,
and that the sibling's telemetry and signed policy still work after admission.
