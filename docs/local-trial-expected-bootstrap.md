# Owner-managed expected bootstrap for local trials

The database owner can record the expected signed bootstrap of an existing
active, approved enrolled device. This association is operator-provisioned
expected state. Proving the phone has installed it requires the separate
authenticated Android witness. Ordinary enrollment, trial witness v1 and
runtime configuration behavior keep their existing paths.

Run the existing explicit `enrollment-admin upgrade-local-trial-admission`
under the database owner to install the registry. It installs atomically with
the other admission definitions. The new table has no runtime grants. Normal
startup does not create it.

`enrollment-admin put-local-trial-bootstrap` reads the bounded private JSON file
named by `SYN443_LOCAL_TRIAL_BOOTSTRAP`. Use the existing database owner
configuration in `SYN443_ENROLLMENT_CONFIG`. The closed document has these fields.

- `schemaVersion` set to `1`
- `device`, `owner` and `keyThumbprint` from the existing enrolled binding
- `expectedRegistryRevision` set to `0` for first association or the known
  current registry revision for a replacement
- `descriptor` containing the exact compact signed service descriptor
- `anchor` containing the owner-approved bootstrap anchor
- `floor` containing the exact `serviceId`, `revision` and canonical payload `hash`

The command uses PostgreSQL time, the signed descriptor's issuer and the
existing account and device locks. A replacement must keep the current owner,
device, key, service and anchor and advance the descriptor floor. Root rotation
needs its separate explicit authority. Exactly retrying a successful operation
returns the original revision while the same holder and profile are current.
Competing writes serialize to one compare-and-set winner. Every new association
and replacement has a digest-only audit within the same transaction.

The success receipt contains only `schemaVersion`, `state` equal to `expected`,
`registryRevision` and `descriptorRevision`. The command's normal failure output
is a closed error. Signed descriptor bytes, anchor bytes and holder identifiers
stay in the private owner file and database and do not enter the receipt.

The PostgreSQL CI fixture exercises the normal owner command, rollback on
failed audit, concurrent differing profiles, same-epoch foreign roots, stale
revisions, wrong enrolled keys and expiry while waiting on registry or audit
locks. The [Enrollment device witness](local-trial-device-witness.md) can
compare a v2 assertion with this registry under its explicit opt-in. CONFIG
still needs to lock the retained registry revision during approval.
