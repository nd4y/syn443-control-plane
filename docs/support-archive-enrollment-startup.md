# Explicit enrollment archive startup

The enrollment API remains archive-disabled when both
`SYN443_SUPPORT_ARCHIVE_CONFIG` and `SYN443_SUPPORT_ARCHIVE_EPOCH_FILE` are
absent. Setting only one fails startup before ordinary configuration is read.
Setting both requests the existing archive offer/upload backend; it does not
authorize a device, issue a command or bypass foreground preview and consent.

The new config is an owner-only regular file, at most 8192 bytes. Its closed JSON
object accepts exactly these required fields; duplicate/unknown members fail:

| Field | Required value |
| --- | --- |
| `configRoots` | One to four CONFIG public roots, keyed by their pinned ID, using the existing base64 SPKI format. |
| `archiveKeyId` | One codec key ID, 1-64 ASCII letters, digits, underscore or hyphen. |
| `archiveKeyFile` | Absolute path of an owner-only regular file holding the separate archive encryption key. |
| `retentionSeconds` | Integer from 900 through 2592000, inclusive; no default. |

POLICY public roots come from the existing enrollment config. Key IDs and P-256
public points must be distinct across CONFIG and POLICY. No signing key, DSN,
target, user authority or arbitrary operation can be supplied by this file.
The storage key file is bounded to 128 bytes and contains canonical padded
base64 for 32 bytes, with optional surrounding whitespace. Its decoded value
must differ from the enrollment encryption key. Temporary raw/decoded key
buffers are cleared; the cipher retains its derived in-memory state. Neither
paths nor keys are included in startup errors or formatted config values.

The existing owner-file epoch loader rereads the external epoch on every use;
startup does not freeze its first value. Parsing and trust checks happen before
database/IdP initialization. Before the listener, a bounded read-only catalog
preflight requires the exact existing `syn443_identity_api` login, its ordinary
runtime-role restrictions, and EXECUTE on archive `offer`, `load` and `store`.
It rejects private authority/session/locking helper access, all table/column
rights on the nine archive authority/custody tables, and incarnation sequence
rights. The existing immutable `API.InstallSupportArchive` performs its own
role, roots, codec, retention and current-epoch checks. Duplicate installation
fails. No schema, grant, owner connection or background worker is installed.

The private config and secret-file contents are deployment inputs, never source
fixtures, release artifacts or CI parameters. Existing single-key custody and
receipt retention semantics are unchanged. Selecting a new key ID does not
constitute migration or a retained-archive recovery procedure. Cleanup scheduling,
key custody/rotation, deployment, real foreground consent and live upload remain
separate acceptance gates.

Five named ordinary Go roots cover opt-in pairing, closed bounds and trust,
separate canonical storage keys, dynamic epoch/temporary buffer cleanup, and
cancellation/missing API. Two named PostgreSQL roots use actual logins and the
exported schema/role definitions in a fresh database, require scoped EXECUTE,
prove raw/helper denial, and reject missing/broadened rights and owner/foreign
roles. They run first in the existing disposable Actions container, refuse
pre-existing roles, then remove only their own database/roles. They do not ALTER
another suite's passwords or use SET ROLE to impersonate a runtime login.

The existing complete Go and invitations JSON streams have separate mandatory
startup evidence gates. Source-only checks do not claim those Go/PostgreSQL
tests have run. Existing real signed producer/DPoP/archive storage fixtures remain
the behavioral evidence for the installed backend; this slice adds startup
admission, not another end-to-end device claim.
