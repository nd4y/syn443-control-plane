# Optional CONTROL activation inspection

This source completes the private transport seam for the restricted CONTROL
admission adapter. It is disabled by default. No deployment, owner migration,
credentials, network configuration, device command or handset test is included.
The ordinary signed policy, publication schema, CONFIG/POLICY wire and exact
known check-count requirement remain unchanged.

The separately pinned CONTROL peer can POST only to
`/internal/assigned-route-activation/inspect/v1` with purpose
`syn443/control-route-activation-inspection/v1`. Its canonical closed request
contains `purpose` and `evidence`: the exact command, authority, envelope digest,
generation, activation time and offline cutoff. No caller-supplied check count,
profile discovery, plaintext publication or command parameter is accepted.
The command identifies one exact assigned profile; it does not enumerate nodes.

The Enrollment owner verifies its original AEAD publication and POLICY
signature, current recipient/key/grant, revision, activation and external epoch.
Only canonical `{"untilMs":...,"checkCount":...}` crosses back, capped at 128
bytes. Count must be 1-4, cutoff cannot exceed the original authority and every
fresh proof must complete strictly before `Command.ExpiresAtMs`. A 60-second
command may reference an existing 180-second principal: the returned projection
does not renew the command, and CONTROL SQL still clamps its original admission
and original TTL. Replays retain all existing first-request and commit fences.

Both paths retain TLS 1.3, CA/hostname/SPKI authentication, bounded transport,
no redirects or environment proxy, 1500 ms operation deadline and one shared
four-request admission budget. The optional third service pin must differ from
both worker pins, server key and POLICY roots. Outer mTLS accepts their union;
the old path checks CONFIG/POLICY pins and the new path checks CONTROL only.
Anonymous, unrelated and cross-purpose peers cannot invoke either verifier.

The stored inspector uses Enrollment's newer owned clock, independently checked
durable floor, bounded read-only SQL and fresh epoch before/during/after the
publication read and after crypto. It checks the exclusive minimum of projection
cutoff and command expiry again before returning. It obtains no authority from a
wire timestamp and does not mutate `identity_clock` or acquire caller row locks.

## CONTROL startup

An absent `SYN443_SUPPORT_ROUTE_DIAGNOSTIC_CONTROL_CONFIG` makes no additional
file, SQL or network request. Explicit opt-in requires the existing validated
`SYN443_CONFIGURATION_CONFIG` and its restricted LayerStore first. The new value
is a separate absolute owner-only JSON file, at most 4096 bytes, with exactly:

| Field | Bound |
| --- | --- |
| `schemaVersion` | Exactly 1 |
| `epochFile` | Absolute independently owned live epoch file |
| `activationClientFile` | Absolute owner-only dedicated CONTROL TLS client configuration |
| `retentionSeconds` | Explicit 900 through 2592000 (15 minutes through 30 days), no live default |

The client file uses the existing bounded `origin`, `caFile`, `certificateFile`,
`keyFile` and canonical base64url SHA-256 `serverPin` format. All paths are
absolute. Loading prepares only a typed inspection client and reads the epoch;
it does not connect or inspect a profile. CONTROL receives no Enrollment key,
DSN or signer. Its existing LayerStore key seals only the original receipt.
Prepared idle connections are closed on startup failure and normal shutdown.

Metadata-only startup preflight requires exact `syn443_control_api` current and
session identity without elevated/inherited membership; the three owner-defined
SECURITY DEFINER entries (candidate projection, fence projection and admit),
fixed `pg_catalog,pg_temp` search path and exact output names/types. Raw wrappers,
private helpers and callable overloads are rejected, as are raw diagnostic and
private epoch/floor table/column grants. Startup neither calls these functions
nor installs grants. The owner upgrade remains a separate operation. Existing
LayerStore inventory rights are preserved, including its ciphertext-hash query;
the new route caller adds no publication query, decryption key or raw-wrapper
EXECUTE capability. This preflight does not claim to remove legacy table rights.

Seven exact ordinary roots and three actual-role PostgreSQL roots are required
by `tools/check_route_control_inspection.py`. Its five checker tests reject
missing, foreign, skipped, duplicate or late evidence. Synthetic TLS covers
both valid worker purposes, CONTROL-only metadata, unrelated/no certificate,
closed request/reply shapes and exclusive expiry. PostgreSQL covers the newer
owned clock/floor/epoch and metadata privilege substitutions, plus real CONTROL
admission/retry over the pinned owner using separate layer/enrollment keys and
a 60-second command. Source review
and static checks do not establish hosted runtime acceptance or deployed use.
