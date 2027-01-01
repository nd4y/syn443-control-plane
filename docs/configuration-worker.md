# Independent configuration worker

`configuration-worker` consumes the existing administrative configuration queue
and publishes reviewed configuration heads. It does not enroll devices, issue
VPN leases, acknowledge activation or create administrative access.

Run this executable separately when bootstrapping managed configuration. Mounting
configuration inputs into `enrollment-worker` enables its `NetworkAuthority` in
either queue mode: approved devices without an assigned managed head then cannot
renew their ordinary policy. There is no unassigned fallback.

When both executables run, set `SYN443_CONFIGURATION_QUEUE_MODE=external` on every
enrollment worker that mounts `SYN443_CONFIGURATION_CONFIG`. The standalone
configuration worker then owns administrative queue consumption; enrollment
workers continue issuing device policies from independently approved heads.

## Enrollment worker queue ownership

`SYN443_CONFIGURATION_QUEUE_MODE` is an exact, optional startup setting:

| Value | Configuration file | Administrative queue owner |
| --- | --- | --- |
| Omitted/empty | Absent | No configuration module; ordinary device-only behavior |
| Omitted/empty | Present | Enrollment worker, preserving the existing default |
| `embedded` | Required | Enrollment worker |
| `external` | Required | Separately configured `configuration-worker` |

An unknown value, whitespace/case variant, or explicit mode without the
configuration file fails startup before the enrollment DB or device IdP is
initialized. The real owner-only configuration reader still validates the file.
External mode always constructs the guarded layer store, source store, public
preview roots and `NetworkAuthority`. It skips administrative IdP discovery,
configuration-signing private-key reads (including their environment variables)
and the embedded `ConfigurationPublisher` queue loop. The ordinary
`SYN443_POLICY_SIGNING_KEY_FILE` and device policy key ID remain required.

Choose one queue-owning deployment deliberately. External mode does not disable
another legacy process that still uses the embedded default. Both modes retain
the existing SQL role, ACL, source/layer locks, signed preview, expiry and device
capability checks. This setting does not relax clocks or signature validation.
Embedded mode retains its legacy integer-second `Store.Now` queue path. It does
not acquire the standalone worker's local millisecond/monotonic clock handling.
Running embedded and standalone administrative consumers together is unsupported;
use external mode on the enrollment processes. This slice does not repair the
embedded clock or enforce ownership across independently configured processes.

## Managed NetBird publication

For each recipient, the review checks the active account and the exact NetBird
resource, network and management origin after applying device overrides. The
publisher checks those assignments again before committing the desired policy.
A changed broker revision invalidates the signed preview. The enrollment
worker still checks the independent broker before issuing a device policy.

For an embedded publisher, the enrollment worker builds the review from its
loaded grants and broker catalog. Apply changes to those inputs through the
ordinary worker configuration and restart process.

For the standalone worker, run `enrollment-admin fingerprint-overlay-review`
with an owner-only document on stdin. The fields are `serviceId`, `resources`
and `grants`. Use the same values the enrollment worker uses. The command
outputs the version and the assignment digests. It makes no network or
database requests. Save the output in a regular owner-only file and put its
absolute clean path in `overlayReviewFile` in the worker configuration.
Replace the file atomically when broker metadata or assignments change.
The worker validates the file at startup and reads one snapshot per review
or publication containing NetBird. Without a verified assignment the
worker refuses the affected NetBird proposal. Ordinary policies can proceed
without this file. Keep upstream grants in sync with the digest document.
Local trial admission and delivery continue through their own authority.

## Per-device migration from classic publishing

`SYN443_CONFIGURATION_DEVICE_MODE` is independent of queue ownership. With a
configuration file, omission or `strict` requires a managed head for every
device as before. `canary` lets devices that have never been promoted or issued
a managed configuration continue using their classic grant. Explicit values
require the configuration file. Deploy the owner schema upgrade before the
new enrollment worker. Keep the existing grants and signing roots in place.

1. Use the standalone configuration worker and the existing signed review to
   publish a desired head for one exact device. Review the complete recipient
   list and verify that it contains only the intended identity. Staging a head
   does not select it for ordinary issuance in `canary` mode.
2. Run the owner-only `enrollment-admin configuration-promote-device` with
   `SYN443_CONFIGURATION_PROMOTION` pointing to one private JSON document.
   Supply exactly `device`, `owner`, `keyThumbprint`, `grantHash`,
   `headRevision` and `headHash` from the reviewed state. The command holds
   the account, device, head and current approval rights while comparing this
   binding. It requires an actual published review for this device and queues
   renewal by marking it due. An exact retry does not schedule another renewal.
3. Verify the higher issued policy with managed source provenance, then the
   device acknowledgement of that exact envelope. Keep physical connectivity
   acceptance separate. Other devices on the same account keep their choice.

Promotion is permanent for the enrolled identity. Revocation, lost authority,
missing or malformed heads, expired approvals and unavailable configuration
never authorize another classic publication. The existing signed lease remains
subject to its own expiry and revocation floors. To return to known working
settings, publish them as a new reviewed managed head for that device.

Keep the upgraded SQL guard when rolling back the binary. Its dedicated trigger
survives reinstallation of the preceding release's ordinary identity trigger
and rejects classic publication writes by older workers on promoted identities. Older
workers cannot run a mixed classic and managed rollout. Roll back to a
canary-capable worker or accept that promoted renewal pauses until recovery.
Leave the marker and existing state in place.

## Inputs

The process reads exactly these environment variables:

- `SYN443_CONFIGURATION_WORKER_CONFIG`: owner-only regular JSON file, at most
  65,536 bytes.
- `SYN443_CONFIGURATION_SIGNING_KEY_FILE`: owner-only PKCS#8 P-256 private key;
  mount it read-only. The worker never writes this file.
- `SYN443_CONFIGURATION_KEY_ID`: an exact key ID from the configured public roots.

The runtime JSON has exactly two members:

```json
{
  "database": "host=db.example.invalid port=5432 user=syn443_identity_publisher dbname=syn443 sslmode=verify-full",
  "configuration": {
    "controlOrigin": "https://control.example.invalid",
    "issuer": "https://id.example.invalid/realms/admin",
    "audience": "syn443-control-api",
    "clientIds": ["syn443-control-web", "syn443-control-mobile"],
    "assuranceAcr": "urn:syn443:loa:2",
    "layerEncryptionKey": "<base64 encoding of the existing 32-byte layer key>",
    "sourceEncryptionKey": "<base64 encoding of the existing distinct 32-byte source key>",
    "roots": {"configuration-root": "<base64 P-256 public SPKI>"}
  }
}
```

A deployment with different web and native authentication contexts can use
the following settings in the protected API, configuration and invitation
files. The full client list and both ACR values must agree across the API
and its receipt verifiers.

```json
{
  "clientIds": ["syn443-control-web", "syn443-control-mobile"],
  "assuranceAcr": "2",
  "mobileAssuranceAcr": "urn:syn443:loa:2"
}
```

Omitting `mobileAssuranceAcr` preserves the common exact ACR for all configured
clients. The optional value requires an explicit mobile client and accepts
only the URN shown here. Null, empty strings and aliases are rejected. The
verifier matches the authorized party in the signed access token. A fresh
strong authentication method and the live SQL grants are still required for
protected actions. This setting grants no role and enables no client by itself.

Upgrade the API and all receipt verifiers before editing these files. Apply
the reviewed changes together after pending approvals settle. For rollback,
restore the prior files together before rolling binaries back. A mismatch
at API startup is an error.

These examples use placeholders. Reuse the matching layer
and source keys from their existing compartments. The layer store receives only
the layer key; the source store receives only the source key. No identity
encryption key, enrollment config/grants, invitation file or overlay credential
is read or accepted. The administrative issuer is pinned independently of the
device realm, and the private signing key must match its configured key ID/root.

## Database and authority

The owner must have applied the existing configuration schema, roles and grants.
The process uses the existing restricted `syn443_identity_publisher` SQL role.
Both `ConfigurationRuntimeRole(..., true)` and source `PublicationRole` run before
administrative discovery or receipt access. A different/current session role,
unsafe role flags, inherited authority or incorrect table grants stops startup.

The new runtime supports one database endpoint. A pgx fallback with a different
host or port is rejected, including a loopback primary followed by a remote host.
The existing verified-TLS rules apply to every non-loopback connection; the
existing exact `127.0.0.1` exception permits a local database. Remote plaintext,
unverified TLS and TLS-to-plaintext fallbacks are rejected. Unix sockets and
multi-endpoint failover are not supported by this worker.

The existing publisher independently checks original token/DPoP receipts, fresh
MFA where required, live object ACL, preview tickets and source/layer fences.
There is no direct-head command, fabricated receipt path or automatic grant.
Publication is a desired-head result; device policy delivery and native
activation remain separate stages.

## Lifecycle

Startup role checks and pinned HTTPS discovery share a 15-second deadline. One
serial loop obtains time from the existing database identity clock, then calls
`ConfigurationPublisher.RunOnce` under a 20-second step deadline; the publisher
also retains its existing 18-second inner bound. A failed clock prevents that
publication attempt. No wall-clock fallback or overlapping catch-up queue exists.

SQL keeps an integer-second time floor; preview signatures use milliseconds.
After every successful database observation the worker preserves same-second
wall precision and carries the maximum trusted value forward by actual process
monotonic elapsed time. Rapid successive ticks cannot precede their own newly
signed preview. Cancellation cannot update this local clock, and a negative
monotonic delta seals it. Signature/not-before checks are unchanged. This local
anchor is not persistent: a cold restart combined with a rolled-back wall clock
and an ahead-of-wall SQL floor still needs separate operational acceptance.

The worker waits two seconds between completed steps. SIGINT/SIGTERM cancels
startup, database/provider work, an active step and the idle wait; it joins the
active synchronous operation and closes its DB pool. If a step fails, stderr
contains only `configuration_step_unavailable`. Startup/panic failure uses only
`configuration_worker_failed`; SQL URLs, credentials, provider errors and
configuration bodies are not printed.

Builds and executable checks belong in GitHub Actions. Unit source covers closed
runtime parsing, DSN/key/role rejection, actual fixture TLS issuer discovery,
encryption compartments, database-clock ordering, cancellation and serial loop
ownership. Metadata-driver unit tests do not establish real PostgreSQL role,
queue publication, device delivery or physical acceptance; existing PostgreSQL
publisher tests and explicit deployment checks remain necessary.
The enrollment queue-mode gate consumes the existing complete race-suite JSON;
all nine package-bound startup/factory cases must run and pass without skips.
These cases prove configuration wiring and excluded dependencies, not real SQL
publication, deployment queue ownership or restored-device acceptance.
