# Technical telemetry ingestion

The device endpoint is disabled unless the enrollment API is configured with
`SYN443_TELEMETRY_INGEST=1` and its restricted database role passes startup
checks. It accepts closed DPoP-bound JSON batches of up to 32 events and
16 KiB. Device identity comes from the live session. The wire permits fixed
network, VPN, probe, route, policy, engine and overlay event codes. Names,
addresses, headers, raw errors, credentials and log attachments have no fields.

The SQL intake is insert-only for events. The primary key deduplicates event
IDs per device, and a separate counter limits ingestion to 256 events per
device per hour, including retry attempts. The API cannot read event bodies. Exhausting the per-device quota returns HTTP 429
with the seconds remaining until the next UTC quota window. This delay is separate
from address admission and temporary database pressure.
The response acknowledges exactly the submitted event IDs in order, and is
sent only after the transaction commits. A retry after response loss receives
the same acknowledgement within the ingestion budget.

A late batch keeps its original observation time, monotonic time, network epoch,
build and policy and algorithm revisions. A retry keeps the first server receipt
time. AC18 exercises a newer batch arriving before two older observations, then
replays both batches through the signed device endpoint. The PostgreSQL test
checks the ordered event IDs in every acknowledgment and the three stored rows.
A second acceptance case sends a signed batch over a socket whose client never
reads the response. After PostgreSQL records both events, the client disconnects,
the ingest process restarts against the same database, and a newer batch arrives.
Replaying the older batch must return its original event order and keep its first
receipt time. The binary and the release container exercise this path separately.
[Enrollment database tests](../internal/enrollment/telemetry_postgres_test.go)

### Android delivery schedule

The Android controller checks current device authorization and technical telemetry
consent before collecting or sending a batch over validated unmetered Wi-Fi. It
allows routine delivery at five-minute intervals. Critical events or a full batch
can prompt an earlier attempt with a one-minute floor. Repeated attempts for the
same batch prefix retain their normal delay across process restarts.

For an explicitly stopped VPN, the consent-scoped WorkManager task requests an
unmetered connection and a 15-minute interval. It checks that both the current
VPN intent and the native tunnel are stopped. Android can defer the task.
The Android implementation and hosted fixtures cover the schedule and ownership
checks. Physical acceptance against the pilot ingestion service and natural
background scheduling remains open.
[Android telemetry delivery and test scope](https://github.com/nd4y/syn443-android/blob/9404ecd763cfd90d36de35ba3b298ec6667942d4/docs/technical-telemetry.md)

### Capacity during reconnects

When intake is enabled, each enrollment API instance reserves a separate pool
of two database connections for uploads. The ordinary enrollment pool has four
connections. Include both pools in the PostgreSQL connection budget for each
replica. Disabling intake closes the upload path on the next service start.

The upload handler admits two concurrent requests and tracks up to 512 peer
addresses independently of policy delivery. Each address can submit 120
requests per minute. A full upload lane returns HTTP 503 with a five-second
retry hint before waiting for SQL. An exhausted address window returns HTTP
429. Session refresh and policy fetch retain their own admission budget for
devices behind the same gateway. A waiting upload checks its device session
again before inserting. Clients retry with a fresh proof and the same event
IDs after refreshing an expired or rotated session.

Both pools use the current identity API role in this deployment. The device
session, revocation checks, and event insertion share one SQL transaction.
Physical server capacity, database locks and a database outage can still
affect both pools.

### Standalone ingest process

The Linux release includes `telemetry-ingest`. Apply the enrollment schema
migration, create the `syn443_telemetry_ingest` login with NOINHERIT and
NOBYPASSRLS, and apply `internal/enrollment/ingest-roles.sql` as the owner.
The new process checks its role and its public-table column privileges at
startup and on readiness. Its login can lock the rows that bind each request
to a live device session. Device session refresh and enrollment handle expiry
of the shared proof replay records. Ingest can insert a proof once. It has
no access to refresh hashes, signed policies or historical event contents.

Set `SYN443_TELEMETRY_CONFIG` to an owner-only JSON file with `listen` (a
loopback address and port), `origin` (the existing public enrollment HTTPS
origin), `databaseFile` (the owner-only DSN file), `certificate` and
`certificateKey`. The ingest process uses its own two SQL connections. No
policy encryption key, identity provider credential or signing key is required.
Set up the edge proxy in the same network namespace to forward the exact
`/v1/device/telemetry` path to this listener. Preserve the original request
body and headers so the device's DPoP proof covers the public URI. Limit
`/livez` and `/readyz` to the service network.

#### Small-server Compose service

Download `telemetry-ingest-image-linux-amd64` from the protected release
workflow. Check `SOURCE.txt` against the chosen commit, run
`sha256sum -c SHA256SUMS` in the extracted directory and load the image with
`docker load -i telemetry-ingest.tar.gz`. Set `SYN443_TELEMETRY_IMAGE` to
the resulting `syn443-telemetry-ingest:<commit>` tag.

Set `SYN443_INGRESS_CONTAINER` to the existing reverse proxy container and
`SYN443_TELEMETRY_PRIVATE_DIR` to a private directory readable by UID 65532.
Place only the ingest configuration, its DSN and its server TLS files there.
Name the configuration `config.json` and use paths under
`/run/syn443/telemetry/` for its files. Give the private configuration,
DSN and key mode 0400 with that UID as owner. The service shares the
proxy's network namespace so its numeric loopback listener stays private.

Run `docker compose -f deploy/telemetry-ingest/compose.yaml up -d` and
inspect the container's health before switching the edge route. The image
runs as a non-root user with a read-only filesystem, a 128 MiB memory cap,
half a CPU and 64 processes. Its built-in check sends HEAD to the local
ingest readiness endpoint and verifies the response belongs to this service.
TLS uses the configured certificate bundle and the public origin's hostname.
Set the optional `readinessServerName` when the local listener's certificate
names an internal ingress host. The probe always dials the configured
loopback socket. It sends no device proof and opens no additional SQL pool.

The hosted container fixture uses the packaged binary and a disposable SQL
server on runner loopback. It checks Docker health, signed uploads, replay,
revocation, deduplication and continued policy delivery after stopping
ingest. The separate Compose service requires its own live cutover check.

Once the listener passes readiness and the ingress route is in place, set
`SYN443_TELEMETRY_INGEST=external` on enrollment. Policy responses advertise
telemetry. Enrollment itself serves only its other routes in this mode.
Existing deployments can continue to use `1` for embedded intake. During
cutover both modes share the same session, replay and event records. For a
rollback, restore embedded intake on enrollment and point the edge route
back to it before stopping the separate process. A failed ingest request
can be retried with a fresh proof and the same event IDs.

The separate retention role in `internal/telemetry/retention-roles.sql` is
allowed to read only keys and timestamps and delete expired telemetry. Run
`enrollment-admin telemetry-prune` with its DSN in
`SYN443_TELEMETRY_RETENTION_DSN_FILE`. One invocation removes at most 1,024
detailed events past 14 days, 1,024 budget rows past 48 hours, and summaries
for four hours past 180 days. Manual and periodic cleanup use PostgreSQL time
and the same dedicated login, privilege check and nonblocking transaction
lock. A manual run during a worker transaction exits without deleting rows.

For periodic cleanup, run `enrollment-admin telemetry-prune-worker` as a
separate process with just that retention DSN file. The worker attempts one
transaction immediately and waits a minute after it finishes before trying
again. Each transaction gets 15 seconds. A failed attempt emits a fixed
diagnostic. Successful deletion reports only counts. Stop the
process to revert to manual pruning. Already expired rows removed in a
successful transaction are not restored by stopping the worker.

Configure a private PostgreSQL URL with an explicit host, port, database, the
`syn443_telemetry_retention` login and certificate verification. Use
`sslmode=verify-full` with the system trust store for remote databases.
Start the worker without other PostgreSQL connection settings in its
environment. The process rejects a backward database clock within its
lifetime. Keep database time synchronized and monitor backlog before enabling
intake. Live deployment, retention of backup copies and scheduling for other
data categories each require their own acceptance.

### Checking the retention backlog

The retention status command reports whether any detail event, quota row or
hourly summary is already due for pruning. It uses one database-clock sample
and the same age limits as the pruner. Each lookup stops at the first expired
row. The JSON contains `observedAt` and three flags, `detailExpired`,
`quotaExpired` and `aggregatesExpired`. Treat a failed command as unavailable.

For installations that want this check, provision the separate PostgreSQL
`syn443_telemetry_retention_status` login with `NOINHERIT`, `NOBYPASSRLS`, no
role memberships and no table grants, including `MAINTAIN` on PostgreSQL 17
or later. Point the existing private owner
configuration at the intended database and install the read function:

```sh
enrollment-admin telemetry-retention-status-migrate "$database"
```

For inspection, put the dedicated login's explicit PostgreSQL URL in an
owner-only file and set `SYN443_TELEMETRY_RETENTION_STATUS_DSN_FILE` to its
path. Use `sslmode=verify-full&sslrootcert=system` for a remote database.

```sh
enrollment-admin telemetry-retention-status "$database"
```

The login can execute the fixed read function without reading telemetry
tables or borrowing the pruning authority. The response contains no
per-device details and the check can run while pruning proceeds. Compare
successive samples to track how long a backlog persists. Check worker
health separately.

### Erasing detailed telemetry for a revoked device

Use the bundled owner schema and the `erase-device-telemetry` command only
after the target device and all its sessions have been revoked. The command
takes the exact database name and a new lowercase UUIDv4 for each batch.
Set `SYN443_TELEMETRY_ERASURE_DSN_FILE` to an owner-only PostgreSQL URL file
using the database owner. Use an explicit user, host, port and database, and
`sslmode=verify-full&sslrootcert=system` for a remote database. Set
`SYN443_TELEMETRY_ERASURE_TARGET_FILE` to an owner-only JSON file containing
exactly `deviceId`, `owner` and `keyThumbprint` from the reviewed binding.

```sh
enrollment-admin erase-device-telemetry "$database" "$batch_uuid"
```

Each invocation commits at most 1,024 detail events, 1,024 quota rows, and
one latest runtime observation for the exact inactive binding. It returns
counts and a `remaining` flag. The same UUID and binding replay the original
receipt. Use a new UUID only after reading a successful receipt with
`remaining: true`. A different binding for the same UUID is rejected.
An active device, a mismatched binding, an active session or a non-owner
connection prevents erasure.

The immutable receipt stores a binding digest, counts and database time.
The command preserves identities, revocation and activation audit, support
records, stored aggregates and other devices' data. Future aggregate jobs
can count only retained detail. Retention of backups, existing aggregates
and support records follows their separate policies.

The separate `syn443_telemetry_analysis` role can summarize one settled
UTC hour with `enrollment-admin telemetry-aggregate <UTC-hour>` using
the format `YYYY-MM-DDTHH:00Z`.
Configure its DSN via `SYN443_TELEMETRY_ANALYSIS_DSN_FILE` and apply
`internal/telemetry/analysis-roles.sql` after the schema migration. It
has access only to received time, category, code, mode and duration.
Aggregates contain no device, session or route identifiers. Counters
include event count, measured count and total measured duration per group.
An hour needs at least one hour to settle and must still be inside the
detail retention window. A run exceeding 100,000 events or 256 groups
leaves the previous summary intact. Keep the analysis and retention SQL roles
out of the control panel and the enrollment API.

An external scheduler can run `enrollment-admin telemetry-aggregate-settled`
once per hour. This command takes no arguments and uses the dedicated analysis
DSN file, an explicit PostgreSQL URL and full certificate verification for
remote databases. Run it in a separate job with a synchronized clock and one
instance per schedule. The command rejects database clock skew over two minutes
and validates the analysis login and privileges inside the transaction.

The enrollment integration suite generates a temporary CA and a server
certificate for its disposable PostgreSQL instance. It runs the analysis
executable with the dedicated database login. It checks a trusted connection
and rejection of both an incorrect server name and an unknown CA.

Each invocation uses the database clock to select the latest UTC hour that has
been closed for at least one hour. It gets 15 seconds and shares the manual
command's transaction lock for that hour. Overlapping calls can retry the same
hour. The job emits the UTC hour and aggregate counts after commit. An empty
hour produces zero counts and no rows for the read-only summary.

For continuous operation, start `enrollment-admin telemetry-aggregate-worker`
as a separate service or container with the same analysis DSN file. It starts
immediately, processes up to one missing nonempty UTC hour in a 15-second
transaction, then waits one minute. It uses indexed time ranges over the
complete hours still inside the 14-day detail window. A locked or over-budget
hour can be retried after other hours have had a turn. If the service restarts,
committed summaries identify the completed hours. Empty hours stay unavailable.
The existing manual hour command can recompute a previously summarized hour.
SIGTERM stops the worker. Both scheduling options use the existing per-hour
transaction lock and preserve the event and group limits.

For offline analysis, `enrollment-admin telemetry-summary <UTC-hour>`
returns versioned JSON for one selected hour. The reader uses the separate
`syn443_telemetry_reader` role from `internal/telemetry/report-roles.sql`
and `SYN443_TELEMETRY_READER_DSN_FILE`. This role can read only the
aggregate table. An hour without aggregate rows reports
`available: false`; it does not claim that no events were received.

For a side-by-side comparison of two settled UTC hours, run

```sh
enrollment-admin telemetry-compare 2026-01-12T08:00Z 2026-01-19T08:00Z
```

Choose two hour starts within the last 180 days, in increasing order.
The later hour must have ended at least one hour ago. Only those two
hours are read. The command validates the dedicated reader and reads
both summaries in one read-only repeatable-read transaction with a
ten-second deadline. The local and database clocks must agree within
two minutes. Supply `SYN443_TELEMETRY_READER_DSN_FILE` as a private
file with an explicit PostgreSQL URL for `syn443_telemetry_reader`.
Use an explicit port and database, `sslmode=verify-full` and
`sslrootcert=system` for remote access. Clear ambient libpq settings.

The JSON output pairs groups by event kind, code and network mode.
`eventDelta` and `p95DeltaMs` are signed differences (current minus
baseline). Compare `timed` with `events` on each side to see measurement
coverage. The counts describe events. Multiple events may come from a
single device. Each percentile describes just its own hour and group.
A missing group and its deltas are null. Legacy rows without a stored
percentile and untimed rows have a null percentile and null percentile
delta. A missing hour sets `baselineAvailable` or `currentAvailable`
to false. These flags indicate the presence of aggregate rows only.
A failed read or validation of either hour aborts the whole report.

The administrative web console can request the same aggregate for one UTC hour
via `telemetry.summary.get`. Set `SYN443_TELEMETRY_READER_DSN_FILE` for
`control-api` to a private file containing a DSN for the dedicated reader. The
API validates the dedicated non-inheriting reader role and its privileges on
startup and uses a separate pool. With
no setting the action is disabled. Only a live, explicit catalog ACL for
`telemetry.summary.get / telemetry / global` grants access; a wildcard grant,
a support chat session or a device session is insufficient. The read audit
records the actor, hour and request ID before the result is returned. No raw
events, identifiers, route tags or targets are returned.

The read deadline is the earlier of the administrator session and the telemetry
grant expiry. The API checks both again before returning the report.

The optional view is hidden with HTTP 404 when disabled or when a valid
console administrator has no telemetry grant. A rejected console identity or
revoked console access still uses the existing session or authorization
failure. The browser clears administrative state in that case.

The administrative table shows the number of events and the number with a
duration measurement next to each mean. The selected UTC hour can change
while a report is loading. Changing it discards the earlier response, including
when the operator returns to the original hour. Repeated buckets and totals
above the 100,000-event hourly limit invalidate the entire report. Missing
data stays unknown. The table contains no device-level success rate.

In the web console, open **Телеметрия** and select **Сравнить с более ранним
часом**. Set two different UTC hour starts in chronological order. The browser
reads the baseline and then the selected hour with two separately authorized
and audited `telemetry.summary.get` requests. The summaries can change between
requests. Use the CLI comparison for a single database snapshot. The panel
displays results only after validating both responses. If either hour has no
summary, the panel identifies the missing hour and leaves the comparison
empty. Within two available summaries a dash marks an unobserved group or
measurement. Editing either hour, changing mode, retrying, leaving the section
or ending the session clears the prior comparison.

Enabling ingestion does not turn on Android uploads without device consent.
End-to-end delivery, live scheduling, cohort comparisons, incident analysis,
device erasure and retention for backups and other categories require their
own acceptance.

The hourly summary counts reselections attributed by enrolled clients to the
baseline, conservative and adaptive algorithms. Adaptive attribution starts
with Android build 128 and requires a positive policy revision and algorithm
ID 3 on a route reselection. The analysis view exposes the variant label while
keeping device, session and raw revisions private. The report role reads hourly
rows. Earlier builds and unknown assignments still contribute to total events.
Existing hourly rows default to zero for the new counter. These counts describe
reported decisions. Rollout eligibility and success rates require additional
measurements.

### Hourly duration percentiles

For each event kind, result code and network mode, the console shows the
number of measured events, their mean and their 95th percentile in milliseconds.
PostgreSQL orders the measured durations and selects rank ceil(0.95 times n).
An explicit zero is a measurement. Events without a duration stay in the total
event count. An older summary without a stored percentile displays a dash.
The report describes observations received during that hour. Measuring a VPN
recovery objective also requires a declared scenario and all failed attempts.

## Diagnostic window requests

Control API version 1 accepts four administrative actions on a single approved
device. Each action requires fresh MFA and an explicit catalog ACL for that
action, target kind `device` and exact device ID.

| Action | Payload | Effect |
| --- | --- | --- |
| `diagnostics.window.create` | `id`, `ttlSeconds` | Requests a window for 60 to 900 seconds. The server ends it by the earlier device-account or administrator grant deadline. |
| `diagnostics.window.get` | `id` | Reads the latest request on this key and account grant. Returns `none` when there is no matching request. |
| `diagnostics.window.cancel` | `id`, `windowId` | Cancels the named request on the selected device. An already canceled or expired request retains its state. |
| `diagnostics.window.result.read` | `id`, `windowId` | Reads a single accepted aggregate within 24 hours, under its own ACL and the current device binding. |

An unexpired, uncanceled request is exclusive for its enrollment binding. A
lost reply can be retried with the same request ID and a new DPoP proof without
extending expiry. A different request conflicts while a window is pending.
Create prunes expired request metadata after a 24-hour retry interval and caps
retained requests at 32 per device. The audit records actions and outcomes in
the same transaction as the metadata. Device keys, grant hashes, arbitrary
destinations and raw diagnostic events are absent from API responses.

Create, get and cancel operate on request metadata. The signed device permit
and local consent authorize collection and submission separately. A
`requested` response reports the request state. [Diagnostic window results](diagnostic-window-results.md)

Open **Диагностическое окно** on a device card to check its request, choose a
duration or cancel its current request. Opening the card or the disclosure
does not create a request. The console shows the expiry in local time and
offers an explicit retry of the same action if the response was lost or
administrative sign-in needs confirmation. Changing devices discards the
previous card's state.

### Independent approval worker

The Control API queues the original authenticated create request as a sealed
receipt in the same SQL transaction as the request and its audit. The receipt
has a bounded deadline. The configuration worker checks its original admin
token, DPoP proof, issued MFA claims and current exact creator ACL, along with
the enrolled device binding and cancellation state. It uses its configured
configuration signing key to record a purpose-specific approval. The worker
deletes a consumed or expired receipt, and a repeat cannot extend the window
or replace the existing approval.

The approval belongs to the server and conveys no device authorization. The
stage has its own bounded execution after ordinary configuration work and
does not rewrite the VPN policy or trigger renewal. Existing requests created
before this migration have no original receipt and cannot be approved by
this worker.

### Policy-key issuance and explicit device read

The enrollment publisher verifies that approval using the configured
configuration public roots. It rechecks the exact enrolled key and grant,
the creator's current device ACL, cancellation and the current signed VPN
policy. The worker signs one permit per window and fixes its original expiry.
It does not advance the VPN policy, change its content or trigger renewal.

An authenticated DPoP `GET /v1/device/policy` can request the optional permit
using one `X-SYN443-Accept-Diagnostic-Window` header with value `1`. When the
window is valid for that device and currently delivered security epoch,
revocation floor and policy content hash, the API returns the stored compact
`syn443-diagnostic-window+jws` in `X-SYN443-Diagnostic-Window`. The ordinary
policy response and ETag are identical with or without a permit. Repeated
reads do not re-sign or extend the permit. A changed binding, canceled
window or expired authority suppresses delivery.

The permit requests only the `technical-counters.v1` scope. It contains no
diagnostic destinations or event data. Local device consent, capture and
upload remain separate from issuance.
