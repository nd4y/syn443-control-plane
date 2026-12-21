# Absolute refresh-family boundary

The device client requires `accessUntilMs <= refreshUntilMs`. A refresh family
has an absolute deadline created during enrollment; rotating its tokens does
not move that deadline.

The previous refresh mint capped access at the earlier of `now + 600 seconds`
and the current account deadline. It omitted the current refresh-family
deadline. In the final ten minutes of a still-live family, a successful refresh
could therefore return a session that the strict client correctly rejected.
For a synthetic example, 528 seconds remaining in the family and a 600-second
access lifetime would put access expiry 72 seconds after refresh expiry.

The correction caps newly minted access expiry at all three values:

```text
min(now + 600 seconds, current account deadline, current refresh-family deadline)
```

The family deadline comes from the session row reread under the existing
account/device/session locks. A stale caller `Binding` cannot supply it. Expired
accounts or families are still denied before rotation. Refresh expiry, token
rotation, generation increments, proof/nonce checks and exact same-request cache
replay retain their existing behavior. The change does not extend any lifetime
or repair a bad response already stored in the replay cache.

If an affected client already requires authentication, use its supported
explicit VPN Stop and same-account browser sign-in flow. That flow preserves
the device key and binding. Clearing application data or replacing device keys
is unnecessary. The mint correction alone is not evidence that an existing
client session has recovered.

## Mandatory evidence

`internal/enrollment/session_boundary_postgres_test.go` has seven closed root
cases. The existing disposable PostgreSQL fixture tests the last seconds and
ten-minute boundary, a live locked deadline versus a stale lookup, a shortened
account, at/past-deadline denial without mutation, byte-exact early/late cached
replays, repeated rotations within the family deadline and the original input
of a lost response. Fixture owner SQL prepares synthetic account and deadline
state and one legacy receipt. Registration and refresh use the restricted API
role with real signed proofs.

A new proof may use a fresh nonce and jti. The receipt binds the signed body,
session and original input token digest. A mismatched rotation or an old
body-only receipt returns HTTP 409 without changing session state. Before
deployment or rollback, let pending refresh receipts expire on the current
version. Confirm that no live receipts remain before admitting writes.

The existing enrollment Actions job captures the actual `go test` JSON stream
with `GOFLAGS=-json` and shell `pipefail`. The source-bound
`tools/check_session_boundary_evidence.py` requires all seven enrollment roots to
run and pass exactly once, followed by one enrollment-package completion. It
rejects substituted packages, repeated/out-of-order roots, any failed/skipped
test or package, malformed metadata and evidence errors. Its eight unit cases
also check missing outcomes, source-name drift and duplicate JSON fields.
The JSON log and ordinary coverage file pass the existing public-data and
secret scans before the existing artifact is uploaded. The hosted Go command has a 180-second
deadline per package. A 120-second package deadline previously ended two runs
after 240 and 248 top-level enrollment tests. The verifier checks each
top-level enrollment and support chat test after completion. It rejects a
missing, negative, non-numeric or non-finite duration and any value at or
above 120 seconds. The package timer terminates a hung binary. Request timers,
resource limits, race detection, roles and coverage thresholds are unchanged.

The six actual PostgreSQL outcomes passed Actions43994599921 on source
`54893d535ccba1aee1e1c52744f84b714838de5a`; protected main477856b7 passed
all8 mandatory jobs in43997830289. The scoped device API deployment and
subsequent natural phone refresh are recorded in the
[current checkpoint](non-lte-acceptance-20261117.md). These results do not
establish the delivery or rejection history of any particular earlier response
or a physical24-hour family-expiry test.
