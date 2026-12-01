# Synthetic capacity response evidence

The small-service capacity fixture keeps the NFR-07 reference load: 100 users,
300 enrolled devices, 100 active clients, 500 profiles per device and a scheduled
200 ms client-start spacing. Each client makes one policy read and one
eight-event upload. There are no retries. Both endpoints still require all 100
verified outcomes, nearest-rank p95 at most 500 ms and 800 stored events.
Production admission slots, database pools and request handling are unchanged.

Each `policyRead` and `telemetryBatch` summary now includes `http503Phases`.
It is an object with only positive integer counts under these optional keys:

| Key | Exact response recognized by the fixture |
| --- | --- |
| `admission_busy` | HTTP 503, one `Content-Type: text/plain; charset=utf-8`, and exactly `capacity_unavailable` followed by LF. An upload requires one `Retry-After: 5`; a policy read requires no retry hint. |
| `backend_unavailable` | HTTP 503, one `Content-Type: application/json`, no retry hint, and exactly `{"code":"temporarily_unavailable"}` followed by LF. |
| `other_503` | Any other HTTP 503, including missing, duplicate or mismatched headers, unknown/incomplete bytes or response-read failures. |

Classification compares at most 64 body bytes against the two fixed responses.
The caller supplies only its fixed policy/upload context; a missing or misplaced
retry hint cannot be attributed to the other request lane.
No raw body, header value, request identifier, device identifier or error text is
copied into the report. Unknown phase values also collapse to `other_503` in the
summary. A non-503 response cannot contribute to this object. Its count sum must
equal `httpStatuses["503"]`, or zero when that status is absent. The Actions gate
rejects unknown keys, invalid counts and a missing diagnostic field.

These categories identify a response branch only. `admission_busy` does not
prove why two upload slots were occupied; `backend_unavailable` does not identify
a SQL, clock, transaction or resource failure. An absolute paced schedule can
catch up after delayed scheduling, so its declared average does not prove an
absence of short arrival bursts. Failed or missing outcomes still leave p95
unavailable and fail the existing reference target.

This is a distinct extension of the synthetic evidence shape. Earlier artifacts
without `http503Phases` retain their original counts and verdicts but cannot be
retrospectively assigned a response phase. It adds no production instrumentation,
service activation or device acceptance. The capacity command requires the
independent exact-writer/malformed-response and summary privacy regression tests
alongside the existing complete reference load.
