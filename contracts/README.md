# Decision contract 0.1.0

The independent `support-status.schema.json`, `support-status-vectors.json`
and `support-status-openapi.json`
define the first LOG-07 `runtime.status.v1` data/model contract. Normative trust,
time and transition rules are in [support-status-command.md](../docs/support-status-command.md).
This is not an implemented support endpoint or signed permit verifier.
M0 contract, not the complete provisioning wire protocol. Normative schema and shared vectors live here.
All fields are required; unknown properties/versions fail closed. Integers have schema bounds; no floating point.
Context equality includes all six fields. Timestamps are in the same monotonic epoch and never wall-clock guessed.
A candidate is rejected, in order, for context mismatch, disallowed policy, wrong exit, required check failure, hard failure or stale/future evidence.
Evidence expires at age >= TTL. Duplicate IDs and inconsistent sample aggregates invalidate the request.
Rank is lexicographic: stability, energy, latency band, confidence, ASCII path ID.
Stability: optional-degraded=2; else stable=0 if >=5 samples, >=3 trailing successes and failures*100<=samples*5; else known poor history=2 if >=5 samples; otherwise provisional=1.
Aggregates describe at most the last20 results within10 minutes and must be measured on the requested complete path. M0 does not collect network evidence yet.
Energy: worst of bytes/min (<=2048/<=8192/above), handshakes/min (<=1/<=4/above), active backups (<=1/<=2/above); unknown=high2.
Latency: floor(ms/25), unknown or incomparable metric group=24001. Max supported latency600000ms. Units and target group must match.
Confidence: samples>=10 =>0, samples>=5 =>1, otherwise2. It never overrides higher-priority classes.
All rejected records and candidate ties are ordered by ASCII ID, independent of input order. Empty eligible set means selectedPathId=null, never Online.
No hysteresis, real graph enumeration, signed policy, identity or network probing is claimed by this version.
Coordinator model: Start/Stop/NetworkChanged/Activate/EngineChanged increment relevant generations and clear prior selections.
Stop wins later completion; comparison/commit is synchronized. Overflow rejects numeric changes; no counter wraps. Explicit Stop always clears desiredOn and active path, including at maximum generation; Start remains blocked.

The implemented preview API is specified in v1/openapi.json and its result schema. In-process transitions are specified in ../docs/coordinator-transitions.md. All transport and schema limits apply together.

The separate M2 pilot wire contract is `v1/enrollment-openapi.json`. Its bounds, exact JSON members, DPoP raw-body extension, durable idempotency and pending/error states are normative for the five implemented identity endpoints; the wider M2 protocol remains planned.

`overlay-namespace-vectors.json` binds the server/Android isolated identity hash
and canonical management origin. All inputs are public synthetic metadata; no
setup key, SDK private key or live provider identifier is included. The vectors
do not grant enrollment or implement managed NetBird activation.
