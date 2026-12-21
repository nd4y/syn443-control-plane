# Policy and route acceptance

The [Android PR run](https://github.com/nd4y/syn443-android/actions/runs/50752532241)
tested `c65ab434`. The [merge](https://github.com/nd4y/syn443-android/pull/455)
kept the same source tree in `e429e6c4`. The [Control Plane run](https://github.com/nd4y/syn443-control-plane/actions/runs/50758583176)
tested the protected merge `d87bdc12` of [PR 424](https://github.com/nd4y/syn443-control-plane/pull/424).

The Android reports contain 797 JVM tests and the same 1,088 distinct tests
on each emulator. Each selected test ran once in its accepted report. No
failures, errors or skips appeared in those reports. API 29 required a new
job after the enrollment screen failed to open. The first API 35 and 37
results stand. On the server, the full enrollment package reached its
120-second limit on the first attempt. Only that job ran again. The job
limits and required assertions stayed in force.

| Evidence | Accepted result |
| --- | --- |
| [API 29](https://github.com/nd4y/syn443-android/actions/runs/50752532241/job/156678085099) | Second attempt |
| [API 35](https://github.com/nd4y/syn443-android/actions/runs/50752532241/job/156635033685) | First attempt |
| [API 37](https://github.com/nd4y/syn443-android/actions/runs/50752532241/job/156635033585) | First attempt |
| [JVM and APK](https://github.com/nd4y/syn443-android/actions/runs/50752532241/job/156621028106) | Both ABIs and six APK inventory checks |
| [Native](https://github.com/nd4y/syn443-android/actions/runs/50752532241/job/156613309981) | 87 transport cases in ordinary and race runs |
| [Session rotation](https://github.com/nd4y/syn443-control-plane/actions/runs/50758583176/job/156643088534) | All seven PostgreSQL boundary cases |

## AC06

The enrolled fixture sent a bad signature, a foreign recipient, an old
revision, an unsupported capability and a foreign nested recipient through
the authenticated policy endpoint. After each refusal an app with its own
UID received a fresh reply over the retained tunnel. The proxy recorded
the matching write. The device, engine and active revision stayed the same.
A subsequent valid change committed. See
[the delivery scenario](https://github.com/nd4y/syn443-android/blob/e429e6c4c920441100b5943bd3b3471db7194da1/tools/run_enrolled_vpn.py)
and the `enrolledRejectedUpdatesRetainAuthorizedTunnel` result.

## AC42

The server rejected reserved provider operations before contacting
upstream services. It distinguished unsupported chains from malformed
input. The Android tests checked terminal errors, display of planned
providers and engine rejection with and without managed metadata.
Inventory checks covered native modules and packaged libraries. Real
x-ui, 3x-ui, Tailscale and ZeroTier integrations remain outside this scope.
See [provider tests](https://github.com/nd4y/syn443-control-plane/blob/d87bdc126c90fb7e6e06fb2593c82a3fe2d792e7/internal/chatweb/control_test.go)
and [transport tests](https://github.com/nd4y/syn443-android/blob/e429e6c4c920441100b5943bd3b3471db7194da1/app/src/androidTest/kotlin/io/syn443/android/TransportPathsTest.kt).

## AC51

The [policy tests](https://github.com/nd4y/syn443-android/blob/e429e6c4c920441100b5943bd3b3471db7194da1/core/policy/src/test/kotlin/io/syn443/policy/PolicyTest.kt)
rejected a loop, a forbidden action, an executable module, a forged nested
signature and incompatible capabilities. The server checked the independent
signature and exact scope. On each emulator the enrolled failover scenario
reported four of four rejected program updates while traffic continued over
the working reserve. This covers the supported declarative format.

## AC57

The editor saved ordered checks with different targets. The server
compiler preserved the assignments for each outbound. The [server fixture](https://github.com/nd4y/syn443-control-plane/blob/d87bdc126c90fb7e6e06fb2593c82a3fe2d792e7/tools/testdata/route-check-delivery.json)
and [Android fixture](https://github.com/nd4y/syn443-android/blob/e429e6c4c920441100b5943bd3b3471db7194da1/tools/testdata/route-check-delivery.json)
were byte-identical. The emulator tests applied the checks over ADB,
observed the TCP and SSH targets, refreshed a single selected outbound,
and recovered after a required check failed. Both native runs verified
the shared target vectors. Advanced branching belongs to AC58.

## Remaining checks

The hosted NetBird scenario saw the same peers return to direct transport
after relay delivery. Its shortened monitor interval does not measure real
network recovery. Physical handover, real provider lifecycle, separate
identity service outages and key loss on an independently enrolled handset
remain outside these four results.
