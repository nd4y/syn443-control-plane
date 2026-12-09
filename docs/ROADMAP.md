# Implementation roadmap

The [implementation snapshot](implementation-status.md#current-accepted-checkpoint)
links the current observability source evidence and its remaining acceptance.
The [2026-11-17 checkpoint](non-lte-acceptance-20261117.md) records the prior
scoped USB/Wi-Fi run and deployed session refresh fix.
Earlier milestone counts below remain dated foundation evidence.
The normative specification remains0.9; all292 requirements and98 scenarios are retained.

## MVP acceptance

The MVP is the first usable pilot. Accept it against one identified Android APK
and Control Plane release:

- A new user signs in through Keycloak, receives only their own signed
  configuration, and can connect with one tap.
- An administrator can assign a configuration, publish it and confirm which
  revision the target device has applied. A rejected candidate leaves the last
  permitted working revision in use.
- The pilot phone demonstrates end-to-end connectivity and VPN recovery across
  Wi-Fi and LTE, with direct NetBird as the primary overlay, relay as a fallback,
  and the assigned VLESS route for restricted LTE.
- The app can export a diagnostic bundle with private data removed. The tested
  APK comes from GitHub Actions and has a verified update and rollback path.

### Administration from the administrator's phone

- The administrator opens **Administration** from SYN443 and uses the responsive
  panel on the same phone. The adaptive panel may open in a Custom Tab or the
  system browser on the trusted HTTPS origin. Sign-in uses Keycloak and respects
  the server-issued administrative scope.
- The administrator searches for a permitted user or device, opens its
  configuration, sees the assigned policy and the desired and active revisions,
  changes the assignment, reviews the target and publishes. The phone shows
  whether the device has applied the revision, is still pending or failed.
- The administrator can restore prior permitted settings by publishing a new
  revision. The app hides administrative entry points from ordinary users, and
  the server denies direct URL and API access without the required role and
  device scope. A role revoked before publication prevents the write.
- Acceptance requires a physical administrator phone and a separate enrolled
  test device. Demonstrate the change, its application and rollback, then confirm
  that the administrator phone's own VPN and configuration stayed unchanged.

This covers the initial mobile administration scenario in MOB-01 to MOB-07
and AC29 of the [technical specification](spec/TECHNICAL_SPEC_RU.md).
The full native administrative screens, mobile configuration editor and other
1.0 requirements remain part of the specification.

## M0 - contracts and executable reference core (foundation implemented)
Bounded shared Go/Kotlin inputs/results, deterministic reference ranking, context
generations and Stop/cancellation precedence are implemented. This is a foundation,
not complete path discovery or a production service. See the historical M0 note.

## M1 - physical Android vertical gate (partial)
Real isolated native/TUN ownership, direct/two-hop/NetBird forwarding, durable
intent, bounded recovery, route evidence and reproducible OS scenarios are implemented.
Historical foundation snapshot:159 JVM methods,138 Android outcomes per API29/35/37 and57
physical UI/storage cases plus actual USB Xperia Wi-Fi/route/controller/OS checks.
Physical LTE/restricted LTE, natural Doze, unplugged battery and endurance remain
open. Resource snapshots and emulator passes do not close these gates.
The complete REC-01..06 / AC82..90 scope is retained; no remote policy can disable
local Stop, hard limits, ownership fences or authorization checks.

## M2 - identity and provisioning (pilot implemented, milestone open)
OIDC/PKCE/DPoP, Keystore identity, SQL device sessions, separate API/publisher,
signed assignments, cache/lease/refresh/revoke and transactional rollback have
pilot code and tests. Manual invitations use independent approval and the
normal device session. The control plane can build a static HTTPS landing page
and sign an installation profile offline. The managed overlay broker and the
signed activation report have scoped SQL acceptance. Full physical enrollment,
public-domain association, root rotation and live managed overlay acceptance
remain open.

## M3 - engines, sources and administration (partial foundation)
Embedded engine adapters exist. The scoped [Remnawave reader](remnawave-resource.md)
now has a [persistent catalog/API and independent source worker](control-catalog.md),
multi-format normalization, recipient CAS and quarantine review. A bounded
[layer/rebase component](layered-configuration.md) preserves field ownership.
The publisher compiles approved network layers, binds the signed issuance to
the desired revision and displays the device report separately. Source jobs
have bounded expiry processing and staggered retries. Device fetch, full
settings coverage, complete protocol/chain acceptance, native editing and full
administration remain open. Multiple Remnawave/x-ui/3x-ui remain extension contracts.

## M4 - autonomous routing and support (partial)
Reference ranking and bounded per-target checks exist. Basic SQL user/admin chat,
Android/web UI and device media compression have scoped acceptance. Full contextual
quarantine/graph exploration for four network modes, cohort rollout, central
telemetry/incident analysis and operational retention controls remain open.
Automatic restricted-cellular detection also remains open. The [network mode
design](managed-adaptive-runtime.md#automatic-cellular-mode-detection) specifies which
evidence may affect route selection and how the rollout preserves enrolled clients.

## M5 - version1.0 acceptance (open)
Complete security, update/migration/restore, real network, battery and endurance
evidence plus production operations are required. Continuing independently testable
M2/M3 work does not waive the remaining M1 or release gates. Production deployment
and enrolling real users are separate operations. Every implementation PR updates
the register with concrete scope and evidence; no percentage is inferred from CI.
