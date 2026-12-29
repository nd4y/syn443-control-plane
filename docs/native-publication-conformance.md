# Native MFA and scoped publication conformance

Status: source prepared; hosted execution pending. MOB-04 and SEC-10 remain
partial. This joins previously separate real Keycloak assurance and SQL/HTTP
publication tests without changing production constructors, endpoints or roles.

The existing `keycloak` Actions job starts a second, separate fixture through
`tools/test_keycloak.sh --native-publication`. It uses the existing pinned
Keycloak and PostgreSQL containers, random short-lived credentials, loopback
ports and cleanup. The optional mode fails before starting a container outside
Actions. The default web/personal-issuance invocation and its evidence checker
are unchanged. Only this test is selected with `keycloak,nativepublication`;
it cannot share role/schema state with the earlier test invocation.

## Exact trace

`integration/keycloak/native_publication_test.go` contains the single required
root `TestNativeKeycloakMFAScopedPublicationLostReplyReconcilesOnce`, with these
five required cases.

- `password_only_native_token_cannot_queue_or_publish`
- `committed_publication_reply_is_lost_on_actual_tls_socket`
- `explicit_lookup_returns_original_published_head_without_republication`
- `native_refresh_rotates_same_dpop_key_and_reads_scoped_inventory`
- `changed_original_and_revoked_scope_cannot_reconcile`

The fixture first enrolls one synthetic device through the existing real OIDC
enrollment helper and independent identity publisher. The admin client is the
fixed public `syn443-control-mobile`, with `syn443://admin/oauth/callback`,
`openid syn443.control`, `syn443-control-api`, PKCE S256, state/nonce, DPoP key
binding and `max_age=300`. Real username/password and OTP authenticators emit
`urn:syn443:loa:2`, AMR and auth_time; no admin JWT or MFA claim is signed or
injected by the test. The production identity provider verifies the token.
The password-only token has the same scope/key boundary and must be denied
without a configuration queue row.

The API and publisher use `assuranceAcr` set to `2` and an explicit
`mobileAssuranceAcr` set to `urn:syn443:loa:2`. The verified mobile identity
must satisfy the client-specific policy. The same signed claims must fail
a direct check for the web ACR. Separate TLS issuer tests cover the reverse
direction, unknown clients, key rotation and the expiry of a fresh proof.

Public production `catalog.NewAPI` and `ConfigurationControl` constructors serve
real HTTPS requests. The fixture retains exact actor/device ACLs and grants only
layer read/create on its one synthetic base template to the same actor. That
template supplies schemaVersion; the device layer supplies the unchanged
source-free Direct graph, network and activation plan. A saved draft and preview
use both layers. The fixture first proves the previous template-free shape is
rejected and the complete shape is admissible through EffectiveNetworkPlanHash.
A separate restricted
publisher connection creates the actual signed preview and desired publication;
the HTTP API has no signing key. Only the fixture owner connection seeds grants
and checks SQL witnesses. There are no wildcard target grants or provider calls.

For the one publish request, a transport wrapper withholds the response until
the independent publisher commits, then closes the actual TLS connection before
headers. It does not change request bytes, manufacture a receipt, or replace the
production API/publisher. A fresh real MFA login with the same actor/proof key
submits explicit LOOKUP twice using the exact retained original body. Both
receipts must bind the original actor, request ID, SHA-256 and published job.
SQL must contain one revision-one head, one published request and one publish
ledger operation. Device owner/key, enrollment request, issued publication and
revision remain byte-identical. Changed original bytes and removed current ACLs
must not recover a receipt. No resend or automatic second publication occurs.

The last successful login also provides the refresh credential. The client
uses its original DPoP key at the token endpoint. The fixture checks rotation
of both token values, the signed issuer, subject, authorized party, audience,
scope, confirmation key and token lifetimes. Refresh cannot advance the
authentication time. A new proof then reads the one authorized device over
HTTPS and verifies its enrollment revision and desired configuration. The
disposable HTTP identity endpoint may omit Date. In that case the fixture
uses the shared runner clock. The Android HTTPS client still requires Date.

The pinned issuer includes the exact Keycloak binding marker
`kc-jkt-type: DPoP` next to `cnf.jkt`. Both exchanges must prove that form.
The mobile provider also accepts a legacy signed confirmation containing
only `jkt`. Unknown markers, additional confirmation methods and aliases
are rejected. Neither form changes the required per-request proof.

## Evidence boundary

`tools/check_native_publication_evidence.py` consumes the actual Go JSON stream
directly, requires the one package lifetime and all six exact run/pass pairs,
and rejects failures, skips, missing/renamed/repeated/out-of-order outcomes or
foreign-package substitutions. Its eleven deterministic unit tests run in the
documents job. The only new artifact is
`native-publication-keycloak-outcome/acceptance.json`, containing schemaVersion,
public package and passed names. Privacy and secret scans run before upload.
No raw Go output, database, callback, token, signed document, identity, proof key,
OTP seed or realm credential is retained. Existing resource/time limits remain.

On failure, the checker reports only a known public root, bounded public source
location, and an optional exact finite HTTP checkpoint. The six fixture stages
and ten status categories are closed vocabularies; unknown, trailing, multiline,
foreign-package or inactive-test markers are ignored. Response bodies and ordinary
Go/Keycloak output remain discarded. Markers never substitute for successful
outcomes or produce an acceptance artifact on failure.

Run 46679991397 at cede3f4 reached the draft save, then failed its expected HTTP
200 check at native_publication_test.go:192. The prior output retained only this
source location, so the rejection status and cause were not established. The
checkpoint change is diagnostic only; actual MFA/publication/reconciliation still
requires an exact hosted successful trace.

Run 46686123750 at 8c53fcf established draft_save/http_403. Source tracing found
the fixture supplied only a device layer, while configuration.Merge requires
exactly one template layer. That rejection reaches HTTP 403 through
validateProposalShape and effectiveProposalHash. The fixture correction adds
the required base template and its two exact layer grants; production validation,
MFA, roles and the original five required outcomes were preserved in that fix.
This explains a deterministic rejection in the original input. The corrected
full trace still requires a new hosted run; no successful publication is inferred.

This is an in-process fixture of public production Go constructors, not the
packaged `control-api`/publisher executable pair. The disposable IdP itself uses
the existing loopback-only HTTP fixture exception; the Control API uses TLS.
It does not execute Android AdminIdentity, Custom Tabs, the coordinator, Android
Keystore, process death recovery, physical networking or live configured MFA.
The prior signed wire fixtures remain complementary codec evidence. A real
Android coordinator to this server chain is the next independent acceptance
boundary; this source gate alone does not establish it.
