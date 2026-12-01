# Restricted reconnect request admission

`SQLReconnectAdmission` persists an authenticated
`support.reconnect.suggest` action in the Control API's current transaction.
The action must have passed the existing OIDC session, exact-body DPoP and
fresh MFA checks. It supplies the original AEAD receipt sealed for
`support-reconnect/admission/v1/<commandId>`. The repository verifies the
envelope action, request ID, request hash, recipient, TTL and acceptance time
again before the restricted SQL call. The receipt and the exact bounded
request retain their original byte representation. A separate proof row keeps
the ciphertext. The admission row keeps its immutable digest and original
deadline after authorized proof consumption or expiry cleanup.

PostgreSQL validates the active approved device and enabled account, the
exact reconnect ACL and grant incarnation, and the shared device binding and
revocation floor. It compares its epoch to the independently trusted head.
The lock order is account, device, ACL, epoch, device advisory lock, command
advisory lock and exact command row. A new ID can fill one current slot per
device. Same-ID retries preserve the first command and sealed proof. The
caller performs the mandatory audit and rechecks original authority in the
same transaction before commit. The original approval window is at most
180 seconds and must have at least 60 seconds remaining on first admission.

The owner migration creates the private admission and proof tables. It enables
two function calls for `syn443_control_api` and one candidate selection
function for `syn443_identity_publisher`. These functions check the exact
non-inheriting session role and database owner context. The publisher
selection returns up to four encrypted candidates tied to current authority
and the original deadline. Runtime roles receive no direct command, admission,
ciphertext or binding access. The Control repository returns schema version,
target, command ID, state, and original request and expiry times.

The opt-in `NewSupportReconnectOperator` adapter supplies the equivalent
`ReconnectOperatorScope` as `ReconnectAdmissionScope` and converts the
closed metadata to its response projection with action
`runtime.reconnect.suggest.v1`. The operator seals the proof in the same
purpose domain and invokes `RevalidateOriginal` after its audit. Its
READ COMMITTED transaction remains open throughout. The normal Control API
action runs through this adapter in the disposable PostgreSQL fixture.

The CONFIG step reopens and independently verifies the first stored
OIDC/DPoP/MFA receipt before taking SQL locks. It then validates original
authority and epoch, takes the command advisory lock, and locks the exact
command and proof. It signs with the earliest current authority, original
admission deadline and command expiry. One restricted transaction stores the
first approval, consumes the proof and writes the CONFIG audit. If auditing
or final head and deadline validation fails, the transaction rolls back.

The separate CONFIG schema gives `syn443_identity_publisher` only the
fence, record and bounded expired-proof cleanup functions.

The optional POLICY schema provides only candidate and finish functions to
the existing `syn443_identity_publisher` role. The issuer inspects a bounded
queue and revalidates current account, device key, grant incarnation, epoch
and revocation floor under the command lock. It verifies the first CONFIG
approval, signs with a distinct key and atomically writes the first permit
and audit. Exact retry preserves the original signature, approval and
expiry. A late external epoch change leaves the commit outcome unconfirmed.

The existing owner commands `configuration-migrate` and
`configuration-roles` install the reconnect storage, admission, CONFIG,
POLICY and restricted device functions in order. Reapplication preserves the
first issued permit and revokes stale direct table and column grants.

The Control API and both workers enable reconnect only when their deployment
supplies `SYN443_SUPPORT_RECONNECT_EPOCH_FILE`. They use the same owner-managed
external epoch. Each process checks file format, permissions, its restricted
role and the required installed functions. Control rechecks the external
epoch after committing before returning the closed command metadata.
CONFIG uses its existing private signing key and OIDC verifier. The
enrollment worker requires `SYN443_CONFIGURATION_QUEUE_MODE=external`,
reads CONFIG public roots and uses its distinct POLICY key. Bounded serial
steps run after existing work with their own database-backed time.

Enrollment API opts in through the same epoch file. It checks the restricted
identity role, required functions and absence of access to private helpers
and raw reconnect tables. Device delivery then independently rechecks the
permit, current identity and epoch. The browser action also requires its own
explicit Control BFF setting.
