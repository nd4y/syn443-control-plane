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

The CONFIG worker must reopen and verify the first stored OIDC/DPoP/MFA
receipt and revalidate its exact scope under locks before signing. It must
use the earliest of the persisted admission deadline and current original
authority. A separate owner migration and worker step will record the first
approval and remove the original ciphertext in the same transaction. A
bounded cleanup step must remove expired proof rows. POLICY issuance,
delivery, device response and post-commit live epoch readback use separately
guarded runtime paths.
