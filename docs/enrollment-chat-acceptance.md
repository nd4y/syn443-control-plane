# Evidence for registration and chat

These results cover the listed requirements. A full release also needs physical handovers, device key loss, media processing and two-device conversation tests. The pinned runs use disposable accounts and synthetic files.

- [Control Plane main run 50543166099](https://github.com/nd4y/syn443-control-plane/actions/runs/50543166099) at `3c937e2ee496`
- [Android main run 50508301497](https://github.com/nd4y/syn443-android/actions/runs/50508301497) at `7a08f54eb844` on API 29, 35 and 37

The report names below identify the checks in the archived runs. Match each Go test to both its run and pass records in the same package. For XML reports require one passing entry per test on every indicated target.

## AUTH-02

The issuer and subject identify the account. The server generates device identifiers independently of hardware IDs. The device session has a bounded lifetime and requires the enrolled proof key. An approved invitation can establish that session, but cannot create an administrator session. Tests include a competing key, an expired invitation, a revoked device and an unavailable identity provider after approval.

`exit-country-core-tests.jsonl` in `internal/identity`

- `TestProofBinding`
- `TestOIDCBindings`
- `TestSignedAdministrativeAssuranceAndScope`

`exit-country-core-tests.jsonl` in `internal/chatweb`

- `TestConsoleUsesSeparateCookieAudienceAndOnlyClosedControlActions`

`session-boundary-postgres-tests.jsonl` in `internal/enrollment`

- `TestEnrollmentSessionAndPublication`
- `TestRefreshRotationReuseAndRevoke`
- `TestWebOnlyChatAdminCreateReplayWithdrawAndDeviceDenial`

`exit-country-postgres-tests.jsonl` in `internal/invitation`

- `TestSQLInvitationReservesOneKeyAndNeedsSeparateApprovalBeforeSessions`
- `TestSQLCompletionCancellationAndReservationDenyUnrelatedKeys`

`exit-country-postgres-tests.jsonl` in `internal/deviceprovisioning`

- `TestSQLInvitationToPublisherToNormalSessionAndCancellation`
- `TestSQLApprovedInvitationRetrievesBoundPolicyWhileIdPResponds503`

## AUTH-03

A resource and its external user ID form a single lookup key. Tests hold the external ID constant across two resources and reject reassignment to a different owner. Simultaneous registrations respect the configured device limit. This covers the binding model and one active panel. Multiple live panels are outside the first release.

`adaptive-catalog-postgres-tests.jsonl` in `internal/catalog`

- `TestSQLResourceBindingBelongsToItsSourceOwner`
- `TestSQLSameExternalIDKeepsResourceBindingsCredentialsAndStateSeparate`

`exit-country-core-tests.jsonl` in `internal/remnawave`

- `TestSubscriptionCannotCrossIdentityOrSilentlyEmpty`

`session-boundary-postgres-tests.jsonl` in `internal/enrollment`

- `TestConcurrentDeviceLimitAndReplay`
- `TestOwnerOnlyBoundedConfigAndKeys`

`results.xml`

- `source editor binds selection and retry to the owner and external pair`
- `source editor forgets a late selection when the listed owner changes`

## CHAT-02

Two authorized device keys for one account share a conversation. A second owner cannot enumerate its messages or download files. Web tests clear history and staged files on a recipient change and remove the conversation when the grant is withdrawn. The role and selected recipient are explicit in both clients.

`session-boundary-postgres-tests.jsonl` in `internal/enrollment`

- `TestChatMessageIdempotencyPersistenceAndRead`
- `TestChatOwnershipAndLiveAdminRevocation`
- `TestChatTwentyFiveMiBResumeCommitAndPrivateDownload`
- `TestChatUploadLimitsExpiryQuotaAndMediaSignature`
- `TestChatAdminAuthorityCannotCrossIssuersWithTheSameSubject`

`session-boundary-postgres-tests.jsonl` in `internal/supportchat`

- `TestRandomIDsAndHashes`

`results.xml`

- `switching conversations clears the previous history and file on console`
- `switching conversations clears the previous history and file on standalone`
- `role withdrawal clears the visible thread without deleting server history`

## CHAT-04

PostgreSQL stores conversation membership, messages, read positions and numbered binary upload parts with digests. Restore tests compare the recovered history and file and resume a partially uploaded 25 MiB object in the restored database. The Android SQL outbox retains encrypted content, fences account changes and rolls back partial writes on capacity failure.

`session-boundary-postgres-tests.jsonl` in `internal/enrollment`

- `TestChatMessageIdempotencyPersistenceAndRead`
- `TestChatOwnershipAndLiveAdminRevocation`
- `TestSQLBackupRestorePreservesPolicyAndChatAttachment`
- `TestSQLRestoreResumesFullSizeChatAttachment`

`tests.xml`

- `io.syn443.android.ChatStorageTest.chatSqlOutboxPersistsCiphertextAndFencesAccountGeneration`
- `io.syn443.android.ChatStorageTest.chatSqlChunksPreserveTwentyFiveMiBAndRejectOversize`
- `io.syn443.android.AttachmentStorageFailureTest.boundedOutboxFullRollsBackPartialFileAndAllowsRetry`

## CHAT-05

The server checks a maximum of four attachments, 4,096 Unicode code points, 16,384 text bytes and 26,214,400 bytes per completed file. It recomputes each assembled digest and checks part order, byte lengths and detected media types. Browser and Android fixtures check exact-size and oversized files and the visible size label.

`session-boundary-postgres-tests.jsonl` in `internal/supportchat`

- `TestSendBoundsAndUnicode`
- `TestUploadBoundariesAndSafeNames`
- `TestMediaSniffDoesNotTrustDeclaredType`

`session-boundary-postgres-tests.jsonl` in `internal/enrollment`

- `TestChatTwentyFiveMiBResumeCommitAndPrivateDownload`
- `TestChatUploadLimitsExpiryQuotaAndMediaSignature`
- `TestChatValidatesPlainTextAcrossAllUploadParts`
- `TestChatResumeAfterUnlinkedUploadExpires`
- `TestChatPruneBatchLimitExpiryBoundaryAndRetry`
- `TestSQLRestoreResumesFullSizeChatAttachment`

`tests.xml`

- `io.syn443.android.ChatStorageTest.chatSqlChunksPreserveTwentyFiveMiBAndRejectOversize`
- `io.syn443.android.ChatAttachmentNoticeTest.composerExplainsVideoTimeoutAndClearsItForRetry`
- `io.syn443.android.ChatAttachmentNoticeTest.composerExplainsLocalStorageFailureAndClearsItForRetry`

`results.xml`

- `25 MiB upload and authenticated verified download`
- `oversize file is rejected locally and session expiry erases contents`
- `PatternFly console chat transfers and verifies a full 25 MiB file`
- `console chat has a narrow empty state and rejects oversize attachments locally`

## AC93

The PostgreSQL fixture accepts exactly 25 MiB and rejects another byte. Replaying an identical part is idempotent. Changed content, invalid order, MIME substitution, exhausted quota and uncommitted downloads fail. Cleanup is batched and repeatable. A separate restore test verifies that an interrupted full-size transfer resumes with the original bytes.

`session-boundary-postgres-tests.jsonl` in `internal/enrollment`

- `TestChatTwentyFiveMiBResumeCommitAndPrivateDownload`
- `TestChatUploadLimitsExpiryQuotaAndMediaSignature`
- `TestChatValidatesPlainTextAcrossAllUploadParts`
- `TestChatResumeAfterUnlinkedUploadExpires`
- `TestChatPruneBatchLimitExpiryBoundaryAndRetry`
- `TestSQLRestoreResumesFullSizeChatAttachment`

## AC92

Two device sessions from one owner send requests while an explicit account
lock prevents either transaction from finishing first. The test observes
both waiters in PostgreSQL. It checks exact retries, a changed payload
with the same message ID and the order of two independent submissions.

The API is rebuilt on a restored database. Both sessions replay requests
without relying on the original responses. Message receipts and history
match the committed order and the next send receives sequence 5.
This is a server protocol test. The interactive conversation is covered
separately by AC91.

- [PR run 50548357688](https://github.com/nd4y/syn443-control-plane/actions/runs/50548357688)
- [Main run 50550145027](https://github.com/nd4y/syn443-control-plane/actions/runs/50550145027) at `fd07e0c784cf`
- `session-boundary-postgres-tests.jsonl` in `internal/enrollment`
- `TestChatTwoDevicesConcurrentReplayConflictAndSQLRestore`
