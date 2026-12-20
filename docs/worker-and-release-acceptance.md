# Engine compatibility and worker recovery

## AC39

[Android run 50508301497](https://github.com/nd4y/syn443-android/actions/runs/50508301497)
at `7a08f54eb844` and
[Control Plane run 50543166099](https://github.com/nd4y/syn443-control-plane/actions/runs/50543166099)
at `3c937e2ee496` cover the following boundaries.

- The Android JVM reports for `ReleaseAdmissionTest` reject a signed release
  requiring a different tunnel API and check ABI, migration and policy compatibility.
  `PolicyTest` rejects unknown signed capabilities.
- `BootstrapTrustTest` rejects direct invitations and HTTPS links that try to
  supply executable content or an engine location. `AuthProtocolTest` rejects
  unknown modules during enrollment. The rejection precedes runtime loading.
- Both `VerifiedUpdateTest` cases passed on APIs 29, 35 and 37. They check
  package compatibility and prevent installation without an accepted offer.
- The server suite checks the closed release manifest and invitation parser.
  `TestSQLUnsupportedCapabilitiesAndQuotaFailWithoutPartialDevice` verifies
  that an incompatible claim cannot leave a partial device.

Replacing a packaged engine and upgrading a physical handset belong to AC38.

## AC64

The [catalog and service reports](https://github.com/nd4y/syn443-control-plane/actions/runs/50543166099)
for `3c937e2ee496` contain eight successful cases in `internal/catalog`.
The PostgreSQL fixture runs in a disposable environment.

- Eight concurrent schedulers create one due job. Eight claimants produce one
  lease owner. A stalled HTTPS subscription leaves a second worker able to
  process a healthy source. Cancellation returns the original job for retry.
- The ninth simultaneous claim is held back. Expired work reaches the
  dead-letter state. A stale worker cannot publish a result or erase a
  newer claim. A retry keeps the encrypted input and respects its due time.
- The source refresh interval includes jitter. The HTTP admission test
  rejects the 121st request in its window.

This scenario concerns the catalog queue. It does not measure production
throughput or the availability of an external subscription provider.

## AC63

[PR run 50559823102](https://github.com/nd4y/syn443-control-plane/actions/runs/50559823102)
at `b1a4907fbb1a` and
[main run 50561721668](https://github.com/nd4y/syn443-control-plane/actions/runs/50561721668)
at `98ad7739e5eb` cover two failure boundaries.

1. The PostgreSQL catalog test stops a separate worker process while the
   outbox insert waits for a lock held by the test. The test confirms process
   exit, disappearance of its database session and rollback of the attempted
   snapshot, head and event before releasing the lock. The original lease
   remains exclusive for the first 59 seconds. At 60 seconds another worker
   recovers the same input and job ID. Exactly one snapshot and corresponding
   event survive. A late result cannot replace them. The suite also tests
   cancellation and database connection loss independently.
2. The enrollment broker simulates a lost provider response and an exit
   after recording dispatch. It reconciles the original operation before any
   further action. Missing or ambiguous responses provide no authority for
   another create request. A simulated provider keeps these tests independent
   of live enrollment credentials.

The CI job requires the named parent and subtest results in both packages.
The provider tests check recovery logic. Live peer enrollment is separate.
