# Current CONFIG admission metadata

This source adds one independently callable restricted metadata read. It does
not install LocalTrialConfigAuthority, sign a trial, select trial durations,
deliver a candidate or enable a runtime route. Original proof verification and
an independently verified current Enrollment signed baseline remain required.

The explicit existing owner admission upgrade installs
`managed_local_trial_admission_metadata(text,bigint,bigint)`. Only
`syn443_identity_publisher` receives EXECUTE. CONTROL, identity API, source
worker and PUBLIC receive no call or raw table privileges. The existing sealed
proof function and its signature are unchanged. No ciphertext is returned by
the metadata function, and the Go reader needs no encryption key.

The closed33-column projection contains opaque admission/actor/request/body and
intent commitments; witness/trial and preview references; exact first receipt
and lineage commitments; original incarnation and admitted/requested/accepted/
principal times; current cutoff; owner/device/key/grant and session generation;
baseline revision/envelope/content/activation generation; original external
epoch, signed policy epoch/floor, current account/device floors and baseline
not-before/offline bounds. It omits raw subject/session identifiers, tokens,
DPoP proof, original receipt bytes, preview/configuration bodies and keys.

The private fence keeps the existing account -> device -> session -> exact
device ACL/incarnation -> epoch/floors -> acknowledged activation -> witness ->
preview -> admission lock order. The reader then locks the separate proof row
without copying its ciphertext and rechecks the advancing cutoff. Original
witness/admission/lineage audits remain mandatory. Missing historical lineage,
missing/purged proof, changed ACL incarnation, holder/session/activation/floors
or epoch fail closed. Reads create no audit and change no first record.

The Go transaction helper requires the caller's one trusted after-BEGIN anchor
and current independent epoch. SQL includes nonnegative transaction elapsed
time, including dispatch and row waits. The standalone helper uses a five-second
context, commits its read transaction, then rechecks the independent epoch,
context and original cutoff. These are snapshots: consumers must compare every
binding to the independently reopened first receipt and Enrollment signed
baseline, then use the same exact metadata fence in their authorization
transaction. Network verification must run outside these SQL locks; it must
never acquire incompatible locks through a second connection.

The existing admission Actions gate adds two ordinary and six real PostgreSQL
roots. They cover exact first proof/acknowledged baseline including generation0,
unchanged fresh-proof retry, independent authority drift, historical/proofless
denial, transaction dispatch/final-proof-lock expiry, postcommit epoch/cancel,
exact repeatable publisher-only installation and raw read denial. Original
custody, compaction and CONFIG gates remain mandatory. Local source review is
not hosted PostgreSQL or deployed acceptance.
