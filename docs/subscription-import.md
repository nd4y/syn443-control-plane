# Untrusted subscription normalization

The catalog worker uses this component to normalize server subscriptions and
manual imports. The operator can inspect a job and its source history in the
control console. A rejected import cannot replace a previously approved snapshot.

The server fetch component validates HTTPS and every resolved address on each new
connection. Before TLS, the connected TCP peer must match the selected IP
and port, including when DNS returned multiple approved answers. A mismatch
closes the connection immediately. An ordinary connection failure can still
try the next approved address within the same deadline. It rejects proxy environment settings, metadata/special addresses,
ungranted private destinations, cross-origin credentials and unapproved redirects.
Owner-configured literal-loopback fixtures are separate from production grants.
The complete fetch/redirect/read has a 30-second bound and 10 MiB compressed and
decompressed limits. The exact boundary is allowed in each representation. ETag/Last-Modified apply to the exact original URL;
redirected sources use a full fetch rather than rebinding another URL's validators.
Provider quota/expiry metadata is bounded and distinguishes unknown from zero.
Explicit gone/expired access differs from retryable errors and empty candidates.
A worker must read the source before taking a lease. Each poll skips at
most eight unreadable jobs and resumes from an in-memory position. A worker
restart resets this position. Job deadlines remain absolute.

## Accepted subset

| Format | Profiles | Preserved transport/security fields |
| --- | --- | --- |
| URI and standard/raw base64 URI lines | HTTP/HTTPS CONNECT, SOCKS4/4a/5, VLESS, SSH | credentials, VLESS UUID/flow/encryption/packet encoding, TLS SNI/ALPN/uTLS/Reality, WS path/Host, gRPC service, XHTTP host/path/mode and XMux |
| sing-box JSON `outbounds` | HTTP, SOCKS, VLESS, SSH | explicit bounded outbound allowlist; inline SSH key/passphrase/host keys, TLS inline trust certificates and versions |
| Xray JSON `outbounds` | HTTP, SOCKS, VLESS | one server, one VLESS user (HTTP and SOCKS allow anonymous access), explicit TLS/Reality and WS/gRPC/XHTTP mappings including XMux |
| Mihomo YAML `proxies` | HTTP, SOCKS5, VLESS, SSH | explicit field mapping including TLS/Reality and WS/gRPC/XHTTP with XMux |

URI and base64 inputs require UTF-8 after percent decoding, including
credentials, tags and query values. A Mihomo port must be an integer from
1 to 65535 before conversion. Fractional values are never rounded.

Xray VLESS users support `id`, `encryption` and `flow`. HTTP and SOCKS users
support `user` and `pass`. The runtime has no equivalent of Xray per-user
`level` or `email`. These fields reject the import even when empty or zero.
The operator must review the source before retrying. No partial list is saved.

XHTTP connection reuse is imported from sing-box `transport.xmux`, Xray
`xhttpSettings.xmux` or `xhttpSettings.extra.xmux`, VLESS share-link
`extra.xmux`, and Mihomo `xhttp-opts.reuse-settings`. The normalized
`transport.xmux` uses native snake-case keys. Each of the five range fields
accepts nonnegative 32-bit integers and inclusive ranges. The canonical
profile represents each range as an integer or an object with `from` and `to`.
`h_keep_alive_period` is a signed 32-bit integer in seconds. Negative values
disable keepalive. Positive concurrency and connection ceilings are mutually
exclusive. Xray `extra` can also carry XHTTP headers. The importer rejects
conflicting placements of XMux and headers.

Unsupported protocols, unknown outbound/transport/security parameters, external
key/certificate paths, arbitrary dialer options, outbound mux and other XHTTP extension/download
settings fail explicitly. No partially imported source is returned. Insecure TLS
is rejected. SSH requires an explicit host key and password or inline private key.
The complete protocol/transport matrix still needs separate native acceptance.

## SUB-06 - profile-only import

After bounded document validation, the importer reads only `outbounds` in
sing-box and Xray or `proxies` in Mihomo. It ignores root listeners, DNS,
routes, scripts, file references, controllers, remote rule sets and groups.
It does not run scripts, fetch linked resources, open files or start listeners.
Recognized direct/block/DNS/control-group pseudo-profiles are excluded. An
import with no supported real profiles fails. Provider labels do not grant
permissions. Subscription import has no route-import mode. Any route change
requires a separate authorized and validated administrative action.

Inside a supported profile the field allowlist applies. A forbidden control
or reference rejects the entire source, including any earlier valid profiles.
SSH `private_key` and TLS `certificate` accept inline material only. Explicit
references such as `file:` URLs, drive paths and `../` paths are rejected even
inside a list. Ambiguous base64 lines beginning with `/` remain opaque data.
The importer never resolves these strings against the filesystem.

`TestUntrustedFullConfigImportsProfilesOnly` compares the complete normalized
profile and its source-scoped ID with a clean import in all three formats.
It also checks for HTTP requests, creation of a referenced file and input
mutation. `TestProfileControlsRejectTheWholeSubscription` and
`TestInlineTrustMaterialRejectsReferencesAndPreservesBytes` cover rejection
and byte preservation at the profile boundary.

The management preview must explain that control metadata was excluded.

## Identity and limits

Profile IDs are HMAC-SHA256 identities scoped to a source and its private random
32-byte salt. When the feed has no stable external ID, the worker matches
the normalized outbound within that source. It excludes the display tag and
the position in the feed. A changed outbound produces a new identity.
A plain password hash is never published as an ID.
Credential rotation without a provider stable-ID mapping therefore requires
normal candidate/dependency review. Two identical outbounds under different
names are ambiguous.
The worker rejects the entire candidate. The operator sees the reason in
job details and history while the previous approved snapshot stays active.

Input and decoded content are capped at 10 MiB, 5,000 profiles, 24 nested
containers, 200,000 JSON/YAML values, 256 members per object and 64 KiB per
string. URI lines are capped at 8,192 bytes. Duplicate JSON keys or query
parameters, nonfinite numbers, multiple YAML documents, aliases, anchors,
merge keys and custom YAML tags fail.
The maintained YAML parser is `go.yaml.in/yaml/v3` 3.0.6, pinned with Go checksum
database hashes; its license is MIT/Apache-2.0 as distributed by upstream.

The pure promotion assessment quarantines an empty candidate, removal of any
referenced profile, or removal of more than 20% of the old IDs. Exactly 20% is
allowed when unreferenced. Persistence must bind any operator review to the exact
candidate hash and source revision and cannot approve dangling dependencies.
Explicit provider revocation/expiry is a separate authority and cannot be turned
into an infinite last-known-good cache.

The server worker checks the provider deadline again at completion. A single
valid expiry on a complete empty response, HTTP 204 or rejected HTML can
therefore retire access even if it was still in the future at job start.
No response body or cache validator from these failures can be promoted.
A duplicate or malformed media type and conflicting encodings invalidate
the candidate. A compressed HTML response can supply a future expiry only
after bounded decoding and successful checksum verification. Updating only
the transfer counters never extends a previous positive expiry.
A future deadline, malformed or ambiguous quota or interrupted body cannot
establish that expiry during the fetch. A denial already established from
the provider at the start of the job still takes precedence.

The PostgreSQL scenarios in TestSQLProviderDenialRetiresPendingReview
advance the worker clock across the deadline while an approved snapshot
and a candidate both exist. They check the terminal job, the pending review,
access to the previous snapshot and the outstanding signing permission.
This covers server fetches. Device imports and live delivery need separate
evidence.

Errors and formatting use fixed redacted codes. Outbounds stay outside ordinary
JSON inventory. Tests include all formats, rename/reorder/source separation,
transport retention, unsafe metadata, malformed shapes, quota boundaries,
quarantine and fuzz inputs. All compilation and tests execute only in Actions.
