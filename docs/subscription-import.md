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

### Field matrix

These are input names, including capitalization. The importer rejects a
profile if a field is unknown, used with the wrong transport, or has the
wrong type. Document-level controls are handled separately below. A profile
name is a label, up to 256 bytes. A port is an integer from 1 through 65535.
The supported field set describes conversion. Publication and engine checks
still apply to the resulting combination.

| Source | Common fields | Protocol-specific fields |
| --- | --- | --- |
| URI / base64 | Host, port, optional fragment label. Standard base64 accepts padded and unpadded input. One URI per nonempty line, up to 8192 bytes each. | `http`, `https`, `socks`, `socks4`, `socks4a`, `socks5` accept optional user info and no query. `ssh` uses user info plus `hostKey`, `privateKey`, `privateKeyPassphrase`. `vless` takes a UUID as the user, `flow`, `encryption`, `packetEncoding` and the options below. |
| sing-box | `outbounds[]` with `type`, `tag`, `server`, `server_port` | HTTP and SOCKS accept `username`, `password`. SOCKS accepts `version` (4, 4a or 5). VLESS accepts `uuid`, `flow`, `encryption`, `packet_encoding`, `network` (tcp or udp). SSH accepts `user`, `password`, `private_key`, `private_key_passphrase`, `host_key`, `host_key_algorithms`, `client_version`. |
| Xray | `outbounds[]` with `protocol`, `tag`, `settings`, `streamSettings`. One server with `address` and `port`. | HTTP and SOCKS use `settings.servers` with optional `users` containing one `user` and `pass` entry. VLESS uses `settings.vnext` with one `users` entry containing `id`, optional `encryption` and `flow`. |
| Mihomo | `proxies[]` with `type`, `name`, `server`, `port` | HTTP, SOCKS (`socks` or `socks5`) and SSH accept `username` and `password`. SSH also accepts `private-key`, `private-key-passphrase`, `host-key`, `host-key-algorithms`, `client-version`. VLESS accepts `uuid` and `flow`. |

URI default ports are 80 for HTTP, 443 for HTTPS and 22 for SSH. Other
schemes require a port. The only nonempty VLESS flow is `xtls-rprx-vision`.
Packet encoding supports `xudp` or `packetaddr`. SSH requires a pinned host
key and a password or inline private key. Omit unused SSH query parameters.
Do not supply empty key material.

| Source | TLS and Reality | VLESS transport |
| --- | --- | --- |
| VLESS URI | `security` (none, tls, reality), `sni`, `alpn`, `fp`. Only Reality accepts `pbk` and `sid`. | `type` (tcp, ws, grpc, xhttp). WS and XHTTP use `host`, `path`. gRPC uses `serviceName`. XHTTP also accepts `mode`, `extra` as encoded JSON with `xmux` and optional `headers`. |
| sing-box | `tls` with `enabled` true, `server_name`, `insecure` false, `alpn`, `min_version`, `max_version`, inline `certificate`, `utls` (enabled, fingerprint), `reality` (enabled, public_key, short_id). Nested enable flags must be true. | `transport.type` selects ws (`path`, `headers`, `max_early_data`, `early_data_header_name`), grpc (`service_name`) or xhttp (`host`, `path`, `mode`, `headers`, `xmux`). Omit transport for TCP. |
| Xray streamSettings | `security` selects none, tls or reality. `tlsSettings` supports `serverName`, `allowInsecure` false, `alpn`, `fingerprint`. `realitySettings` supports `serverName`, `fingerprint`, `publicKey`, `shortId`. | `network` or `method` selects tcp, raw, ws, grpc or xhttp. `wsSettings` accepts `path`, `headers`. `grpcSettings` accepts `serviceName`. `xhttpSettings` accepts `host`, `path`, `mode`, `headers`, `xmux`, `extra` with the precedence restrictions below. Omit unselected blocks even if null. |
| Mihomo | `tls` true enables `servername` or `sni`, `skip-cert-verify` false, `alpn`, `client-fingerprint`, `reality-opts` (`public-key`, `short-id`). | `network` selects tcp, ws, grpc or xhttp. `ws-opts` accepts `path`, `headers`. `grpc-opts` accepts `grpc-service-name`. `xhttp-opts` accepts `host`, `path`, `mode`, `headers`, `reuse-settings`. |

TLS settings apply to HTTP and VLESS. XHTTP modes are `auto`, `packet-up`,
`stream-up`, `stream-one` or omitted. XMux fields map as follows.

| sing-box | Xray and share links | Mihomo |
| --- | --- | --- |
| `max_concurrency` | `maxConcurrency` | `max-concurrency` |
| `max_connections` | `maxConnections` | `max-connections` |
| `c_max_reuse_times` | `cMaxReuseTimes` | `c-max-reuse-times` |
| `h_max_request_times` | `hMaxRequestTimes` | `h-max-request-times` |
| `h_max_reusable_secs` | `hMaxReusableSecs` | `h-max-reusable-secs` |
| `h_keep_alive_period` | `hKeepAlivePeriod` | `h-keep-alive-period` |

### Resolving a rejected input

The mobile job view and source history distinguish unsupported protocols,
unsupported fields and Xray user metadata. Correct the input using the
matrix and run a new refresh. A raw provider key or value may itself be
secret, so it is never copied to an error receipt. Older undifferentiated
receipts keep their original message. Invalid Unicode escapes reject the
complete document before decoding. Valid surrogate pairs and explicit
replacement characters preserve the original credential and profile identity.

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
