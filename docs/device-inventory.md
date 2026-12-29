# Authorized device discovery

The console loads `configuration.devices.list` after sign-in and provides an
explicit refresh and next-page action. Clicking a device opens the existing
configuration card without copying an identifier. Manual lookup remains available
when discovery is unavailable. No mutation, policy publication or VPN connection
is triggered by listing or selecting a device.

The action accepts an optional `after` device identifier, an optional
case-insensitive ID prefix, an optional exact owner ID and a flag for report expiration. Each page contains
at most 32 devices in bytewise identifier order and an exclusive cursor. There
is no global device count. The ordinary, separate control audience and DPoP
verification remain mandatory. Metadata reads do not require another MFA prompt.
Every returned device must be active and approved, belong to an enabled,
unexpired account and have a live `configuration.drafts.read` device grant for
the actor, using the same explicit/wildcard ACL semantics as the existing card.
Discovery does not grant access to any configuration body or inherited layer.

Only the identifier, desired and issued revision, and bounded activation receipt
metadata are returned. The UI distinguishes an unissued policy, an awaited
receipt, a receipt for the issued policy and a historical receipt. A receipt is
never represented as proof of current online connectivity. Report timestamps
refer to server receipt time. The endpoint omits owners, keys, addresses,
configuration bodies, tokens and provider credentials.

The SQL transaction locks the selected grant, device and account rows and checks
monotonic authority and account/grant expiry after any lock wait. It has a five
second context deadline. The read is audited before commit. Missing audit
authority fails closed. No schema or runtime-role expansion is required.

The browser validates the complete closed page before rendering. Unexpected
members, duplicate/unsorted identifiers, oversized pages, incorrect cursors and
unsafe revisions discard the page. Session expiry, role withdrawal and logout
erase the entire list and current card; errors never retain a stale list.
Device metadata stays in tab memory. The PatternFly table uses a keyboard
accessible scroll region on narrow screens.

The initial discovery implementation passed all eight jobs and 52 browser
scenarios at `74bd3d720fefe920949d18479cc15f3dc0eb0612`,
[Actions 43649508396](https://github.com/nd4y/syn443-control-plane/actions/runs/43649508396).
The exact artifacts were verified and the live console SSO, authorized device
list, card selection and issued settings were checked separately. Private
device receipts remain outside the repository.

The subsequent keyboard correction focuses the selected card after collapsing
discovery. Tab then moves to the card actions. Algorithm metadata is a separate
secondary line, rather than another adjacent status badge. Two required browser
cases verify the real focus order and layout on desktop and narrow screens,
including erasure when another device has no algorithm metadata.

GitHub Actions must run the schema and BFF allowlist checks, actual PostgreSQL
ACL/isolation/pagination/report/audit/expiry-under-lock cases, and four mandatory
Chromium discovery scenarios. Acceptance of the two corrections requires their
exact subsequent build.
This contributes to web administration. Friendly names, user management, native
administrative screens, current online heartbeats and the full M2/M3 milestone
remain separate requirements.

## Find a user and their devices

Open **Найти пользователя** in the device list. Enter the first characters of
an account ID or leave the field empty to request the first page. Select the
user to load their visible devices. Searching by device ID and moving to the
next page keep that account selected. Clear the account filter explicitly to
return to all authorized devices.

The console requests `configuration.users.list` only on an explicit search or
page change. The optional prefix contains 1 to 43 base64url characters. It is
case-insensitive and treats hyphens and underscores literally. The server
applies it before pagination. Each page contains up to 32 distinct `users`
with only an opaque `owner` field, an exclusive `next` cursor and an
`observedAtMs` timestamp. The cursor is empty on the last page. Server order
uses the original ASCII bytes. Account IDs are the existing 43-character
canonical digests. The directory has no email, name or Keycloak subject search.

Both the user grant and a separate device grant must permit
`configuration.drafts.read` for the current operator. The account must be
enabled and unexpired. At least one visible device must be active and approved.
These checks run again for each page, including each owner-filtered
`configuration.devices.list` call. A missing grant or inaccessible account
yields an empty list. No implicit unfiltered retry follows a failed search.
The audit records a read against the static target `users` or `devices`.
A failed audit or expired authority prevents delivery.

The configuration card compares its recipient with the selected owner.
A successful selection grants no publication rights. Private drafts with the
same save timestamp use bytewise ID order, matching the native editor.

### Issued route order

Every generated hop must fit the same 64-character identifier limit as a
device card. A chain name up to 51 characters keeps the original intermediate
labels. Longer names use a separate deterministic counter for internal hops.
Two chains with a common prefix stay distinct. Existing selector labels keep
their order. The publisher omits the settings projection if a known tag,
detour, selector member or default cannot be represented safely. A previously stored incomplete projection can only be
corrected by publishing a new revision after reviewing the source plan.

Open the issued settings in the device card and choose an outbound. For a
fixed chain the numbered list follows connection order from the device through
each configured detour to the selected outbound. Automatic selectors and
balancers list their configured choices. The device supplies live selection
evidence separately. Missing or circular references display an unknown order.
The view reads the existing credential-free policy projection and clears when
the operator changes devices or signs out.

For a direct NetBird profile, `netbird.restrictedDetour` identifies the
optional fallback in a restricted network. Read the primary path and the
fallback separately. The fallback can itself have a chain or a dynamic
choice. The card describes the issued paths. It cannot tell which path
is carrying an existing connection. Older projections can omit the fallback
even when the signed configuration includes one. A new publication refreshes
the projection.

## Срок отчёта в списке устройств

Панель запрашивает `includeReportExpiry: true` в `configuration.devices.list`. Сервер возвращает `reportExpiry: true` и `reportValidUntilMs` только для строк со статусом `reported`. В момент окончания срока выданной политики открытая строка становится архивной и выходит из фильтра проблем применения. Вкладка учитывает время ожидания ответа и проверяет срок при возвращении из фона. Для обновления состояния по новой политике администратор может обновить список.

Старая панель получает прежнюю форму ответа. Если прежняя версия каталога отвергла новый параметр как некорректный запрос (HTTP 400), панель один раз читает тот же список без параметра и указывает момент наблюдения рядом с отчётом. Отказ в доступе завершает просмотр. Отчёт о применении политики сам по себе не подтверждает доступность VPN.

### Проблемы применения по версиям

Разверните сводку в списке устройств. Сервер нумерует выдачи отдельно для каждого устройства. Состав конфигурации конкретной выдачи можно проверить в карточке устройства. Для каждого номера выдачи панель показывает число устройств, число действующих отчётов и сколько из этих отчётов сообщают о частичном применении или откате. Если действующих отчётов нет, результат остаётся неизвестным. Архивные отчёты, ожидание первого отчёта и ответы старого API с неизвестным сроком показаны отдельно.

В сводку входят загруженные страницы, соответствующие поиску, а в режиме избранного - только сохранённые в этой вкладке устройства. Фильтр проблем скрывает строки таблицы устройств, сохраняя полный знаменатель в сводке. Сведения о доступности VPN и причинах отказа конкретного прокси требуют собственных измерений.

## Mobile assignment and restoration

Open a permitted target from Devices. Load another permitted device as the
template source, review the target and the existing approved template, then
start a draft. This initial picker uses the single shared template assigned to
the source device. It retains the target's other layers, network mode, current
approval deadline and exact base. It does not edit the source or any shared
layer. The regular server preview resolves the current global layer revision,
assignments, dependencies and permissions again.

Save the draft, request the server preview and confirm the recipient before
publishing. Check the target card for the matching issued policy and current
activation report. A successful publisher response confirms the desired
revision only.

In the same session, use **Проверить применение** after publishing or restoring.
The console checks the single returned head against the reviewed device,
next revision and draft hash. The device card must still belong to the same
owner and show that exact head. If another change superseded it, read the
new revision and its own report separately. A historical report records
the active policy at the time of the report. It cannot confirm a new issue.
If the publication result could not be verified, reopen the device manually
and compare its history before making another change.

The target's publication history offers a new restore draft when the previous
assignment can be restored without changing independent layers or device
restrictions. The browser rereads the exact current and previous revisions
under the active session before preparing the draft. Explicitly save, review
and publish it against the current base. The same server checks reject stale
templates, incompatible policy and revoked authority. The normal device
activation report confirms or rejects the newly issued revision.

## Favorites and application status

Use **Только избранные в этой вкладке** to narrow the loaded list to starred
devices. Combine it with a search and **Проблемы применения** to show only
current reports of degraded application or rollback in that group. Clear the
status filter with **Все состояния**. The tab keeps favorites in memory and
clears them when access is lost. No filter sends a policy to a device.

An expired report moves to history. The panel labels a response without
an expiration with its observation time. A database read can include a report
that arrived after the server took that observation. Both the list and the
card show it as a snapshot dated by receipt time. The panel excludes these
snapshots from the current problem count and application confirmation.
A receipt exactly at the observation time can still confirm application if
its deadline and revisions are valid.
A rollback with active revision zero means the device had no active policy
when it reported the result. A positive rollback target must precede the
attempted revision. Successful and degraded outcomes must keep that exact
revision active. The list and card reject conflicting reports.

## Comparing Android builds

Open **Состояние VPN по сборкам Android и ревизиям политик** on the Devices
page. Use search or favorites to select up to 32 loaded devices, then choose
**Сравнить сборки и ревизии**. Both tables use the same runtime reads.
Filtering for application failures preserves the full comparison group, so the
denominator still includes devices that applied their settings successfully.

The console reads one authorized report at a time under a shared 15-second
deadline. It discards incomplete comparisons. Only reports with known phases
that are less than three minutes old contribute to the observed count. The
table separates blocked or recovering VPNs from devices without a network.
Stale and unknown reports have separate counts. Missing reports have no
reliable build number and appear only in the build summary. The sample describes the
selected devices and cannot establish the cause of a failure.

## Comparing VPN policy revisions

The second table groups every selected device by the last policy number
issued to it when its inventory page was loaded. These numbers are local
to each device. The same number can refer to different policies. Refresh
the device list before comparing again if the assignments have changed.
The inventory and runtime reads happen separately.

Coverage counts devices with a fresh, known VPN phase and a matching
nonzero policy number in their runtime report, divided by all selected
devices with an issued policy. Only the covered devices contribute to
the blocked or recovering count and the separate no-network count.
A group with no observations shows **Нет данных** for both. A fresh
report for another issue still counts towards its Android build.

Each device belongs to one category in its row. A missing report takes
precedence, followed by a stale report, a report without a policy number,
a different number, an unknown phase and a known phase. The **Нет выдачи**
row keeps devices without an issue visible outside the coverage denominator.
Both tables age reports three minutes after the earlier of sampling and
receipt. Expiry moves a report to the stale column without another request.
Changing the sample, closing the panel or losing the session clears both
tables. Neither table confirms policy activation or identifies a shared release.
