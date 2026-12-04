# Signature tuning queue

> **Status: built.** The data model, the request writing behind the disposition dialog's
> **Request signature tuning** checkbox, the alert page's per-signature list with its tuning status
> and **Withdraw** link, liveness, withdrawing, the API with its filter screen and the
> `signature:tune` permission, the **Signatures → Tuning** page, and requests from monitors.

When an analyst dispositions an alert as a false positive, they can ask for the signatures that
fired on it to be tuned. A monitor, such as an integration watching a data source's health, can ask
for a signature to be tuned without an alert. Each request goes into a work queue of signatures,
listed on the **Signatures → Tuning** page. An external process reads the queue through the API, tunes the
signatures, and marks each one tuned or declined.

The thing being tuned is the signature, not the alert. ACE already records which signatures fired
on an alert (`detection_points.signature_uuid`, `signature_version`, `signature_family`), and an FP
disposition already makes every detection on the alert FP (`docs/SVS.md`, Part 1, DP-3). A tuning
request records the analyst's judgment that this FP is worth someone's time.

Out of scope for now:

- tuning requests for a detection marked FP on a TP alert (the verdict section of the disposition
  dialog);
- more than one consumer working the queue at once, so there is no claim lease;
- detecting recurrence, meaning FPs on a signature after it was tuned (the item records the tuned
  version so a later report can do this).

## Concepts

A **request** is one analyst asking for one signature to be tuned because of one alert, or one
monitor asking with no alert (*Requests from monitors*). It records who asked, when, the signature
version that fired on the alert, and the disposition comment if there was one.

An **item** is one signature in the queue. It collects every request for that signature that
arrived while it was open. A signature has at most one open item. A request for a signature with
no open item opens a new one, including after its last item was closed.

Every signature family is queued: `yara`, `hunt`, `observable_modifier` and `builtin`. Tuning a
builtin or observable modifier signature means changing code or configuration rather than a rule
repository. These requests are still worth collecting, because they show where ACE's detection
architecture needs work. Items carry `signature_family` so the consumer can tell them apart.

## Item states

```
open ──> in_progress ──> tuned
  │          │      └──> declined
  │          └──> open          (the consumer gives it back)
  ├──> tuned
  └──> declined
```

- `open`: waiting for the consumer.
- `in_progress`: the consumer has started on it. With a single consumer this is a status, not a
  lock, so there is no lease or expiry.
- `tuned`: the signature was changed. The consumer may record the version it changed it at
  (`resolution_version`, for a git-backed signature the commit) and a comment.
- `declined`: nothing will change. The consumer gives the reason in the comment. ACE also
  declines an item itself when its last request is withdrawn (*Withdrawing a request*).

`tuned` and `declined` are final. Any other transition gets a 409.

## Where requests come from

### The disposition dialog

The disposition modal (`app/templates/base.html`) gets a **Request signature tuning** checkbox,
which shows only when the selected disposition is in the FP class (`disposition_classification`).
It starts unchecked every time the dialog opens, so a request is always the analyst's deliberate
choice and a reflexive bulk FP queues nothing.

The checkbox follows the configuration, not a hard-coded `FALSE_POSITIVE`. The modal is in
`base.html`, so the alert page and the manage page render the same one. Each disposition option
carries its class in a `data-disposition-class` attribute, filled by the `disposition_class`
template global (`saq.disposition.get_disposition_class`, registered in `app/application.py`). The
dialog's script reads that attribute.

On the alert page, checking it shows the alert's signatures, one row per `signature_uuid` with its
family and the description of one of its detections, all checked by default. The analyst unchecks
a signature that is working as intended, such as a correlation rule that fired correctly on noise
from another rule.

Each row also shows the signature's tuning status, so the analyst can see that a request goes
somewhere and that a signature is already being worked on:

- with an open or in-progress item: its state, its live request count and when it was opened;
- otherwise, with a closed item: the most recent one's state and `closed_at`, with its resolution
  comment as the row's tooltip;
- with no item: nothing.

A row whose open item has a request from this alert that the analyst may withdraw (*Withdrawing a
request*) also has a **Withdraw** link. It calls the withdraw endpoint and updates the row in place
(`app/static/js/signature_tuning.js`), separately from submitting the disposition. It also unchecks
the row, so that **Save** does not request the signature again unless the analyst checks it again.
A 403, or a 409 because the item closed meanwhile, shows the API's message in the row and leaves it
checked.

The status is rendered with the page (`signature_tuning_context` in `app/analysis/views/index.py`)
by `alert_tuning_status()` in `saq/signature_tuning.py`, from the detection list the verdict section
already loads (`list_alert_detection_points`). It runs two statements whatever the number of
signatures: each signature's newest item, then the open items' live counts and this alert's
requests. An alert none of whose signatures has an open item costs only the first. The first joins
the items to their newest ids, which reads each by primary key. `id IN (SELECT max(id) ...)` would
scan the table, which nothing deletes from. It needs no
`signature:read`, since the analyst is looking at signatures on an alert they can already see.

The list sends a hidden `tune_listed` input with the form, the way the verdict section sends
`verdict_listed`, and a `tune_signature` input per checked signature. With `tune_listed`,
`set_disposition` requests only the checked signatures. A checked uuid with no detection on the
alert is ignored, since only a stale page or a hand-made request sends one. With every signature
unchecked nothing is requested, and the flash message says so.

On the manage page, the bulk disposition sends only the checkbox, with no `tune_listed`, and each
alert's request covers every signature on that alert. The page cannot list signatures that differ
from alert to alert.

The comment box stays optional. When the analyst writes a comment, it is copied onto each request
the disposition creates, because it is the tuner's best clue to why the alert was an FP.

The one-click **FP** button on the alert page stays as it is and requests no tuning. An analyst who
wants tuning uses the dialog.

### Writing the requests

`set_disposition` in `app/analysis/views/edit/disposition.py` writes the requests after
`set_dispositions()` has committed, for the alerts in `ownership.permitted` only. It is a separate
transaction because `set_dispositions()` runs on a raw cursor that it commits itself.

For each alert, the requested signatures are the distinct `signature_uuid` values of its
`detection_points` rows, or the checked subset on the alert page. The request's
`signature_version` is the version on those rows. If one signature has rows with several versions
on the alert, the request takes the newest by `insert_date`.

One private transaction (`run_private_transaction`) writes every request of the disposition. It
finds or opens the item for each signature in sorted `signature_uuid` order, so two concurrent bulk
dispositions lock items in the same order. A request that already exists for the same (item,
alert, signature) is left alone, so dispositioning the same alert FP twice does not count twice.

An alert with no `detection_points` rows has nothing to request. The flash message says how many
signatures were queued and names the alerts that had none.

If the transaction fails, the disposition stands. The view logs the exception with the alert
uuids and the flash message says the tuning request was not saved.

### Re-dispositions

A request is *live* while its alert's disposition is in the FP class (a monitor's request, which
has no alert, while its item is open: *Requests from monitors*). ACE computes this when it
reads the queue, the same way it derives detection verdicts (`saq/detection_verdicts/effective.py`),
so no disposition writer needs a hook. That matters because dispositions change through
`set_dispositions()`, disposition review corrections, alert automation and SVS.

- An item's listing shows its live request count and its total request count.
- The queue lists only items with at least one live request by default. An item whose alerts were
  all re-dispositioned as TP drops out of the default view without anyone closing it.
- If an alert goes FP, then TP, then FP again without the box checked, its request becomes live
  again. That is acceptable, because the analyst asked for tuning on that alert once.
- Deleting an alert cascades to its requests.

### Withdrawing a request

An analyst who checked the box by mistake withdraws the request, from the alert page's signature
list or from the request list on the **Signatures → Tuning** page.

- The requester may withdraw their own request, and a holder of `signature:tune` may withdraw
  anyone's. A request whose user was deleted can be withdrawn only by a holder of `signature:tune`.
- Only a request on an open or in-progress item can be withdrawn. A closed item's requests are its
  history, and withdrawing one gets a 409.
- Withdrawing deletes the request row under the item's row lock, the lock request writing takes
  first, so the two cannot deadlock. It moves the item's `updated_at`, so a consumer pulling with
  `changed_since` sees it.
- When the item has no requests left, live or not, ACE closes it as `declined` with the resolution
  comment "all requests withdrawn" and the withdrawer as `closed_by_user_id`. A consumer working on
  it then gets a 409 when it tries to close it, and moves on.
- An AUDIT record names who withdrew which request, on which alert (or from which monitor) and
  signature, and whose request it was.

### Requests from monitors

A monitor is code that watches something other than an alert, such as an integration checking that
a hunt's data source still delivers what it used to. When it sees a signature that needs work, it
calls `request_monitor_tuning()` in `saq/signature_tuning.py` in-process, with the signature, its
family and version, the monitor's name, a reference, a comment and the `ApiAuthResult` it acts as.
There is no endpoint for it. The request has no alert (`alert_id` is NULL). It carries the monitor's
name in `monitor`, the reference in `monitor_reference`, and the monitor's evidence in the comment,
which may run over several lines.

- It joins the signature's open item, or opens one, exactly as a disposition's request does, in one
  private transaction under the item's row lock, and moves `last_requested_at`.
- The reference names what the monitor saw, for example the data source and the day it went quiet.
  A monitor that asks again with the same reference while the item is open writes nothing and gets
  the first request's id back (`created` is false), so a monitor can ask on every run. A different
  reference adds a request. Once the item closes, the same reference opens a new one. A unique index
  on (`item_id`, `monitor`, `monitor_reference`) holds this.
- A request with no alert has no disposition to change, so it is live while its item is open or in
  progress. It keeps its item in the default listing and counts in the alert page's live count.
- It is withdrawn like any other request: by its requester (the user the monitor's `auth` names) or
  a holder of `signature:tune`. A monitor acting with no user, like a request whose user was
  deleted, can be withdrawn only by a holder of `signature:tune`. Withdrawing its item's last
  request declines the item.
- It is not alert data, so node scoping (`node_scope_locations()`) hides it neither from the request
  list nor from withdrawal.
- An AUDIT record names the monitor, the reference, the signature, the item and the request.

## Data model

Both tables are in the main ACE database chain.

`signature_tuning_items`

| Column | Type | Notes |
|---|---|---|
| `id` | int PK | |
| `signature_uuid` | varchar(36) | |
| `signature_family` | varchar(32), NULL | from the detection row that opened it |
| `state` | enum(`open`, `in_progress`, `tuned`, `declined`) | |
| `active` | bool, NULL | `TRUE` while `open` or `in_progress`, `NULL` once closed |
| `opened_at` | timestamp | |
| `last_requested_at` | timestamp(6) | set on every request that joins it |
| `updated_at` | timestamp(6) | `ON UPDATE CURRENT_TIMESTAMP(6)`, for `changed_since` pulls |
| `closed_at` | timestamp, NULL | |
| `closed_by_user_id` | FK users, `SET NULL` | |
| `resolution_version` | varchar(64), NULL | the version it was tuned at |
| `resolution_comment` | text, NULL | |

A unique index on (`signature_uuid`, `active`) keeps one open item per signature. MySQL lets NULLs
repeat in a unique index, so closed items do not collide. A plain column does this without a
generated column, which autogenerate and the drift check handle badly. Opening an item is an
`INSERT ... ON DUPLICATE KEY UPDATE id = LAST_INSERT_ID(id)`, which returns the open item's id
either way and locks its row. Only when a request that did not exist yet joins the item is
`last_requested_at` set to `NOW(6)`, so dispositioning the same alert again changes nothing.
Setting it also moves `updated_at`, so a consumer pulling with `changed_since` sees an item it
already has gain a request. It has microseconds so that two requests in the same second both move
it.

Liveness is derived, so a request going dead when its alert is re-dispositioned does not move the
item's `updated_at`. The consumer reads `live_requests` again when it picks an item up.

`signature_version` is the repository commit the detection was stamped with, not the rule's text
(`docs/DESIGN_INVARIANTS.md` §18), so two requests with different versions may be for the same
rule text.

`signature_tuning_requests`

| Column | Type | Notes |
|---|---|---|
| `id` | int PK | |
| `item_id` | FK items, `CASCADE` | |
| `alert_id` | FK alerts, `CASCADE`, NULL | NULL for a monitor's request |
| `signature_uuid` | varchar(36) | copied, so a request reads without its item |
| `signature_version` | varchar(64) | the version that fired on this alert |
| `user_id` | FK users, `SET NULL` | |
| `requested_at` | timestamp | |
| `comment` | text, NULL | the disposition comment or the monitor's evidence, normalized (`normalize_comment`) |
| `monitor` | varchar(64), NULL | the monitor that asked; NULL for an analyst's request |
| `monitor_reference` | varchar(128), NULL | what the monitor saw |

A unique index on (`item_id`, `alert_id`, `signature_uuid`) holds the "no double count" rule, and
one on (`item_id`, `monitor`, `monitor_reference`) holds it for monitors. Each has a NULL column on
the other kind of request, and NULLs repeat in a unique index. An index on `alert_id` supports the
live-request join and the cascade. Every read outer-joins the alert, so a monitor's request is
counted and listed.

State changes are written as AUDIT records (`log_audit`) and INFO log records. There is no history
table: an item has one close, and its `closed_*` columns record it.

## API

`aceapi_v2/signature_tuning/`, mounted at `/api/v2/signatures/tuning` the way
`aceapi_v2/yara_qa/` is mounted at `/api/v2/signatures/yara-qa` (`aceapi_v2/application.py`). Lists
page by keyset and stream NDJSON and CSV through `aceapi_v2/common/listing.py`. The queue's reads
and writes are plain functions in one module, `saq/signature_tuning.py`, which the dialog views and
the API both call.

| Endpoint | Permission | Returns |
|---|---|---|
| `GET /items` | `signature:read` | Items with `id`, `signature_uuid`, `signature_family`, `state`, `opened_at`, `updated_at`, `closed_at`, `live_requests`, `total_requests`, `last_requested_at`, `versions` (the distinct versions requested), and the resolution fields. Takes `changed_since` and the `f` filter list of the `signature_tuning` filter screen (below). |
| `GET /items/export/ndjson`, `GET /items/export/csv` | `signature:read` | Every item the listing matches, streamed, with the same parameters as `GET /items` and no paging. |
| `GET /items/{id}` | `signature:read` | One item. |
| `GET /items/{id}/requests` | `signature:read` and `alert:read` | Its requests, with `id`, `alert_uuid` (null for a monitor's), `signature_version`, requester, `requested_at`, `comment`, `monitor` and `monitor_reference` (null for an analyst's), `live`, and `can_withdraw` (whether the caller may withdraw it now). These are alert data, so they are scoped to the alerts this node shows (`node_scope_locations()`), as `GET /api/v2/detection-points` is. A monitor's request has no alert and is always listed. |
| `POST /items/{id}/state` | `signature:tune` | Body `{state, comment?, version?}`. Applies a transition from *Item states*, or 409. A comment is recorded only with `tuned` or `declined`, a version only with `tuned`, and either one elsewhere is a 422. Takes the item's row lock. |
| `DELETE /requests/{id}` | `alert:write`, then the requester or `signature:tune` | Withdraws the request (*Withdrawing a request*), an analyst's or a monitor's. 403 for anyone else, 404 for a request on an alert outside the node's scope, 409 when its item is closed. Returns the item as it is afterwards. |

The item listing filters the way the other Signatures screens do. A `signature_tuning`
`FilterScreen` in `saq/gui/filter_screens.py`, read with `signature:read` like `svs_samples`, has
these fields: Signature (text), Family (multi, `SIGNATURE_FAMILIES`), State (multi), Has Live
Requests (bool), Last Requested (date range) and Closed (date range). With no filter given, the
listing returns open and in-progress items with at least one live request. Filter slugs are
permanent once released (`docs/DESIGN_INVARIANTS.md` §20).

The consumer gets the detections themselves (description, details, node identity) from the
existing `GET /api/v2/detection-points?signature=...` or `GET /api/v2/alerts/{uuid}/detection-points`
rather than from a copy here.

The consumer works the queue like this:

1. `GET /items` with a State filter of `open`
2. `POST /items/{id}/state {"state": "in_progress"}`
3. Read the requests and their alerts' detection points, then change the signature.
4. `POST /items/{id}/state {"state": "tuned", "version": "<commit>", "comment": "..."}`, or
   `declined` with the reason.

## Permissions

- Requesting tuning needs nothing beyond `alert:write`, which setting a disposition already needs.
- `signature:read` reads the queue, in the GUI and the API. Item counts are global, like other
  signature data. A request names an alert and carries the analyst's comment, so reading requests
  also needs `alert:read`, and the requests listed are scoped like any alert listing.
- `signature:tune` (new, in `PERMISSION_CATALOG`) changes an item's state and withdraws anyone's
  request. The consumer's API key holds it.
- Withdrawing a request needs `alert:write`, the permission that made it, and the caller must be
  the requester or hold `signature:tune`. The route is gated with `require_permission("alert",
  "write")`, which `tests/saq/test_permission_catalog.py` recognizes, and the service checks the
  rest.

## GUI

**Signatures → Tuning** (`app/signatures/views/tuning.py`, a tile on the Signatures hub) is a
`filter_list_page.js` shell over `GET /items` and the `signature_tuning` filter screen, built like
`app/signatures/views/samples.py`. Its script is `app/static/js/signatures_tuning.js`. Each row
shows the signature, family, state, live and total requests and last requested time, and for a
closed item when it closed, the version it was tuned at and the comment.

With no filter the page lists what the API does, the open and in-progress items with a live
request. A user new to the page gets two saved filters as quick filters
(`DEFAULT_SIGNATURE_TUNING_SAVED_FILTERS` in `aceapi_v2/saved_filters/service.py`): **Closed**, the
tuned and declined items, and **All**, every item in any state.

Selecting a signature opens its requests over the item's counts: each request's alert, linked to
its page (for a monitor's request, the monitor's name and reference), the version, the requester, when it was made, the comment and whether it is live, and a
**Withdraw** button on each request whose `can_withdraw` is true. Withdrawing calls
`DELETE /requests/{id}`, shows the item as the API returns it and reloads the list. A refusal shows
the API's message over the requests. Reading requests needs `alert:read`, so a user without it
gets the counts and a note saying so, and the page does not ask the API for the list.

Comments, resolution comments, versions and monitors' names and references are placed as text
(`textContent`), never as markup. A comment keeps its line breaks.
Withdrawing is the page's only action. The consumer changes states through the API, and state
buttons for a human holding `signature:tune` can come later.

The list controller asks for `{api}/`, so `GET /items/` answers like `GET /items`.

## Tests

- Dispositioning FP with the box checked creates one request per signature on each permitted alert
  and opens one item per signature. Alerts skipped for ownership get none.
- On the alert page, unchecked signatures are not requested, a checked signature that is not on the
  alert is ignored, and unchecking every one requests nothing.
- The alert page's signature list shows an open item's state and live count, the latest closed
  item's state and date when none is open, and nothing for a signature never queued, from the same
  number of statements whatever the number of signatures, without reading the other signatures'
  items.
- The list's **Withdraw** link shows for the requester and for a holder of `signature:tune`, and
  not for another analyst or on a closed item's request.
- A second request for the same signature joins the open item. A request after the item closed
  opens a new one.
- Dispositioning the same alert again does not add a second request.
- A TP disposition, or FP without the box, creates nothing.
- Re-dispositioning an alert as TP makes its request not live, and an item with no live requests
  drops out of the default listing.
- Each transition in *Item states* works, and every other one returns 409.
- A failure writing requests leaves the disposition set and logs at ERROR with the alert uuids.
- Two concurrent bulk dispositions over overlapping signatures end with one open item per
  signature.
- The requester can withdraw their request, another analyst gets a 403, and a holder of
  `signature:tune` can withdraw anyone's. Withdrawing from a closed item gets a 409. Withdrawing
  moves the item's `updated_at`, and withdrawing its last request closes it as declined.
- A monitor's request opens an item or joins the open one, and asking again with the same monitor
  and reference adds nothing, even concurrently, while a different reference adds a request. It is
  live while its item is open, keeps the item in the default listing, counts on the alert page, is
  listed with no alert and its monitor fields (also under node scoping), and is withdrawn by its
  requester or a holder of `signature:tune` but not by another analyst. An empty or overlong
  monitor or reference is refused.
- Permissions: `signature:read` can list but not change state, and `signature:tune` can change
  state. Listing requests without `alert:read` is refused, and requests on alerts outside the
  node's scope are not listed.
- The Signatures hub shows the Tuning tile to a holder of `signature:read`, and the page refuses
  anyone else through the blueprint's gate. The page renders and seeds its default saved filters
  once, and each of them lists what its name says.
- The page's script runs in node over a fake page (`tests/app/signatures/tuning_page_harness.js`),
  since the suite drives no browser: a row and an opened item show the item's fields, **Withdraw**
  is offered only where `can_withdraw` is true, a withdrawal deletes the request and shows the
  item the API returns, a refusal shows the API's message, a user without `alert:read` gets the
  counts and the note with no call for the list, a monitor's request shows its monitor and
  reference instead of an alert link, and markup in a comment stays text. The fake
  page has an element for each id in the page's template and no others, so a run fails when the
  script looks up an id the template does not have.
