"""The signature tuning queue (docs/SIGNATURE_TUNING.md): the reads and writes the disposition dialog
and the API (aceapi_v2/signature_tuning/) share.

Every write takes the item's row lock before it touches the item's requests: request writing
through the INSERT ... ON DUPLICATE KEY UPDATE that finds or opens the item, a state change and a
withdrawal through SELECT ... FOR UPDATE. Request writing locks its items in signature_uuid order,
so two bulk dispositions over the same signatures lock them in the same order.

Whether a request is live is never stored: it is derived from its alert's disposition class when
the queue is read, so no disposition writer needs a hook. A monitor's request has no alert, so it is
live while its item is open, and every read outer-joins the alert.
"""

import logging
from collections.abc import Collection
from dataclasses import dataclass, field
from datetime import datetime, tzinfo
from typing import Optional

import pytz
from sqlalchemy import and_, case, delete, exists, func, literal, or_, select, true
from sqlalchemy.dialects.mysql import insert as mysql_insert
from sqlalchemy.orm import Session
from sqlalchemy.sql.elements import ColumnElement

from saq.auth import ApiAuthResult
from saq.database.model import (
    Alert,
    DetectionPoint,
    SignatureTuningItem,
    SignatureTuningRequest,
    normalize_comment,
)
from saq.database.private_session import run_private_transaction
from saq.detection_verdicts.effective import disposition_class_lists
from saq.gui.filter_conditions import date_range_condition, inverse, merge_entries
from saq.logging import log_audit
from saq.signatures.model import TuningState

ACTIVE_STATES = (TuningState.OPEN, TuningState.IN_PROGRESS)
FINAL_STATES = (TuningState.TUNED, TuningState.DECLINED)

# the transitions of docs/SIGNATURE_TUNING.md, *Item states*; tuned and declined are final
TRANSITIONS: dict[str, frozenset[str]] = {
    TuningState.OPEN: frozenset({TuningState.IN_PROGRESS, TuningState.TUNED, TuningState.DECLINED}),
    TuningState.IN_PROGRESS: frozenset({TuningState.OPEN, TuningState.TUNED, TuningState.DECLINED}),
}

# the resolution comment of an item ACE declined because its last request was withdrawn
ALL_REQUESTS_WITHDRAWN = "all requests withdrawn"


class TuningNotFound(LookupError):
    """No such item or request, or the request is on an alert this node does not show."""


class TuningConflict(Exception):
    """The item is not in a state that allows the change."""


class TuningForbidden(Exception):
    """The caller may not withdraw this request."""


class InvalidTuningChange(ValueError):
    """The change asked for is malformed (a comment or version where none applies)."""


#
# liveness
#

def live_condition(alert=Alert, item=SignatureTuningItem) -> ColumnElement[bool]:
    """True when a request is live: its alert's disposition is in the FP class, or it is a
    monitor's, which has no alert, and its item is open. The statement outer-joins `alert` to the
    request and has the request's `item` in it."""
    _, fp = disposition_class_lists()
    return or_(alert.disposition.in_(fp),
               and_(SignatureTuningRequest.alert_id.is_(None), item.active.is_(True)))


def has_live_requests(item=SignatureTuningItem) -> ColumnElement[bool]:
    """True for an item with at least one live request. Correlated to `item`."""
    return exists(
        select(literal(1))
        .select_from(SignatureTuningRequest)
        .outerjoin(Alert, Alert.id == SignatureTuningRequest.alert_id)
        .where(SignatureTuningRequest.item_id == item.id)
        .where(live_condition(Alert, item)))


@dataclass(frozen=True)
class ItemCounts:
    live_requests: int = 0
    total_requests: int = 0
    # the distinct signature versions requested
    versions: tuple[str, ...] = ()


def item_counts(session: Session, item_ids: list[int]) -> dict[int, ItemCounts]:
    """The request counts and versions of each item, in two queries whatever the number of items.
    Counts are global, not scoped to the alerts this node shows (docs/SIGNATURE_TUNING.md,
    *Permissions*)."""
    if not item_ids:
        return {}

    totals = {
        item_id: (int(live or 0), int(total))
        for item_id, total, live in session.execute(
            select(SignatureTuningRequest.item_id,
                   func.count(SignatureTuningRequest.id),
                   func.sum(case((live_condition(), 1), else_=0)))
            .join(SignatureTuningItem, SignatureTuningItem.id == SignatureTuningRequest.item_id)
            .outerjoin(Alert, Alert.id == SignatureTuningRequest.alert_id)
            .where(SignatureTuningRequest.item_id.in_(item_ids))
            .group_by(SignatureTuningRequest.item_id))}

    versions: dict[int, list[str]] = {}
    for item_id, version in session.execute(
            select(SignatureTuningRequest.item_id, SignatureTuningRequest.signature_version).distinct()
            .where(SignatureTuningRequest.item_id.in_(item_ids))
            .order_by(SignatureTuningRequest.item_id, SignatureTuningRequest.signature_version)):
        versions.setdefault(item_id, []).append(version)

    return {item_id: ItemCounts(live_requests=totals.get(item_id, (0, 0))[0],
                                total_requests=totals.get(item_id, (0, 0))[1],
                                versions=tuple(versions.get(item_id, ())))
            for item_id in item_ids}


#
# an alert's signatures (the alert page's disposition dialog)
#

@dataclass(frozen=True)
class AlertSignatureStatus:
    """Where one signature stands in the queue, as the alert page's disposition dialog shows it:
    its open item, or the last one closed."""
    state: str
    opened_at: datetime
    # of an open item
    live_requests: int = 0
    # of a closed item
    closed_at: Optional[datetime] = None
    resolution_comment: Optional[str] = None
    # the alert's own request on the open item, and whether the caller may withdraw it
    request_id: Optional[int] = None
    can_withdraw: bool = False

    @property
    def active(self) -> bool:
        return self.state in ACTIVE_STATES


def alert_tuning_status(session: Session, alert_id: int, signature_uuids: Collection[str], *,
                        caller_user_id: Optional[int], may_write: bool,
                        may_withdraw_any: bool) -> dict[str, AlertSignatureStatus]:
    """The queue status of each of an alert's signatures that was ever queued, in two statements
    whatever the number of signatures (one when none of them has an open item). may_write is
    whether the caller holds alert:write and may_withdraw_any signature:tune, which decide
    can_withdraw as they do for the API's request listing."""
    if not signature_uuids:
        return {}

    # a signature has one open item at a time and a new one opens only after the last closed, so
    # its newest item is its open one, or else the last one closed
    newest = (select(func.max(SignatureTuningItem.id).label("id"))
              .where(SignatureTuningItem.signature_uuid.in_(signature_uuids))
              .group_by(SignatureTuningItem.signature_uuid)).subquery()
    # a join, because MySQL scans every item to probe an IN subquery that has an aggregate
    items = session.execute(
        select(SignatureTuningItem.id, SignatureTuningItem.signature_uuid, SignatureTuningItem.state,
               SignatureTuningItem.active, SignatureTuningItem.opened_at, SignatureTuningItem.closed_at,
               SignatureTuningItem.resolution_comment)
        .join(newest, newest.c.id == SignatureTuningItem.id)).all()

    # each open item's live requests and the alert's own request, which the unique index on
    # (item_id, alert_id, signature_uuid) makes at most one row
    by_item = {}
    open_ids = [item.id for item in items if item.active]
    if open_ids:
        own = SignatureTuningRequest.alert_id == alert_id
        by_item = {row.item_id: row for row in session.execute(
            select(SignatureTuningRequest.item_id,
                   func.sum(case((live_condition(), 1), else_=0)).label("live"),
                   func.max(case((own, SignatureTuningRequest.id))).label("request_id"),
                   func.max(case((own, SignatureTuningRequest.user_id))).label("user_id"))
            .join(SignatureTuningItem, SignatureTuningItem.id == SignatureTuningRequest.item_id)
            .outerjoin(Alert, Alert.id == SignatureTuningRequest.alert_id)
            .where(SignatureTuningRequest.item_id.in_(open_ids))
            .group_by(SignatureTuningRequest.item_id))}

    statuses = {}
    for item in items:
        if not item.active:
            statuses[item.signature_uuid] = AlertSignatureStatus(
                state=item.state, opened_at=item.opened_at, closed_at=item.closed_at,
                resolution_comment=item.resolution_comment)
            continue

        # no row for an open item whose requests went with their deleted alerts
        row = by_item.get(item.id)
        request_id = row.request_id if row is not None else None
        statuses[item.signature_uuid] = AlertSignatureStatus(
            state=item.state, opened_at=item.opened_at, live_requests=int(row.live) if row is not None else 0,
            request_id=request_id,
            can_withdraw=(request_id is not None and may_write
                          and may_withdraw(row.user_id, caller_user_id, may_withdraw_any)))
    return statuses


#
# the listing's filters (saq.gui.filter_screens.SIGNATURE_TUNING_SCREEN)
#

def default_listing_conditions() -> list[ColumnElement[bool]]:
    """What the item listing shows with no filter given: open and in-progress items with at least
    one live request."""
    return [SignatureTuningItem.active.is_(True), has_live_requests()]


def _bool(condition: ColumnElement[bool], values: list[str]) -> ColumnElement[bool]:
    if values == ["true"]:
        return condition
    if values == ["false"]:
        return ~condition
    return true()


def item_filter_condition(entry: dict, tz: tzinfo = pytz.utc) -> ColumnElement[bool]:
    """The condition of one validated filter entry ({name, inverted, values})."""
    name, values = entry["name"], entry["values"]
    if name == "Signature":
        condition = SignatureTuningItem.signature_uuid.in_(values)
    elif name == "Family":
        condition = SignatureTuningItem.signature_family.in_(values)
    elif name == "State":
        condition = SignatureTuningItem.state.in_(values)
    elif name == "Has Live Requests":
        condition = _bool(has_live_requests(), values)
    elif name == "Last Requested":
        condition = date_range_condition(SignatureTuningItem.last_requested_at, values, tz)
    elif name == "Closed":
        condition = date_range_condition(SignatureTuningItem.closed_at, values, tz)
    else:
        raise ValueError(f"unknown signature tuning filter {name!r}")

    return inverse(condition) if entry.get("inverted") else condition


def item_filter_conditions(entries: list[dict], tz: tzinfo = pytz.utc) -> list[ColumnElement[bool]]:
    """The conditions of a filter list, to be ANDed; with no entries, the default listing's.
    Repeats of one filter with the same polarity are merged into one entry first, so
    `f=state:open&f=state:tuned` means either state."""
    if not entries:
        return default_listing_conditions()

    return [item_filter_condition(entry, tz) for entry in merge_entries(entries)]


#
# writing requests (the disposition dialog)
#

@dataclass
class TuningRequestResult:
    # the distinct signatures requested, over every alert
    signatures: list[str] = field(default_factory=list)
    # the request rows written; a request that already existed is not written again
    created: int = 0
    # the items the requests went to
    item_ids: list[int] = field(default_factory=list)
    # the alerts asked for that have no detection_points rows, so nothing to request
    alerts_without_detections: list[str] = field(default_factory=list)


def _find_or_open_item(session: Session, signature_uuid: str, signature_family: Optional[str]) -> int:
    """The id of the signature's open item, opened if it has none; locks its row either way.
    LAST_INSERT_ID(id) makes the statement return the existing row's id on a duplicate."""
    statement = mysql_insert(SignatureTuningItem).values(
        signature_uuid=signature_uuid, signature_family=signature_family, state=TuningState.OPEN.value,
        active=True)
    statement = statement.on_duplicate_key_update(id=func.last_insert_id(SignatureTuningItem.id))
    return session.execute(statement).lastrowid


def _write_requests(session: Session, alert_uuids: list[str], user_id: Optional[int], comment: Optional[str],
                    signature_uuids: Optional[frozenset[str]] = None) -> TuningRequestResult:
    alert_ids = dict(session.execute(select(Alert.uuid, Alert.id).where(Alert.uuid.in_(alert_uuids))).all())

    # every detection of every alert in one query; a signature with rows of several versions on
    # one alert is requested at the newest by insert_date
    latest: dict[tuple[int, str], tuple] = {}
    for row in session.execute(
            select(DetectionPoint.id, DetectionPoint.alert_id, DetectionPoint.signature_uuid,
                   DetectionPoint.signature_version, DetectionPoint.signature_family, DetectionPoint.insert_date)
            .where(DetectionPoint.alert_id.in_(list(alert_ids.values())))):
        key = (row.alert_id, row.signature_uuid)
        if key not in latest or (row.insert_date, row.id) > (latest[key].insert_date, latest[key].id):
            latest[key] = row

    result = TuningRequestResult()
    with_detections = {alert_id for alert_id, _ in latest}
    result.alerts_without_detections = [uuid for uuid in alert_uuids
                                        if uuid in alert_ids and alert_ids[uuid] not in with_detections]

    # a chosen signature with no detection on the alerts has no row here, so it requests nothing
    by_signature: dict[str, list[tuple]] = {}
    for (_, signature_uuid), row in latest.items():
        if signature_uuids is None or signature_uuid in signature_uuids:
            by_signature.setdefault(signature_uuid, []).append(row)

    # sorted, so concurrent dispositions lock the same items in the same order
    result.signatures = sorted(by_signature)
    for signature_uuid in result.signatures:
        rows = sorted(by_signature[signature_uuid], key=lambda row: (row.insert_date, row.id))
        item_id = _find_or_open_item(session, signature_uuid, rows[-1].signature_family)
        result.item_ids.append(item_id)

        # a locking read: the item's row lock serializes its writers, and this sees what one of
        # them committed after this transaction's snapshot
        existing = set(session.execute(
            select(SignatureTuningRequest.alert_id)
            .where(SignatureTuningRequest.item_id == item_id)
            .where(SignatureTuningRequest.signature_uuid == signature_uuid)
            .where(SignatureTuningRequest.alert_id.in_([row.alert_id for row in rows]))
            .with_for_update()).scalars())
        new = [row for row in rows if row.alert_id not in existing]
        if not new:
            continue

        session.execute(mysql_insert(SignatureTuningRequest).values([
            dict(item_id=item_id, alert_id=row.alert_id, signature_uuid=signature_uuid,
                 signature_version=row.signature_version, user_id=user_id, comment=comment)
            for row in new]))
        session.execute(SignatureTuningItem.__table__.update()
                        .where(SignatureTuningItem.id == item_id)
                        .values(last_requested_at=func.now(6)))
        result.created += len(new)

    return result


def request_tuning(alert_uuids: list[str], auth: ApiAuthResult, comment: Optional[str] = None,
                   signature_uuids: Optional[Collection[str]] = None) -> TuningRequestResult:
    """Requests tuning of every signature on each alert, or of those of signature_uuids when it is
    given, as auth, with the disposition comment copied onto each request. One transaction for all
    of them."""
    if not alert_uuids:
        return TuningRequestResult()

    if comment is not None:
        comment = normalize_comment(comment) or None

    result = run_private_transaction(
        _write_requests, list(alert_uuids), auth.auth_user_id, comment,
        None if signature_uuids is None else frozenset(signature_uuids),
        description="signature tuning request", extra={"alert_uuids": list(alert_uuids)})

    if result.created:
        log_audit("requested tuning of %d signatures on alerts %s (%d new requests)", len(result.signatures),
                  ",".join(alert_uuids), result.created, auth=auth, alert_uuids=list(alert_uuids),
                  signature_uuids=result.signatures, tuning_item_ids=result.item_ids)
    return result


#
# requests from monitors
#

@dataclass(frozen=True)
class MonitorRequestResult:
    item_id: int
    request_id: int
    # False when this monitor already asked for this signature with this reference on the open item
    created: bool


def _write_monitor_request(session: Session, signature_uuid: str, signature_family: Optional[str],
                           signature_version: str, monitor: str, reference: str, user_id: Optional[int],
                           comment: Optional[str]) -> MonitorRequestResult:
    item_id = _find_or_open_item(session, signature_uuid, signature_family)

    # a locking read under the item's row lock, as _write_requests does
    existing = session.execute(
        select(SignatureTuningRequest.id)
        .where(SignatureTuningRequest.item_id == item_id)
        .where(SignatureTuningRequest.monitor == monitor)
        .where(SignatureTuningRequest.monitor_reference == reference)
        .with_for_update()).scalar_one_or_none()
    if existing is not None:
        return MonitorRequestResult(item_id=item_id, request_id=existing, created=False)

    request_id = session.execute(mysql_insert(SignatureTuningRequest).values(
        item_id=item_id, alert_id=None, signature_uuid=signature_uuid, signature_version=signature_version,
        user_id=user_id, comment=comment, monitor=monitor, monitor_reference=reference)).lastrowid
    session.execute(SignatureTuningItem.__table__.update()
                    .where(SignatureTuningItem.id == item_id)
                    .values(last_requested_at=func.now(6)))
    return MonitorRequestResult(item_id=item_id, request_id=request_id, created=True)


def request_monitor_tuning(signature_uuid: str, signature_family: Optional[str], signature_version: str,
                           monitor: str, reference: str, comment: Optional[str],
                           auth: ApiAuthResult) -> MonitorRequestResult:
    """Requests tuning of one signature for a monitor, with no alert (docs/SIGNATURE_TUNING.md,
    *Requests from monitors*): the request joins the signature's open item, or opens one, and
    comment carries the monitor's evidence. reference names what the monitor saw; a second call
    with the same monitor and reference while the item is open writes nothing and returns the
    first request. Raises ValueError for an empty or overlong monitor or reference."""
    for name, value, column in (("monitor", monitor, SignatureTuningRequest.monitor),
                                ("reference", reference, SignatureTuningRequest.monitor_reference)):
        if not value or len(value) > column.type.length:
            raise ValueError(f"a monitor's tuning request needs a {name} of 1 to {column.type.length} "
                             f"characters, not {value!r}")

    if comment is not None:
        comment = normalize_comment(comment) or None

    result = run_private_transaction(
        _write_monitor_request, signature_uuid, signature_family, signature_version, monitor, reference,
        auth.auth_user_id, comment, description="signature tuning monitor request",
        extra={"signature_uuid": signature_uuid, "monitor": monitor, "monitor_reference": reference})

    if result.created:
        log_audit("monitor %s requested tuning of signature %s (reference %s, request %d on item %d)", monitor,
                  signature_uuid, reference, result.request_id, result.item_id, auth=auth,
                  signature_uuid=signature_uuid, signature_version=signature_version, monitor=monitor,
                  monitor_reference=reference, tuning_item_id=result.item_id, tuning_request_id=result.request_id)
    return result


#
# state changes (the consumer)
#

def _change_state(session: Session, item_id: int, state: str, user_id: Optional[int], comment: Optional[str],
                  version: Optional[str]) -> tuple[str, str]:
    item = session.execute(
        select(SignatureTuningItem).where(SignatureTuningItem.id == item_id).with_for_update()).scalar_one_or_none()
    if item is None:
        raise TuningNotFound(f"signature tuning item {item_id} does not exist")

    old_state = item.state
    if state not in TRANSITIONS.get(old_state, frozenset()):
        raise TuningConflict(f"signature tuning item {item_id} is {old_state} and can't become {state}")

    item.state = state
    if state in FINAL_STATES:
        item.active = None
        item.closed_at = func.now()
        item.closed_by_user_id = user_id
        item.resolution_version = version
        item.resolution_comment = comment

    return old_state, item.signature_uuid


def change_state(item_id: int, state: str, auth: ApiAuthResult, comment: Optional[str] = None,
                 version: Optional[str] = None) -> None:
    """Applies one transition of *Item states*. Raises TuningNotFound, TuningConflict for a
    transition that is not allowed, or InvalidTuningChange for a comment or version on a
    transition that records none: a comment goes with tuned or declined, a version with tuned."""
    if state not in {member.value for member in TuningState}:
        raise InvalidTuningChange(f"unknown state {state!r}")
    if comment is not None:
        comment = normalize_comment(comment) or None
    if comment is not None and state not in FINAL_STATES:
        raise InvalidTuningChange(f"a comment is recorded only when an item is closed, not when it becomes {state}")
    if version is not None and state != TuningState.TUNED:
        raise InvalidTuningChange("a version is recorded only when an item is tuned")

    old_state, signature_uuid = run_private_transaction(
        _change_state, item_id, state, auth.auth_user_id, comment, version,
        description="signature tuning state change", extra={"tuning_item_id": item_id})

    log_audit("changed signature tuning item %d (signature %s) from %s to %s", item_id, signature_uuid, old_state,
              state, auth=auth, tuning_item_id=item_id, signature_uuid=signature_uuid, old_state=old_state,
              new_state=state, resolution_version=version)


#
# withdrawing a request
#

@dataclass(frozen=True)
class Withdrawal:
    item_id: int
    # None for a monitor's request, which names its monitor instead
    alert_uuid: Optional[str]
    signature_uuid: str
    # the requester, None once that user is deleted
    requester_user_id: Optional[int]
    # the item had no requests left, so ACE declined it
    closed: bool
    monitor: Optional[str] = None
    monitor_reference: Optional[str] = None


def may_withdraw(requester_user_id: Optional[int], caller_user_id: Optional[int], may_withdraw_any: bool) -> bool:
    """Whether a caller may withdraw a request (the item's state aside): the requester, or a holder
    of signature:tune (may_withdraw_any). A request whose user was deleted only by the latter."""
    if may_withdraw_any:
        return True
    return requester_user_id is not None and requester_user_id == caller_user_id


def scoped_to_locations(statement, locations: Optional[list[str]]):
    """The statement, which outer-joins Alert to the requests, limited to the requests on alerts at
    locations (None for all). A monitor's request has no alert to scope it, so it is always kept."""
    if locations is None:
        return statement
    return statement.where(or_(Alert.location.in_(locations), SignatureTuningRequest.alert_id.is_(None)))


def _withdraw(session: Session, request_id: int, user_id: Optional[int], may_withdraw_any: bool,
              locations: Optional[list[str]]) -> Withdrawal:
    item_id = session.execute(scoped_to_locations(
        select(SignatureTuningRequest.item_id)
        .outerjoin(Alert, Alert.id == SignatureTuningRequest.alert_id)
        .where(SignatureTuningRequest.id == request_id), locations)).scalar_one_or_none()
    if item_id is None:
        raise TuningNotFound(f"signature tuning request {request_id} does not exist")

    # the item's row lock first, as request writing takes it
    item = session.execute(
        select(SignatureTuningItem).where(SignatureTuningItem.id == item_id).with_for_update()).scalar_one()

    # locking reads from here on, so they see what another writer committed before the lock
    row = session.execute(
        select(SignatureTuningRequest.user_id, SignatureTuningRequest.signature_uuid, Alert.uuid,
               SignatureTuningRequest.monitor, SignatureTuningRequest.monitor_reference)
        .outerjoin(Alert, Alert.id == SignatureTuningRequest.alert_id)
        .where(SignatureTuningRequest.id == request_id)
        .with_for_update(of=SignatureTuningRequest)).one_or_none()
    if row is None:
        raise TuningNotFound(f"signature tuning request {request_id} does not exist")

    if not may_withdraw(row.user_id, user_id, may_withdraw_any):
        raise TuningForbidden(f"signature tuning request {request_id} is another analyst's")

    if not item.active:
        raise TuningConflict(f"signature tuning item {item_id} is {item.state}; its requests are its history")

    session.execute(delete(SignatureTuningRequest).where(SignatureTuningRequest.id == request_id))
    remaining = session.execute(
        select(func.count(SignatureTuningRequest.id))
        .where(SignatureTuningRequest.item_id == item_id)
        .with_for_update()).scalar_one()

    if remaining == 0:
        item.state = TuningState.DECLINED.value
        item.active = None
        item.closed_at = func.now()
        item.closed_by_user_id = user_id
        item.resolution_comment = ALL_REQUESTS_WITHDRAWN
    else:
        # deleting a request changes no column of the item, so changed_since pulls would miss it
        item.updated_at = func.now(6)

    return Withdrawal(item_id=item_id, alert_uuid=row.uuid, signature_uuid=row.signature_uuid,
                      requester_user_id=row.user_id, closed=remaining == 0, monitor=row.monitor,
                      monitor_reference=row.monitor_reference)


def withdraw_request(request_id: int, auth: ApiAuthResult, *, may_withdraw_any: bool,
                     locations: Optional[list[str]]) -> Withdrawal:
    """Withdraws one request (docs/SIGNATURE_TUNING.md, *Withdrawing a request*). locations are
    the alert locations this node shows (node_scope_locations()), None for all. Raises
    TuningNotFound (also for a request on an alert outside them), TuningForbidden, or
    TuningConflict when its item is closed."""
    withdrawal = run_private_transaction(
        _withdraw, request_id, auth.auth_user_id, may_withdraw_any, locations,
        description="signature tuning withdrawal", extra={"tuning_request_id": request_id})

    if withdrawal.alert_uuid is not None:
        source = f"on alert {withdrawal.alert_uuid}"
    else:
        source = f"from monitor {withdrawal.monitor} (reference {withdrawal.monitor_reference})"
    log_audit("withdrew signature tuning request %d of user %s %s for signature %s%s", request_id,
              withdrawal.requester_user_id, source, withdrawal.signature_uuid,
              "; its item had no requests left and was declined" if withdrawal.closed else "",
              auth=auth, tuning_request_id=request_id, tuning_item_id=withdrawal.item_id,
              alert_uuid=withdrawal.alert_uuid, signature_uuid=withdrawal.signature_uuid,
              requester_user_id=withdrawal.requester_user_id, item_closed=withdrawal.closed,
              monitor=withdrawal.monitor, monitor_reference=withdrawal.monitor_reference)
    return withdrawal
