"""The signature tuning queue service for ACE API v2 (docs/SIGNATURE_TUNING.md).

Synchronous; the router runs each function through run_db_in_thread. The queue's reads and writes
are saq.signature_tuning's; this pages them and maps its exceptions to status codes. Items page by
keyset over id, or over (updated_at, id) for a changed_since pull; an item's requests over id.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import Optional

from fastapi import HTTPException
from pydantic import ValidationError
from sqlalchemy import Select, select

from aceapi_v2.auth.schemas import ApiAuthResult
from aceapi_v2.common.listing import (
    CHANGED_SINCE_SETTLE_SECONDS,
    InvalidListingRequest,
    decode_cursor,
    encode_cursor,
    keyset_page,
    rows_to_csv,
)
from aceapi_v2.signature_tuning.schemas import (
    TUNING_ITEM_CSV_FIELDS,
    StateChange,
    TuningItem,
    TuningRequestPage,
    TuningRequestRow,
)
from saq.database.model import Alert, SignatureTuningItem, SignatureTuningRequest, User
from saq.database.pool import get_db
from saq.database.util.alert import node_scope_locations
from saq.gui.filter_screens import SIGNATURE_TUNING_SCREEN
from saq.gui.filter_url import FilterQueryError, decode_filter_query
from saq.signature_tuning import (
    InvalidTuningChange,
    TuningConflict,
    TuningForbidden,
    TuningNotFound,
    change_state,
    item_counts,
    item_filter_conditions,
    live_condition,
    may_withdraw,
    scoped_to_locations,
    withdraw_request,
)
from saq.svs.samples import to_utc_naive

LISTING_ORDER_ID = "id"
LISTING_ORDER_UPDATED = "updated_at"

ORDER_COLUMNS = {
    LISTING_ORDER_ID: ("id",),
    LISTING_ORDER_UPDATED: ("updated_at", "id"),
}
CURSOR_VALUES = {"updated_at": datetime.fromisoformat, "id": int}


def _errors(e: Exception) -> HTTPException:
    if isinstance(e, TuningNotFound):
        return HTTPException(status_code=404, detail=str(e))
    if isinstance(e, TuningForbidden):
        return HTTPException(status_code=403, detail=str(e))
    if isinstance(e, TuningConflict):
        return HTTPException(status_code=409, detail=str(e))
    return HTTPException(status_code=422, detail=str(e))


#
# items
#

@dataclass(frozen=True)
class ItemListing:
    statement: Select
    order: str


def prepare_item_listing(filter_params: list[str], *, changed_since: Optional[datetime], tz) -> ItemListing:
    """Builds the listing statement from share-link filters (`f=`) of the signature tuning screen;
    with none, open and in-progress items with a live request. Raises InvalidListingRequest."""
    try:
        entries, _ = decode_filter_query(filter_params, screen=SIGNATURE_TUNING_SCREEN, strict=True)
    except FilterQueryError as e:
        raise InvalidListingRequest(str(e)) from e

    try:
        entries = [entry.model_dump() for entry in SIGNATURE_TUNING_SCREEN.validate_entries(entries)]
    except ValidationError as e:
        raise InvalidListingRequest(e.errors(include_url=False, include_context=False)) from e

    statement = select(SignatureTuningItem).where(*item_filter_conditions(entries, tz))
    if changed_since is None:
        return ItemListing(statement, LISTING_ORDER_ID)
    return ItemListing(statement.where(SignatureTuningItem.updated_at >= to_utc_naive(changed_since)),
                       LISTING_ORDER_UPDATED)


def _items(items: list[SignatureTuningItem]) -> list[TuningItem]:
    db = get_db()
    counts = item_counts(db, [item.id for item in items])
    user_ids = sorted({item.closed_by_user_id for item in items if item.closed_by_user_id is not None})
    usernames = dict(db.execute(select(User.id, User.username).where(User.id.in_(user_ids))).all()) if user_ids else {}
    return [TuningItem(
        id=item.id, signature_uuid=item.signature_uuid, signature_family=item.signature_family, state=item.state,
        opened_at=item.opened_at, last_requested_at=item.last_requested_at, updated_at=item.updated_at,
        closed_at=item.closed_at, closed_by=usernames.get(item.closed_by_user_id),
        live_requests=counts[item.id].live_requests, total_requests=counts[item.id].total_requests,
        versions=list(counts[item.id].versions), resolution_version=item.resolution_version,
        resolution_comment=item.resolution_comment)
        for item in items]


def fetch_item_page(listing: ItemListing, cursor: Optional[str], limit: int) -> tuple[list[TuningItem], Optional[str]]:
    """One page of the listing after `cursor`, and the next page's cursor (None on the last).
    Raises InvalidCursor."""
    items, next_cursor = keyset_page(get_db(), listing.statement, SignatureTuningItem, listing.order, ORDER_COLUMNS,
                                     CURSOR_VALUES, cursor, limit, settle_order=LISTING_ORDER_UPDATED,
                                     settle_seconds=CHANGED_SINCE_SETTLE_SECONDS)
    return _items(items), next_cursor


def item_rows_to_csv(rows: list[TuningItem], *, header: bool) -> str:
    def flatten(values: dict) -> None:
        values["versions"] = ",".join(values["versions"])

    return rows_to_csv(rows, TUNING_ITEM_CSV_FIELDS, header=header, flatten=flatten)


def get_item(item_id: int) -> TuningItem:
    item = get_db().execute(select(SignatureTuningItem).where(SignatureTuningItem.id == item_id)
                            .execution_options(populate_existing=True)).scalar_one_or_none()
    if item is None:
        raise HTTPException(status_code=404, detail=f"signature tuning item {item_id} does not exist")
    return _items([item])[0]


#
# an item's requests: alert data, so scoped to the alerts this node shows
#

def list_requests(item_id: int, cursor: Optional[str], limit: int, *, caller_user_id: Optional[int],
                  may_write: bool, may_withdraw_any: bool) -> TuningRequestPage:
    """The item's requests on the alerts this node shows, and its monitors' requests, after `cursor`. may_write is whether the
    caller holds alert:write and may_withdraw_any signature:tune, which decide can_withdraw. 404 for
    an unknown item; InvalidCursor for a cursor this listing did not write."""
    db = get_db()
    active = db.execute(select(SignatureTuningItem.active).where(SignatureTuningItem.id == item_id)).one_or_none()
    if active is None:
        raise HTTPException(status_code=404, detail=f"signature tuning item {item_id} does not exist")
    open_item = bool(active[0])

    statement = scoped_to_locations(
        select(SignatureTuningRequest.id, Alert.uuid.label("alert_uuid"), SignatureTuningRequest.signature_version,
               SignatureTuningRequest.user_id, User.username, SignatureTuningRequest.requested_at,
               SignatureTuningRequest.comment, SignatureTuningRequest.monitor,
               SignatureTuningRequest.monitor_reference, live_condition().label("live"))
        .join(SignatureTuningItem, SignatureTuningItem.id == SignatureTuningRequest.item_id)
        .outerjoin(Alert, Alert.id == SignatureTuningRequest.alert_id)
        .outerjoin(User, User.id == SignatureTuningRequest.user_id)
        .where(SignatureTuningRequest.item_id == item_id), node_scope_locations())
    if cursor is not None:
        statement = statement.where(SignatureTuningRequest.id > decode_cursor(cursor, lambda payload: int(payload["k"])))

    rows = db.execute(statement.order_by(SignatureTuningRequest.id).limit(limit + 1)).all()
    next_cursor = None
    if len(rows) > limit:
        rows = rows[:limit]
        next_cursor = encode_cursor(k=rows[-1].id)

    return TuningRequestPage(data=[TuningRequestRow(
        id=row.id, alert_uuid=row.alert_uuid, signature_version=row.signature_version, requested_by=row.username,
        requested_at=row.requested_at, comment=row.comment, monitor=row.monitor,
        monitor_reference=row.monitor_reference, live=bool(row.live),
        can_withdraw=may_write and open_item and may_withdraw(row.user_id, caller_user_id, may_withdraw_any))
        for row in rows], next_cursor=next_cursor)


#
# writes
#

def set_state(item_id: int, body: StateChange, auth: ApiAuthResult) -> TuningItem:
    try:
        change_state(item_id, body.state, auth, comment=body.comment, version=body.version)
    except (TuningNotFound, TuningConflict, InvalidTuningChange) as e:
        raise _errors(e) from e
    return get_item(item_id)


def withdraw(request_id: int, auth: ApiAuthResult, *, may_withdraw_any: bool) -> TuningItem:
    try:
        withdrawal = withdraw_request(request_id, auth, may_withdraw_any=may_withdraw_any,
                                      locations=node_scope_locations())
    except (TuningNotFound, TuningForbidden, TuningConflict) as e:
        raise _errors(e) from e
    return get_item(withdrawal.item_id)
