"""The signature tuning queue router for ACE API v2, at /signatures/tuning (docs/SIGNATURE_TUNING.md).

Analysts fill the queue from the disposition dialog; an external process works it here. Items are
read with signature:read and their state changed with signature:tune. An item's requests name
alerts and carry analysts' comments, so reading them also needs alert:read and they are scoped to
the alerts this node shows. A request is withdrawn with alert:write, the permission that made it,
by its requester or a holder of signature:tune.
"""

from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Security
from sqlalchemy.ext.asyncio import AsyncSession

from aceapi_v2.auth.schemas import ApiAuthResult
from aceapi_v2.common.listing import (
    LISTING_MAX_PAGE_SIZE,
    csv_response,
    ndjson_response,
    parse_timezone,
    run_listing,
    start_export,
)
from aceapi_v2.database import get_async_session
from aceapi_v2.dependencies import get_current_auth, holds_permission, require_permission
from aceapi_v2.responses import CsvStreamResponse, NdjsonStreamResponse
from aceapi_v2.signature_tuning import service
from aceapi_v2.signature_tuning.schemas import StateChange, TuningItem, TuningItemPage, TuningRequestPage
from aceapi_v2.sync import run_db_in_thread

router = APIRouter(dependencies=[Security(get_current_auth)])

ReadAuth = Annotated[ApiAuthResult, Depends(require_permission("signature", "read"))]
AlertReadAuth = Annotated[ApiAuthResult, Depends(require_permission("alert", "read"))]
TuneAuth = Annotated[ApiAuthResult, Depends(require_permission("signature", "tune"))]
WithdrawAuth = Annotated[ApiAuthResult, Depends(require_permission("alert", "write"))]
SessionParam = Annotated[AsyncSession, Depends(get_async_session)]

FilterParam = Annotated[list[str], Query(
    default_factory=list,
    description="a filter in the share-link encoding (`[!]slug:v1,v2`) with the signature tuning screen's slugs: "
                "signature, family, state, has_live_requests, last_requested, closed; repeat for more. Filters are "
                "ANDed, the values of one ORed. With none, the open and in-progress items with a live request.")]
ChangedSinceParam = Annotated[datetime | None, Query(
    description="only items that changed at or after this time (UTC if no offset is given); the pages are then in "
                "(updated_at, id) order. At-least-once: pass the time the previous pull started. A request going "
                "dead when its alert is re-dispositioned does not change its item")]
TimezoneParam = Annotated[str, Query(description="the timezone relative date filters (`-7d`, `@d`) resolve in")]
CursorParam = Annotated[str | None, Query(description="the next_cursor of the previous page")]
LimitParam = Annotated[int, Query(ge=1, le=LISTING_MAX_PAGE_SIZE)]


async def _prepare_listing(f: list[str], changed_since: datetime | None, tz: str) -> service.ItemListing:
    return await run_listing(service.prepare_item_listing, f, changed_since=changed_since, tz=parse_timezone(tz))


@router.get("/items", response_model=TuningItemPage)
# the Signatures -> Tuning page's list controller (filter_list_page.js) asks for {api}/
@router.get("/items/", response_model=TuningItemPage, include_in_schema=False)
async def list_items(auth: ReadAuth, f: FilterParam, changed_since: ChangedSinceParam = None,
                     tz: TimezoneParam = "UTC", cursor: CursorParam = None,
                     limit: LimitParam = 100) -> TuningItemPage:
    """The queue's items by id, with their live and total request counts. Follow next_cursor, with
    the same filters, until it is null."""
    listing = await _prepare_listing(f, changed_since, tz)
    rows, next_cursor = await run_listing(service.fetch_item_page, listing, cursor, limit)
    return TuningItemPage(data=rows, next_cursor=next_cursor)


@router.get("/items/export/ndjson", response_class=NdjsonStreamResponse)
async def export_items_ndjson(auth: ReadAuth, f: FilterParam, changed_since: ChangedSinceParam = None,
                              tz: TimezoneParam = "UTC") -> NdjsonStreamResponse:
    """Stream every item the listing matches as NDJSON, one TuningItem per line."""
    listing = await _prepare_listing(f, changed_since, tz)
    export = await start_export(service.fetch_item_page, listing, what="signature tuning")
    return ndjson_response(export, "signature-tuning.ndjson")


@router.get("/items/export/csv", response_class=CsvStreamResponse)
async def export_items_csv(auth: ReadAuth, f: FilterParam, changed_since: ChangedSinceParam = None,
                           tz: TimezoneParam = "UTC") -> CsvStreamResponse:
    """Stream every item the listing matches as CSV (versions joined with ",")."""
    listing = await _prepare_listing(f, changed_since, tz)
    export = await start_export(service.fetch_item_page, listing, what="signature tuning")
    return csv_response(export, service.item_rows_to_csv, "signature-tuning.csv")


@router.get("/items/{item_id}", response_model=TuningItem)
async def get_item(item_id: int, auth: ReadAuth) -> TuningItem:
    """One item; 404 when it doesn't exist."""
    return await run_db_in_thread(service.get_item, item_id)


@router.get("/items/{item_id}/requests", response_model=TuningRequestPage)
async def list_requests(item_id: int, auth: ReadAuth, _alert_read: AlertReadAuth, session: SessionParam,
                        cursor: CursorParam = None, limit: LimitParam = 100) -> TuningRequestPage:
    """The item's requests on the alerts this node shows and its monitors' requests (alert_uuid
    null), oldest first, each with whether it is live (its alert is still FP, or for a monitor's,
    the item is open) and whether the caller may withdraw it now (can_withdraw). 404 for an unknown
    item."""
    may_write = await holds_permission(session, auth, "alert", "write")
    may_withdraw_any = await holds_permission(session, auth, "signature", "tune")
    return await run_listing(service.list_requests, item_id, cursor, limit, caller_user_id=auth.auth_user_id,
                             may_write=may_write, may_withdraw_any=may_withdraw_any)


@router.post("/items/{item_id}/state", response_model=TuningItem)
async def set_state(item_id: int, body: StateChange, auth: TuneAuth) -> TuningItem:
    """Move an item along *Item states*: open -> in_progress, tuned or declined; in_progress -> open,
    tuned or declined. 404 for an unknown item, 409 for any other transition (tuned and declined are
    final), 422 for a comment on a transition to open or in_progress, or a version on one other than
    tuned. Returns the item as it is afterwards."""
    return await run_db_in_thread(service.set_state, item_id, body, auth)


@router.delete("/requests/{request_id}", response_model=TuningItem)
async def withdraw_request(request_id: int, auth: WithdrawAuth, session: SessionParam) -> TuningItem:
    """Withdraw a request: its requester may, and so may a holder of signature:tune. 403 for anyone
    else, 404 for an unknown request or one on an alert this node doesn't show, 409 when its item is
    closed. An item left with no requests is declined. Returns the item as it is afterwards."""
    may_withdraw_any = await holds_permission(session, auth, "signature", "tune")
    return await run_db_in_thread(service.withdraw, request_id, auth, may_withdraw_any=may_withdraw_any)
