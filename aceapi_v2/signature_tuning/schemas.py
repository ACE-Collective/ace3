"""Wire schemas for the signature tuning queue (/signatures/tuning, docs/SIGNATURE_TUNING.md)."""

from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, Field

TuningStateName = Literal["open", "in_progress", "tuned", "declined"]


class TuningItem(BaseModel):
    """One signature in the queue, with the requests that arrived while it was open. Timestamps
    are UTC."""

    id: int
    signature_uuid: str
    signature_family: Optional[str] = Field(
        default=None, description="yara, hunt, observable_modifier or builtin, from the detection that opened it")
    state: TuningStateName
    opened_at: datetime
    last_requested_at: datetime = Field(description="when the last request joined it")
    updated_at: datetime = Field(description="when the item last changed; the changed_since key. A request going "
                                             "dead because its alert was re-dispositioned does not move it")
    closed_at: Optional[datetime] = None
    closed_by: Optional[str] = Field(default=None, description="the username of whoever closed it")
    live_requests: int = Field(description="its requests whose alert's disposition is still in the FP class, and "
                                           "its monitors' requests while it is open")
    total_requests: int
    versions: list[str] = Field(description="the distinct signature versions requested")
    resolution_version: Optional[str] = Field(default=None, description="the version it was tuned at")
    resolution_comment: Optional[str] = None


class TuningItemPage(BaseModel):
    data: list[TuningItem]
    next_cursor: Optional[str] = Field(
        default=None,
        description="pass as ?cursor= with the same filters for the next page; null on the last page")


# the CSV export's columns, in order; versions are joined with ","
TUNING_ITEM_CSV_FIELDS = tuple(TuningItem.model_fields)


class TuningRequestRow(BaseModel):
    """One analyst's request that the item's signature be tuned because of one alert, or one
    monitor's request with no alert."""

    id: int
    alert_uuid: Optional[str] = Field(default=None, description="the alert it was requested on; null for a monitor's")
    signature_version: str = Field(description="the version that fired on the alert, or that the monitor saw")
    requested_by: Optional[str] = Field(default=None, description="the requester's username; null once deleted")
    requested_at: datetime
    comment: Optional[str] = Field(
        default=None, description="the disposition comment, if there was one, or the monitor's evidence")
    monitor: Optional[str] = Field(default=None, description="the monitor that asked; null for an analyst's request")
    monitor_reference: Optional[str] = Field(
        default=None, description="what the monitor saw; it asks once per reference while the item is open")
    live: bool = Field(description="the alert's disposition is still in the FP class; a monitor's request is live "
                                   "while its item is open")
    can_withdraw: bool = Field(description="whether the caller may withdraw this request now")


class TuningRequestPage(BaseModel):
    data: list[TuningRequestRow]
    next_cursor: Optional[str] = Field(
        default=None, description="pass as ?cursor= for the next page; null on the last page")


class StateChange(BaseModel):
    state: TuningStateName
    comment: Optional[str] = Field(
        default=None, max_length=65535,
        description="why it was tuned or declined; only with tuned or declined")
    version: Optional[str] = Field(
        default=None, max_length=64,
        description="the version the signature was tuned at (for a git-backed signature, the commit); only with tuned")
