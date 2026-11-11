"""The read of a file observable's content for the AI API, under the limiter of the other lanes
(aceapi_ai/limited.py) in its own bucket."""

import codecs
import logging
import os
from typing import Literal

from fastapi import HTTPException, Request

from aceapi_ai.alerts.schemas import FileContent
from aceapi_ai.audit import audit_event
from aceapi_ai.limited import run_limited
from aceapi_v2.alerts import service as v2_service
from aceapi_v2.auth.schemas import ApiAuthResult
from saq.configuration.config import get_config
from saq.util.filesystem import is_path_under
from saq.util.ui import hexdump

logger = logging.getLogger(__name__)

# the limiter keys its counters by backend name; file content is its own bucket
FILE_CONTENT_LIMIT_NAME = "file_content"


def _decode_text(data: bytes, at_end: bool) -> tuple[str, int]:
    """(text, how many bytes of data it covers). A character the end of the range cuts in two is
    left for the next range, unless it is all the range holds, which would never move the offset."""
    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    text = decoder.decode(data, final=at_end)
    pending = len(decoder.getstate()[0])
    if data and pending == len(data):
        return data.decode("utf-8", errors="replace"), len(data)

    return text, len(data) - pending


def read_file_content(alert_uuid: str, observable_uuid: str, mode: Literal["text", "hex"], offset: int,
                      length: int) -> FileContent:
    file_observable = v2_service.resolve_alert_file(alert_uuid, observable_uuid)
    # the content goes to whoever holds the key, so a link extracted from an archive, or a path
    # recorded with ../ in it, must not lead out of the alert's files
    path = os.path.realpath(file_observable.path)
    if not is_path_under(path, file_observable.file_manager.file_dir) or not os.path.isfile(path):
        logger.warning("refusing to read file observable %s of alert %s: %s is not a file inside the alert",
                       observable_uuid, alert_uuid, path)
        raise HTTPException(status_code=404, detail="unknown file")

    with open(path, "rb") as fp:
        size = os.fstat(fp.fileno()).st_size
        if offset > size:
            raise HTTPException(status_code=416, detail=f"offset {offset} is past the end of the file ({size} bytes)")

        fp.seek(offset)
        data = fp.read(length)

    if mode == "text":
        content, length = _decode_text(data, offset + len(data) >= size)
    else:
        content, length = hexdump(data, offset), len(data)

    end = offset + length
    return FileContent(size=size, offset=offset, length=length, next_offset=end if end < size else None,
                       content=content)


async def get_file_content(alert_uuid: str, observable_uuid: str, mode: Literal["text", "hex"], offset: int,
                           length: int, auth: ApiAuthResult, request: Request) -> FileContent:
    fields = dict(alert_uuid=alert_uuid, observable_uuid=observable_uuid, mode=mode, offset=offset, length=length)
    limits = get_config().ai_api.file_content_limits
    result = await run_limited(FILE_CONTENT_LIMIT_NAME, limits, "file read", "file_content", auth, request,
                               lambda: read_file_content(alert_uuid, observable_uuid, mode, offset, length), **fields)
    audit_event("file_content", auth, request, **fields, size=result.size, returned=result.length, status=200)
    return result
