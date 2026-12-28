import json
from enum import Enum
from typing import Optional

from saq.logging import utf8_safe
from saq.util.strings import decode_ascii_hex, decode_base64


class DecoderType(Enum):
    BASE64 = "base64"
    ASCII_HEX = "ascii_hex"

def decode_value(value: str, decoder: DecoderType) -> bytes:
    if decoder == DecoderType.BASE64:
        return decode_base64(value)
    elif decoder == DecoderType.ASCII_HEX:
        return decode_ascii_hex(value)
    else:
        raise ValueError(f"Invalid decoder: {decoder}")


def decode_json_line(line: str, source: str) -> Optional[str]:
    """The text of the one value a line of JSON holds, or None when that is null or blank.

    An object that holds a single value stands for it, at any depth, because a query that encodes a
    field writes the field's name too: {"ip":"10.0.0.1"}, or {"client":{"ip":"10.0.0.1"}} for client.ip.

    Raises ValueError for any other line. Its text names only source, never the line: ErrorReportHandler
    writes a report for each different text.
    """
    if not line.strip():
        return None

    try:
        # these keep the text the query wrote: 1.50 and 1e5 would come back as 1.5 and 100000.0
        value = json.loads(line, parse_int=str, parse_float=str, parse_constant=str)
    except (ValueError, RecursionError) as e:
        raise ValueError(f"{source} has a line that is not one JSON value") from e

    while isinstance(value, dict) and len(value) == 1:
        value, = value.values()

    if value is None or value == {}:
        return None

    if isinstance(value, bool):
        # str() would write True
        return json.dumps(value)

    if not isinstance(value, str):
        raise ValueError(f"{source} has a line that is not one JSON value")

    # JSON can escape half of a surrogate pair, and UTF-8 cannot encode the string that makes
    return utf8_safe(value) if value.strip() else None
