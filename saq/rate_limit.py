"""Rate limits on calls to an outside service that hold across every ACE process and node.

A vendor's limit is per customer, and ACE calls it from many engine workers, services and nodes,
so the count lives in Redis (REDIS_DB_RATE_LIMIT), under keys namespaced by the limit's name:

* take_slot() -- one of ``budget`` calls in a sliding window of ``window_seconds``;
* pause() -- hold every caller back for a while, after the vendor refused a call (a 429's
  Retry-After). take_slot() waits out a running pause before it gives out a slot.

Neither waits: take_slot() returns how long to wait, and the caller decides how (delay the
analysis, pause a probe). Each caller states with ``fail_open`` what happens while Redis is down.
"""

import logging
import math
import threading
import time
import uuid

import redis

from saq.constants import REDIS_DB_RATE_LIMIT
from saq.error.reporting import log_peer_unavailable
from saq.redis_client import get_redis_connection

# PTTL of a running pause, else trim the window and take a slot if one is free. Returns the
# milliseconds to wait, 0 when a slot was taken. KEYS: slots, paused. ARGV: now, window, budget, token
_TAKE_SLOT_SCRIPT = """
local paused = redis.call('PTTL', KEYS[2])
if paused > 0 then return paused end
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now - window)
if redis.call('ZCARD', KEYS[1]) >= tonumber(ARGV[3]) then
    local oldest = redis.call('ZRANGE', KEYS[1], 0, 0, 'WITHSCORES')
    return math.max(1, math.ceil((tonumber(oldest[2]) + window - now) * 1000))
end
redis.call('ZADD', KEYS[1], now, ARGV[4])
redis.call('EXPIRE', KEYS[1], math.ceil(window * 2))
return 0
"""

_lock = threading.Lock()
_connection = None
_take_slot_script = None


def _redis():
    global _connection, _take_slot_script
    with _lock:
        if _connection is None:
            _connection = get_redis_connection(REDIS_DB_RATE_LIMIT)
            _take_slot_script = _connection.register_script(_TAKE_SLOT_SCRIPT)
        return _connection, _take_slot_script


def reset_connection() -> None:
    """Drop the cached Redis connection, so the next call opens one (the test suite's reset)."""
    global _connection, _take_slot_script
    with _lock:
        _connection = None
        _take_slot_script = None


def _keys(name: str) -> list[str]:
    return [f"rate_limit:{name}:slots", f"rate_limit:{name}:paused"]


def _log_failure(e: Exception, name: str, what: str) -> None:
    context = f"rate limit {name} {what} (redis)"
    extra = {"rate_limit": name}
    if not log_peer_unavailable(e, context, unreachable=(redis.ConnectionError, redis.TimeoutError), extra=extra):
        logging.exception(f"{context} failed: {e}", extra=extra)


def take_slot(name: str, budget: int, window_seconds: float, *, fail_open: bool) -> float:
    """Take one of the ``budget`` calls ``name`` allows in any ``window_seconds``. Returns 0 when a
    slot was taken, else the seconds until one frees up or a running pause ends; the caller makes
    the call only on 0, and asks again after the wait.

    Without Redis no window is shared by every process: ``fail_open`` lets the call go ahead (0),
    which suits a vendor whose own limit still holds; otherwise the caller waits a window."""
    if budget < 1 or window_seconds <= 0:
        raise ValueError(f"rate limit {name}: budget {budget} in {window_seconds}s allows no call")
    try:
        _, script = _redis()
        wait_ms = script(keys=_keys(name), args=[time.time(), window_seconds, budget, str(uuid.uuid4())])
    except Exception as e:
        _log_failure(e, name, "slot")
        return 0.0 if fail_open else float(window_seconds)
    return int(wait_ms) / 1000.0


def pause(name: str, seconds: float) -> None:
    """Hold back every take_slot() of ``name`` for ``seconds`` (a later, shorter pause shortens it).
    A Redis failure is logged, never raised: a pause Redis did not record only means other
    processes are refused too."""
    if not math.isfinite(seconds) or seconds <= 0:
        raise ValueError(f"rate limit {name}: cannot pause for {seconds}s")
    try:
        connection, _ = _redis()
        connection.set(_keys(name)[1], "1", px=max(1, math.ceil(seconds * 1000)))
    except Exception as e:
        _log_failure(e, name, "pause")
