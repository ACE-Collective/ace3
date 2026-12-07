"""Persistence helpers shared by the worker daemon and synchronous-first
analysis-module probes.

Translating a :class:`ProbeOutcome` into a check-row update is the same logic
regardless of who called the probe — extracting it keeps the worker and the
analysis modules in lock-step on terminal-vs-retry decisions.
"""
from datetime import UTC, datetime
import json
import logging
from typing import Optional

from sqlalchemy import and_, select

from saq.database.model import ExternalRemediationCheck
from saq.database.pool import get_db
from saq.monitor import emit_monitor
from saq.monitor_definitions import MONITOR_EXTERNAL_CHECK_LOCK_LOST
from saq.remediation.external.types import (
    CheckResult,
    CheckStatus,
    ProbeOutcome,
    ProbeOutcomeKind,
)


def persist_probe_outcome(
    check_id: int,
    outcome: ProbeOutcome,
    *,
    retry_count: int,
    max_retries: int,
    error_streak: int = 0,
    now: Optional[datetime] = None,
    lock: Optional[str] = None,
) -> bool:
    """Apply a single probe attempt's outcome to the check row and append a
    history entry.

    ``retry_count`` (answered attempts) and ``error_streak`` (transient errors since the last
    answer) are the row's values BEFORE this attempt. An answer bumps ``retry_count`` and ends
    the streak; a transient error only lengthens the streak, so it moves the row neither along its
    backoff nor toward ``max_retries`` (see ``collector.retry_delay_seconds``). ``max_retries``
    errors in a row end the check ERROR. ``lock`` is the caller's lock on the row, None for a
    caller that holds none. Returns whether the row was written.
    """
    if now is None:
        now = datetime.now(UTC)

    kind = outcome.kind
    if kind is ProbeOutcomeKind.RATE_LIMITED:
        # the vendor never looked at the target, so this was not an attempt
        return release_check(check_id, outcome.message, lock=lock)

    next_retry_count = retry_count + 1
    next_error_streak = 0

    new_status: str
    new_result: Optional[str]
    events_json: Optional[str] = None
    last_error: Optional[str] = None
    result_message: Optional[str] = outcome.message

    if kind is ProbeOutcomeKind.FOUND_EVENTS:
        new_status = CheckStatus.COMPLETED.value
        new_result = CheckResult.CONFIRMED.value
        events_json = json.dumps(outcome.found_events)
    elif kind is ProbeOutcomeKind.NOT_FOUND:
        new_status = CheckStatus.COMPLETED.value
        new_result = CheckResult.NOT_FOUND.value
    elif kind is ProbeOutcomeKind.PENDING:
        if next_retry_count >= max_retries:
            # retries exhausted while still pending: terminal, same result as a
            # deadline expiry -- we gave up waiting, the events never appeared
            new_status = CheckStatus.COMPLETED.value
            new_result = CheckResult.EXPIRED.value
            result_message = f"retries exhausted after {next_retry_count} attempts"
        else:
            new_status = CheckStatus.NEW.value
            new_result = None
    elif kind is ProbeOutcomeKind.PERMANENT_ERROR:
        last_error = outcome.permanent_error
        new_status = CheckStatus.COMPLETED.value
        new_result = CheckResult.ERROR.value
    else:  # TRANSIENT_ERROR
        last_error = outcome.transient_error
        next_retry_count = retry_count
        next_error_streak = error_streak + 1
        if next_error_streak >= max_retries:
            new_status = CheckStatus.COMPLETED.value
            new_result = CheckResult.ERROR.value
            result_message = f"{next_error_streak} transient errors in a row"
        else:
            new_status = CheckStatus.NEW.value
            new_result = None

    update_values = dict(
        lock=None,
        lock_time=None,
        status=new_status,
        result=new_result,
        result_message=result_message,
        update_time=now,
        retry_count=next_retry_count,
        error_streak=next_error_streak,
    )
    if events_json is not None:
        update_values["events_json"] = events_json
    if last_error is not None:
        update_values["last_error"] = last_error

    return _write(check_id, update_values, lock, f"{kind.value} outcome")


def release_check(check_id: int, message: Optional[str], *, lock: Optional[str] = None) -> bool:
    """Unlock a check without counting an attempt.

    ``retry_count`` and ``update_time`` stay as they were, so the row is due again as soon as
    the collector looks: what delays the next call is the worker's rate-limit pause, not the
    row's backoff.
    """
    return _write(
        check_id,
        dict(lock=None, lock_time=None, status=CheckStatus.NEW.value, result_message=message),
        lock,
        "release",
    )


def finalize_superseded(
    check_id: int, reason: str, *, now: Optional[datetime] = None, lock: Optional[str] = None,
) -> bool:
    """Mark a check COMPLETED+SUPERSEDED without invoking the probe.

    Called by the worker when another probe (or ACE itself) has already
    confirmed remediation of the same target -- the email is gone, so this
    probe's vendor can never act on it and further polling is pure spend.
    """
    if now is None:
        now = datetime.now(UTC)

    written = _write(
        check_id,
        dict(
            lock=None,
            lock_time=None,
            status=CheckStatus.COMPLETED.value,
            result=CheckResult.SUPERSEDED.value,
            result_message=reason,
            update_time=now,
        ),
        lock,
        "supersession",
    )
    if written:
        logging.info("SUPERSEDED external_remediation_check.id=%d: %s", check_id, reason)
    return written


def finalize_expired(check_id: int, *, now: Optional[datetime] = None, lock: Optional[str] = None) -> bool:
    """Mark a check COMPLETED+EXPIRED without invoking the probe.

    Called by the worker when it picks up a row whose ``deadline`` has passed.
    """
    if now is None:
        now = datetime.now(UTC)

    written = _write(
        check_id,
        dict(
            lock=None,
            lock_time=None,
            status=CheckStatus.COMPLETED.value,
            result=CheckResult.EXPIRED.value,
            update_time=now,
        ),
        lock,
        "expiry",
    )
    if written:
        logging.info("EXPIRED external_remediation_check.id=%d", check_id)
    return written


def _owned_by(lock: Optional[str]):
    """Whether a caller holding ``lock`` (None: no lock) may write the row. The worker owns it while
    the row still has the lock the collector gave it; a caller with no lock owns it only while no
    worker holds it and it is unfinished."""
    if lock is not None:
        return ExternalRemediationCheck.lock == lock
    return and_(
        ExternalRemediationCheck.lock.is_(None),
        ExternalRemediationCheck.status != CheckStatus.COMPLETED.value,
    )


def _write(check_id: int, values: dict, lock: Optional[str], what: str) -> bool:
    """Write ``values`` to the check if the caller owns it, and say so when it does not."""
    written = get_db().execute(
        ExternalRemediationCheck.__table__.update()
        .values(**values)
        .where(ExternalRemediationCheck.id == check_id, _owned_by(lock))
    ).rowcount == 1
    get_db().commit()
    if not written:
        extra = {"check_id": check_id, "lock": lock}
        if lock is not None:
            _log_lost_lock(check_id, lock, what, extra)
        else:
            logging.info(f"external_remediation_check.id={check_id}: {what} not recorded: a worker holds the "
                         f"row or it is finished", extra=extra)
    return written


def _log_lost_lock(check_id: int, lock: str, what: str, extra: dict):
    """Say why a worker's write did not land. Only a row the collector handed to another holder means
    something is wrong; the row is read again here, on this rare path, to tell that from a finished one."""
    row = get_db().execute(
        select(ExternalRemediationCheck.lock, ExternalRemediationCheck.status, ExternalRemediationCheck.result)
        .where(ExternalRemediationCheck.id == check_id)
    ).one_or_none()
    get_db().commit()
    prefix = f"external_remediation_check.id={check_id}: {what} not recorded"
    if row is None:
        logging.info(f"{prefix}: the row was deleted", extra=extra)
    elif row.status == CheckStatus.COMPLETED.value:
        # e.g. CANCELLED by the disposition sweep while the worker was probing
        logging.info(f"{prefix}: the row was finished as {row.result} without it", extra=extra)
    else:
        # the collector took the row back after lock_timeout_seconds (#1213): its new holder decides it
        logging.warning(f"{prefix}: the row is no longer locked by {lock} but by {row.lock}",
                        extra={**extra, "holder": row.lock})
        emit_monitor(MONITOR_EXTERNAL_CHECK_LOCK_LOST, {"check_id": check_id, "lock": lock, "holder": row.lock})
