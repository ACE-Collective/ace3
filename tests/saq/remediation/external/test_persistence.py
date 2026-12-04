import logging
from datetime import UTC, datetime

import pytest

from saq.database.pool import get_db
from saq.monitor import enable_monitor_cache, get_emitter
from saq.remediation.external.persistence import (
    finalize_expired,
    finalize_superseded,
    persist_probe_outcome,
    release_check,
)
from saq.remediation.external.types import CheckResult, CheckStatus, ProbeOutcome

WORKER_LOCK = "11111111-1111-1111-1111-111111111111"
LOCK_LOST_MONITOR = "remediation.external_check_lock_lost"
LOCKED = dict(status=CheckStatus.IN_PROGRESS.value, lock=WORKER_LOCK, lock_time=datetime(2026, 12, 1, 12, 0, 0))

# each way of finishing a check, called as the caller holding ``lock`` (None: an analysis module)
WRITES = {
    "persist_probe_outcome": lambda check, lock: persist_probe_outcome(
        check.id, ProbeOutcome(not_found=True), retry_count=check.retry_count, max_retries=3, lock=lock),
    "release_check": lambda check, lock: release_check(check.id, "released", lock=lock),
    "finalize_superseded": lambda check, lock: finalize_superseded(check.id, "superseded", lock=lock),
    "finalize_expired": lambda check, lock: finalize_expired(check.id, lock=lock),
}


def _reloaded(check):
    get_db().expire_all()
    get_db().refresh(check)
    return check


@pytest.mark.integration
@pytest.mark.parametrize("write", WRITES)
def test_the_worker_holding_the_lock_finishes_the_check(make_check, write):
    check = make_check(**LOCKED)

    assert WRITES[write](check, WORKER_LOCK) is True

    assert _reloaded(check).lock is None


@pytest.mark.integration
@pytest.mark.parametrize("write", WRITES)
def test_a_worker_whose_lock_was_taken_back_writes_nothing_and_says_so(make_check, write, caplog):
    # the collector re-locked the row after lock_timeout_seconds: it belongs to its new holder now
    check = make_check(**LOCKED)

    enable_monitor_cache()
    stale_lock = "22222222-2222-2222-2222-222222222222"

    with caplog.at_level(logging.WARNING):
        assert WRITES[write](check, stale_lock) is False

    check = _reloaded(check)
    assert (check.status, check.lock, check.result) == (CheckStatus.IN_PROGRESS.value, WORKER_LOCK, None)
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert warnings and str(check.id) in warnings[0].getMessage()
    # repeated, this means lock_timeout_seconds is shorter than the queue's latency (#1213)
    assert get_emitter().cache[LOCK_LOST_MONITOR].value == {
        "check_id": check.id, "lock": stale_lock, "holder": WORKER_LOCK}


@pytest.mark.integration
@pytest.mark.parametrize("write", WRITES)
def test_a_worker_whose_check_was_cancelled_writes_nothing_and_no_warning(make_check, write, caplog):
    # the disposition sweep finished the row while the worker was probing it: nothing is wrong
    check = make_check(status=CheckStatus.COMPLETED.value, result=CheckResult.CANCELLED.value)
    enable_monitor_cache()

    with caplog.at_level(logging.INFO):
        assert WRITES[write](check, WORKER_LOCK) is False

    check = _reloaded(check)
    assert (check.status, check.result) == (CheckStatus.COMPLETED.value, CheckResult.CANCELLED.value)
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert any(str(check.id) in r.getMessage() and "CANCELLED" in r.getMessage() for r in caplog.records)
    assert LOCK_LOST_MONITOR not in get_emitter().cache


@pytest.mark.integration
@pytest.mark.parametrize("write", WRITES)
def test_a_caller_without_the_lock_cannot_finish_a_check_a_worker_holds(make_check, write, caplog):
    # an analysis module's verdict, written while the daemon probes the same row, would be
    # overwritten by the worker's own outcome a moment later, or overwrite it
    check = make_check(**LOCKED)

    with caplog.at_level(logging.INFO):
        assert WRITES[write](check, None) is False

    check = _reloaded(check)
    assert (check.status, check.lock, check.result) == (CheckStatus.IN_PROGRESS.value, WORKER_LOCK, None)
    assert str(check.id) in caplog.text


@pytest.mark.integration
@pytest.mark.parametrize("write", WRITES)
def test_a_caller_without_the_lock_cannot_reopen_a_finished_check(make_check, write):
    check = make_check(status=CheckStatus.COMPLETED.value, result=CheckResult.CONFIRMED.value)

    assert WRITES[write](check, None) is False

    check = _reloaded(check)
    assert (check.status, check.result) == (CheckStatus.COMPLETED.value, CheckResult.CONFIRMED.value)


@pytest.mark.integration
def test_an_analysis_module_finishes_a_check_no_worker_holds(make_check):
    check = make_check()

    assert persist_probe_outcome(check.id, ProbeOutcome(not_found=True), retry_count=0, max_retries=3,
                                 now=datetime.now(UTC)) is True

    check = _reloaded(check)
    assert (check.status, check.result) == (CheckStatus.COMPLETED.value, CheckResult.NOT_FOUND.value)
