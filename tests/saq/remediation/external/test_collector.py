from datetime import datetime, timedelta, timezone
import logging

import pytest

from saq.database.model import ExternalRemediationCheck
from saq.database.pool import get_db
from saq.remediation.external.collector import (
    ExternalRemediationCheckCollector,
    build_work_item,
    retry_delay_seconds,
)
from saq.remediation.external.types import CheckResult, CheckStatus, ProbeOutcome
from saq.remediation.external.worker import ExternalRemediationCheckWorker
from tests.saq.remediation.external.conftest import FakeProbe, FakeProbeConfig


class CollectingListener:
    """Captures every work item the collector hands off."""
    def __init__(self):
        self.received = []

    def handle_request(self, work_item):
        self.received.append(work_item)

    def pending_ids(self) -> set[int]:
        # done with each item as soon as it has it
        return set()


@pytest.fixture
def collector_with_listener():
    collector = ExternalRemediationCheckCollector(
        lock_timeout_seconds=300,
        initial_retry_delay_seconds=60,
        max_retry_delay_seconds=3600,
    )
    listener = CollectingListener()
    collector.register_listener("fake_probe", listener)
    return collector, listener


@pytest.mark.integration
def test_collect_picks_up_new_row(make_check, collector_with_listener):
    collector, listener = collector_with_listener
    check = make_check()

    items = collector.collect_work_items()

    assert [w.id for w in items] == [check.id]
    db = get_db()
    db.refresh(check)
    assert check.status == CheckStatus.IN_PROGRESS.value
    assert check.lock is not None


@pytest.mark.integration
def test_collect_skips_locked_within_timeout(make_check, collector_with_listener):
    collector, _ = collector_with_listener
    make_check(
        lock="held-by-someone-else",
        lock_time=datetime.now(timezone.utc),
        status=CheckStatus.IN_PROGRESS.value,
    )

    items = collector.collect_work_items()
    assert items == []


@pytest.mark.integration
def test_collect_steals_timed_out_lock(make_check, collector_with_listener):
    collector, _ = collector_with_listener
    expired_lock_time = datetime.now(timezone.utc) - timedelta(seconds=collector.lock_timeout_seconds + 60)
    check = make_check(
        lock="abandoned-lock",
        lock_time=expired_lock_time,
        status=CheckStatus.IN_PROGRESS.value,
    )

    items = collector.collect_work_items()
    assert [w.id for w in items] == [check.id]


@pytest.mark.integration
def test_collect_respects_backoff(make_check, collector_with_listener):
    collector, _ = collector_with_listener
    # retry_count=1 -> required_delay = 60 * 2^1 = 120s. update_time 30s ago
    # is *inside* the window, so the row must NOT be picked up.
    make_check(
        retry_count=1,
        update_time=datetime.now(timezone.utc) - timedelta(seconds=30),
    )
    items = collector.collect_work_items()
    assert items == []


@pytest.mark.integration
def test_collect_uses_listener_backoff_delays(make_check):
    """The eligibility window comes from the registered listener's probe config
    (worker.get_backoff_delays), not the collector's fallback defaults."""
    from saq.remediation.external.worker import ExternalRemediationCheckWorker
    from tests.saq.remediation.external.conftest import FakeProbe, FakeProbeConfig

    collector = ExternalRemediationCheckCollector(
        lock_timeout_seconds=300,
        initial_retry_delay_seconds=60,
        max_retry_delay_seconds=3600,
    )
    worker = ExternalRemediationCheckWorker(
        FakeProbe(config=FakeProbeConfig(initial_delay_seconds=5, max_delay_seconds=60)))
    collector.register_listener("fake_probe", worker)

    # retry_count=1 -> probe-configured delay = 5 * 2^1 = 10s. The collector
    # default (60 * 2^1 = 120s) would skip this row; the probe's delay admits it.
    check = make_check(
        retry_count=1,
        update_time=datetime.now(timezone.utc) - timedelta(seconds=30),
    )
    items = collector.collect_work_items()
    assert [w.id for w in items] == [check.id]


@pytest.mark.integration
def test_collect_listener_delays_can_be_slower_than_defaults(make_check):
    from saq.remediation.external.worker import ExternalRemediationCheckWorker
    from tests.saq.remediation.external.conftest import FakeProbe, FakeProbeConfig

    collector = ExternalRemediationCheckCollector(
        lock_timeout_seconds=300,
        initial_retry_delay_seconds=60,
        max_retry_delay_seconds=3600,
    )
    worker = ExternalRemediationCheckWorker(
        FakeProbe(config=FakeProbeConfig(initial_delay_seconds=600, max_delay_seconds=7200)))
    collector.register_listener("fake_probe", worker)

    # retry_count=1 -> probe-configured delay = 600 * 2^1 = 1200s. The collector
    # default (120s) would admit a row updated 130s ago; the probe's delay must not.
    make_check(
        retry_count=1,
        update_time=datetime.now(timezone.utc) - timedelta(seconds=130),
    )
    assert collector.collect_work_items() == []


@pytest.mark.integration
def test_collect_includes_past_deadline_for_finalization(make_check, collector_with_listener):
    """Past-deadline rows must come through the collector so the worker can
    mark them EXPIRED — they can't be hidden from the loop."""
    collector, _ = collector_with_listener
    # inside its backoff window (retry_count=1 -> 120s), so only the deadline admits it
    expired = make_check(
        deadline=datetime.now(timezone.utc) - timedelta(minutes=1),
        retry_count=1,
        update_time=datetime.now(timezone.utc) - timedelta(seconds=30),
    )

    items = collector.collect_work_items()
    assert [w.id for w in items] == [expired.id]


@pytest.mark.integration
def test_build_work_item_decodes_context(make_check):
    row = make_check(
        context_json='{"recipient": "alice@example.com", "received_time": "2026-05-18T16:06:04+00:00"}',
    )

    work = build_work_item(row)

    assert work.context == {
        "recipient": "alice@example.com",
        "received_time": "2026-05-18T16:06:04+00:00",
    }


@pytest.mark.integration
def test_build_work_item_handles_null_context(make_check, caplog):
    """Legacy rows queued before context_json existed must not crash dispatch."""
    row = make_check(context_json=None)

    with caplog.at_level("WARNING"):
        work = build_work_item(row)

    assert work.context is None
    # a NULL column is the normal case, not an unparseable one
    assert not [rec for rec in caplog.records if rec.levelno >= logging.WARNING]


@pytest.mark.integration
def test_build_work_item_handles_malformed_context(make_check, caplog):
    """One row with bad context_json must not poison the queue."""
    row = make_check(context_json="not-json")

    with caplog.at_level("WARNING"):
        work = build_work_item(row)

    assert work.context is None
    assert any("unparseable context_json" in rec.message for rec in caplog.records)


@pytest.mark.integration
def test_build_work_item_handles_non_dict_context(make_check, caplog):
    row = make_check(context_json='["recipient", "alice@example.com"]')

    with caplog.at_level("WARNING"):
        work = build_work_item(row)

    assert work.context is None
    assert any("context_json is not a dict" in rec.message for rec in caplog.records)


@pytest.mark.integration
def test_collect_skips_check_still_queued_after_lock_timeout(make_check, db_alert):
    # the probe is behind: the row waits in its worker's queue past the lock timeout
    probe = FakeProbe(outcome_factory=lambda target: ProbeOutcome(not_found=True))
    worker = ExternalRemediationCheckWorker(probe)
    collector = ExternalRemediationCheckCollector(lock_timeout_seconds=0)
    collector.register_listener("fake_probe", worker)
    # the loops below remove the session the fixtures' rows belong to
    alert_uuid = db_alert.uuid
    check_id = make_check().id

    collector.start_single_threaded()
    collector.collection_loop()

    assert worker.work_queue.qsize() == 1

    worker.start_single_threaded()

    assert len(probe.calls) == 1
    check = get_db().get(ExternalRemediationCheck, check_id)
    assert check.status == CheckStatus.COMPLETED.value
    assert check.result == CheckResult.NOT_FOUND.value
    # finished, it is not collected again, and a new check is
    new_check_id = make_check(alert_uuid=alert_uuid).id
    assert [item.id for item in collector.collect_work_items()] == [new_check_id]


@pytest.mark.unit
@pytest.mark.parametrize("retry_count, error_streak, expected", [
    (0, 0, 15),      # answered nothing yet
    (3, 0, 120),     # doubles with each answer: 15 * 2^3
    (9, 0, 7200),    # capped
    (3, 1, 15),      # an error retries at the initial delay, wherever the row's backoff stood
    (9, 1, 15),
    (3, 2, 30),      # errors in a row double among themselves
    (0, 20, 7200),   # and are capped too
])
def test_retry_delay_follows_answers_and_errors_apart(retry_count, error_streak, expected):
    assert retry_delay_seconds(retry_count, error_streak, 15, 7200) == expected


@pytest.mark.unit
@pytest.mark.parametrize("retry_count, error_streak, expected", [
    (3, 6, 15),      # once the probe answers again, an error is retried at the initial delay
    (3, 0, 120),     # and an answered row keeps its own backoff
])
def test_retry_delay_after_the_probe_answers_again(retry_count, error_streak, expected):
    assert retry_delay_seconds(retry_count, error_streak, 15, 7200, probe_answered_since=True) == expected


@pytest.mark.integration
def test_collect_retries_an_errored_row_at_the_error_delay(make_check, collector_with_listener):
    collector, _ = collector_with_listener
    # four answers put this row 60 * 2^4 = 960s out; one error since brings it back to 60s
    check = make_check(retry_count=4, error_streak=1,
                       update_time=datetime.now(timezone.utc) - timedelta(seconds=90))

    assert [w.id for w in collector.collect_work_items()] == [check.id]


@pytest.mark.integration
def test_collect_backs_off_errors_in_a_row(make_check, collector_with_listener):
    collector, _ = collector_with_listener
    # the third error in a row waits 60 * 2^2 = 240s
    make_check(retry_count=0, error_streak=3,
               update_time=datetime.now(timezone.utc) - timedelta(seconds=90))

    assert collector.collect_work_items() == []


class AnsweredListener(CollectingListener):
    """A probe's worker as the collector sees it: its delays and when its vendor last answered."""
    def __init__(self, last_answer_at):
        super().__init__()
        self._last_answer_at = last_answer_at

    def get_backoff_delays(self):
        return (60, 3600)

    def last_answer_at(self):
        return self._last_answer_at


@pytest.mark.integration
def test_collect_retries_errored_rows_once_their_probe_answers_again(make_check):
    """A row that failed through an outage is not left waiting out its error backoff (up to the
    cap) once the vendor answers any row: it is due at the initial delay after its last error."""
    collector = ExternalRemediationCheckCollector(lock_timeout_seconds=300)
    worker = ExternalRemediationCheckWorker(FakeProbe(
        config=FakeProbeConfig(initial_delay_seconds=60, max_delay_seconds=3600),
        outcome_factory=lambda t: ProbeOutcome(pending=True)))
    collector.register_listener("fake_probe", worker)
    # the sixth error in a row waits 60 * 2^5 = 1920s
    errored = make_check(error_streak=6, update_time=datetime.now(timezone.utc) - timedelta(seconds=90))
    assert collector.collect_work_items() == []

    answered = make_check(status=CheckStatus.IN_PROGRESS.value, lock="collector-lock",
                          lock_time=datetime.now(timezone.utc))
    worker.process(build_work_item(answered))

    assert [w.id for w in collector.collect_work_items()] == [errored.id]


@pytest.mark.integration
def test_collect_ignores_an_answer_older_than_the_rows_last_error(make_check):
    collector = ExternalRemediationCheckCollector(lock_timeout_seconds=300)
    last_error = datetime.now(timezone.utc) - timedelta(seconds=90)
    collector.register_listener("fake_probe", AnsweredListener(last_error - timedelta(seconds=1)))
    make_check(error_streak=6, update_time=last_error)

    assert collector.collect_work_items() == []
