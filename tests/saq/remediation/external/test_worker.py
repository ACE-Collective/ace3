import json
import logging
from datetime import datetime, timedelta, timezone
from threading import Event

import pytest

from saq.database.model import ExternalRemediationCheck
from saq.database.pool import get_db
from saq.remediation.external.types import (
    CheckResult,
    CheckStatus,
    CheckWorkItem,
    ProbeOutcome,
)
from saq.remediation.external.worker import MAX_RATE_LIMIT_PAUSE_SECONDS, ExternalRemediationCheckWorker
from tests.saq.remediation.external.conftest import FakeProbe

# a row as the collector hands it to a worker: the worker's writes must carry this lock to land
COLLECTED = dict(status="IN_PROGRESS", lock="collector-lock", lock_time=datetime(2026, 12, 1, 12, 0, 0))


def _work_item_from(check, max_retries=3, context=None):
    return CheckWorkItem(
        id=check.id,
        probe_name=check.probe_name,
        observable_type=check.observable_type,
        observable_value=check.observable_value,
        alert_uuid=check.alert_uuid,
        retry_count=check.retry_count,
        error_streak=check.error_streak,
        max_retries=max_retries,
        deadline=check.deadline,
        context=context,
        lock=check.lock,
    )


@pytest.mark.integration
def test_worker_confirms_and_stores_events(make_check):
    events_payload = [
        {"source": "fake", "event_type": "auto_remediated", "timestamp": "2026-05-13T12:00:00Z",
         "description": "Auto-Remediated", "target": "alice@example.com"}
    ]
    probe = FakeProbe(outcome_factory=lambda t: ProbeOutcome(found_events=events_payload))
    worker = ExternalRemediationCheckWorker(probe)

    check = make_check()
    worker.process(_work_item_from(check))

    db = get_db()
    db.refresh(check)
    assert check.status == CheckStatus.COMPLETED.value
    assert check.result == CheckResult.CONFIRMED.value
    assert json.loads(check.events_json) == events_payload


@pytest.mark.integration
def test_worker_not_found_terminates(make_check):
    probe = FakeProbe(outcome_factory=lambda t: ProbeOutcome(not_found=True))
    worker = ExternalRemediationCheckWorker(probe)

    check = make_check()
    worker.process(_work_item_from(check))

    db = get_db()
    db.refresh(check)
    assert check.status == CheckStatus.COMPLETED.value
    assert check.result == CheckResult.NOT_FOUND.value


@pytest.mark.integration
def test_worker_pending_re_queues(make_check):
    probe = FakeProbe(outcome_factory=lambda t: ProbeOutcome(pending=True, message="no events yet"))
    worker = ExternalRemediationCheckWorker(probe)

    check = make_check()
    worker.process(_work_item_from(check))

    db = get_db()
    db.refresh(check)
    # PENDING bounces the row back to NEW so the collector can pick it up
    # again after the backoff window. retry_count is bumped so the next
    # backoff is larger.
    assert check.status == CheckStatus.NEW.value
    assert check.result is None
    assert check.retry_count == 1


@pytest.mark.integration
def test_worker_pending_exhausts_retries_and_terminates(make_check):
    """A row that is still PENDING when it uses its last retry finalizes as
    COMPLETED+EXPIRED instead of polling on until its deadline."""
    probe = FakeProbe(outcome_factory=lambda t: ProbeOutcome(pending=True, message="no events yet"))
    worker = ExternalRemediationCheckWorker(probe)

    # retry_count 1 of max 2: this attempt bumps it to 2 == max_retries -> terminal
    check = make_check(retry_count=1, max_retries=2)
    worker.process(_work_item_from(check, max_retries=2))

    db = get_db()
    db.refresh(check)
    assert check.status == CheckStatus.COMPLETED.value
    assert check.result == CheckResult.EXPIRED.value
    assert check.retry_count == 2
    assert "retries exhausted" in check.result_message


@pytest.mark.integration
def test_worker_transient_error_counts_an_error_not_an_attempt(make_check, caplog):
    """A failed call is not an answer: it leaves the answered attempts, and with them the row's
    place on its backoff, where they were."""
    probe = FakeProbe(outcome_factory=lambda t: ProbeOutcome(transient_error="boom"))
    worker = ExternalRemediationCheckWorker(probe)

    check = make_check(retry_count=3, max_retries=40, **COLLECTED)
    with caplog.at_level(logging.WARNING):
        worker.process(_work_item_from(check, max_retries=40))
    db = get_db()
    db.refresh(check)
    assert (check.status, check.last_error) == (CheckStatus.NEW.value, "boom")
    assert (check.retry_count, check.error_streak) == (3, 1)
    [record] = [r for r in caplog.records if "errors in a row" in r.getMessage()]
    assert "(1/40 errors in a row)" in record.getMessage()


@pytest.mark.integration
def test_worker_answer_after_errors_ends_the_streak(make_check):
    probe = FakeProbe(outcome_factory=lambda t: ProbeOutcome(pending=True))
    worker = ExternalRemediationCheckWorker(probe)

    check = make_check(retry_count=3, error_streak=4, max_retries=40, **COLLECTED)
    worker.process(_work_item_from(check, max_retries=40))
    db = get_db()
    db.refresh(check)
    assert (check.status, check.retry_count, check.error_streak) == (CheckStatus.NEW.value, 4, 0)


@pytest.mark.integration
def test_worker_transient_errors_terminate_after_max_retries_in_a_row(make_check, caplog):
    probe = FakeProbe(outcome_factory=lambda t: ProbeOutcome(transient_error="boom"))
    worker = ExternalRemediationCheckWorker(probe)

    # the 2nd error in a row of a row allowed 2 ends it, however many answers it had
    check = make_check(retry_count=5, error_streak=1, max_retries=2, **COLLECTED)
    with caplog.at_level(logging.INFO):
        worker.process(_work_item_from(check, max_retries=2))
    db = get_db()
    db.refresh(check)
    assert (check.status, check.result) == (CheckStatus.COMPLETED.value, CheckResult.ERROR.value)
    assert (check.retry_count, check.error_streak) == (5, 2)
    assert check.result_message == "2 transient errors in a row"
    # the attempt says how many errors came before it, and the last one says the check is over
    assert any(r.getMessage().startswith("STARTED") and "1 error(s) in a row" in r.getMessage()
               for r in caplog.records)
    [record] = [r for r in caplog.records if "errors in a row" in r.getMessage()]
    assert "(2/2 errors in a row, giving up: the check ends ERROR)" in record.getMessage()
    assert (record.check_id, record.alert_uuid, record.error_streak) == (check.id, check.alert_uuid, 2)


@pytest.mark.integration
@pytest.mark.parametrize("outcome, answered", [
    (ProbeOutcome(pending=True), True),
    (ProbeOutcome(not_found=True), True),
    (ProbeOutcome(found_events=[{"source": "fake", "event_type": "auto_remediated",
                                 "timestamp": "2026-05-13T12:00:00Z", "description": "Auto-Remediated",
                                 "target": "alice@example.com"}]), True),
    (ProbeOutcome(transient_error="boom"), False),
    (ProbeOutcome(permanent_error="bad request"), False),
])
def test_worker_records_when_its_probe_last_answered(make_check, outcome, answered):
    worker = ExternalRemediationCheckWorker(FakeProbe(outcome_factory=lambda t: outcome))
    check = make_check(max_retries=40, **COLLECTED)

    before = datetime.now(timezone.utc)
    worker.process(_work_item_from(check, max_retries=40))

    last_answer_at = worker.last_answer_at()
    if answered:
        assert last_answer_at is not None and last_answer_at >= before
    else:
        assert last_answer_at is None


@pytest.mark.integration
def test_worker_permanent_error_terminates_without_retries(make_check):
    """A permanent error finalizes the row as COMPLETED+ERROR on the first
    attempt, even with retries still available."""
    probe = FakeProbe(outcome_factory=lambda t: ProbeOutcome(
        permanent_error="read timeout", message="query timed out"))
    worker = ExternalRemediationCheckWorker(probe)

    check = make_check(retry_count=0, max_retries=30)
    worker.process(_work_item_from(check, max_retries=30))

    db = get_db()
    db.refresh(check)
    assert check.status == CheckStatus.COMPLETED.value
    assert check.result == CheckResult.ERROR.value
    assert check.retry_count == 1
    assert check.last_error == "read timeout"


@pytest.mark.integration
def test_worker_expired_does_not_call_probe(make_check):
    """Past-deadline rows are finalized without ever invoking the probe."""
    probe = FakeProbe(outcome_factory=lambda t: pytest.fail("probe must not be called"))
    worker = ExternalRemediationCheckWorker(probe)

    check = make_check(deadline=datetime.now(timezone.utc) - timedelta(seconds=1), **COLLECTED)
    worker.process(_work_item_from(check))

    db = get_db()
    db.refresh(check)
    assert check.status == CheckStatus.COMPLETED.value
    assert check.result == CheckResult.EXPIRED.value
    assert check.lock is None
    assert probe.calls == []


@pytest.mark.integration
def test_worker_forwards_context_to_probe(make_check):
    """Context attached to the work item must reach the probe so daemon-side
    re-polls see the same enrichment the sync analyzer provided."""
    probe = FakeProbe(outcome_factory=lambda t: ProbeOutcome(pending=True))
    worker = ExternalRemediationCheckWorker(probe)

    check = make_check()
    context = {"recipient": "alice@example.com",
               "received_time": "2026-05-18T16:06:04+00:00"}
    worker.process(_work_item_from(check, context=context))

    assert len(probe.calls) == 1
    assert probe.calls[0].context == context


@pytest.mark.integration
def test_worker_handles_probe_exception_as_transient(make_check):
    def boom(_target):
        raise RuntimeError("kaboom")
    probe = FakeProbe(outcome_factory=boom)
    worker = ExternalRemediationCheckWorker(probe)

    check = make_check(retry_count=0, max_retries=3)
    worker.process(_work_item_from(check, max_retries=3))
    db = get_db()
    db.refresh(check)
    # Treated as a transient error: row goes back to NEW, last_error captured.
    assert check.status == CheckStatus.NEW.value
    assert check.last_error and "RuntimeError" in check.last_error


@pytest.mark.integration
def test_worker_superseded_by_sibling_probe_confirmation(make_check):
    """A pending row finalizes SUPERSEDED without a probe call when another
    probe confirmed remediation of the same target longer ago than the grace
    window."""
    probe = FakeProbe()  # grace 1800s from FakeProbeConfig
    worker = ExternalRemediationCheckWorker(probe)

    value = "<superseded-1@example.com>|alice@example.com"
    make_check(probe_name="other_probe", observable_value=value,
               status="COMPLETED", result=CheckResult.CONFIRMED.value,
               update_time=datetime.now(timezone.utc) - timedelta(hours=2))
    check = make_check(observable_value=value, **COLLECTED)

    worker.process(_work_item_from(check))

    db = get_db()
    db.refresh(check)
    assert check.status == CheckStatus.COMPLETED.value
    assert check.result == CheckResult.SUPERSEDED.value
    assert check.lock is None
    assert "other_probe" in check.result_message
    assert probe.calls == []


@pytest.mark.integration
def test_worker_fresh_confirmation_does_not_supersede_yet(make_check):
    """A sibling confirmation inside the grace window does NOT supersede: the
    vendor's own events can surface for hours after another system confirms
    (ingestion lag), and superseding immediately would erase them."""
    probe = FakeProbe()  # grace 1800s
    worker = ExternalRemediationCheckWorker(probe)

    value = "<fresh-confirm@example.com>|alice@example.com"
    make_check(probe_name="other_probe", observable_value=value,
               status="COMPLETED", result=CheckResult.CONFIRMED.value,
               update_time=datetime.now(timezone.utc) - timedelta(minutes=5))
    check = make_check(observable_value=value)

    worker.process(_work_item_from(check))

    db = get_db()
    db.refresh(check)
    # the probe ran normally and the row went back to pending
    assert check.status == CheckStatus.NEW.value
    assert len(probe.calls) == 1


@pytest.mark.integration
def test_worker_not_superseded_by_other_targets_or_own_probe(make_check):
    """Confirmations for other targets, or by this probe itself, don't supersede."""
    probe = FakeProbe()
    worker = ExternalRemediationCheckWorker(probe)

    value = "<not-superseded-1@example.com>|alice@example.com"
    # both confirmed longer ago than the grace window, so only the target and probe filters exclude them
    confirmed_at = datetime.now(timezone.utc) - timedelta(hours=2)
    # a sibling confirmation for a DIFFERENT target
    make_check(probe_name="other_probe",
               observable_value="<different@example.com>|bob@example.com",
               status="COMPLETED", result=CheckResult.CONFIRMED.value, update_time=confirmed_at)
    # this probe's own confirmation for the same target (excluded by design)
    make_check(probe_name="fake_probe", observable_value=value,
               status="COMPLETED", result=CheckResult.CONFIRMED.value, update_time=confirmed_at)
    check = make_check(observable_value=value)

    worker.process(_work_item_from(check))

    db = get_db()
    db.refresh(check)
    # the probe ran and returned its default PENDING outcome
    assert check.status == CheckStatus.NEW.value
    assert len(probe.calls) == 1


@pytest.mark.integration
def test_worker_superseded_by_successful_ace_remediation(make_check):
    from saq.database.model import Remediation, User

    db = get_db()
    user = db.query(User).first()
    value = "<ace-remediated@example.com>|alice@example.com"
    db.add(Remediation(type="email_delivery", name="test_remediator", action="remove",
                       key=value, status="COMPLETED", result="SUCCESS", user_id=user.id,
                       update_time=datetime.now(timezone.utc) - timedelta(hours=2)))
    db.commit()

    probe = FakeProbe()
    worker = ExternalRemediationCheckWorker(probe)
    check = make_check(observable_value=value)
    worker.process(_work_item_from(check))

    db.refresh(check)
    assert check.status == CheckStatus.COMPLETED.value
    assert check.result == CheckResult.SUPERSEDED.value
    assert "ACE remediation" in check.result_message
    assert probe.calls == []


@pytest.mark.integration
def test_worker_not_superseded_after_successful_restore(make_check):
    """A successful restore after a successful remove means the email is back --
    the probe keeps polling."""
    from saq.database.model import Remediation, User

    db = get_db()
    user = db.query(User).first()
    value = "<restored@example.com>|alice@example.com"
    old = datetime.now(timezone.utc) - timedelta(hours=2)
    db.add(Remediation(type="email_delivery", name="test_remediator", action="remove",
                       key=value, status="COMPLETED", result="SUCCESS", user_id=user.id,
                       update_time=old))
    db.add(Remediation(type="email_delivery", name="test_remediator", action="restore",
                       key=value, status="COMPLETED", result="SUCCESS", user_id=user.id,
                       update_time=old))
    db.commit()

    probe = FakeProbe()
    worker = ExternalRemediationCheckWorker(probe)
    check = make_check(observable_value=value)
    worker.process(_work_item_from(check))

    db.refresh(check)
    assert check.status == CheckStatus.NEW.value
    assert len(probe.calls) == 1


@pytest.mark.integration
def test_worker_grace_zero_supersedes_immediately(make_check):
    """supersede_grace_seconds=0 finalizes on the first poll after a sibling
    confirmation, however fresh -- for probes whose late-surfacing events are
    not worth further polling."""
    from tests.saq.remediation.external.conftest import FakeProbeConfig

    probe = FakeProbe(config=FakeProbeConfig(supersede_grace_seconds=0))
    worker = ExternalRemediationCheckWorker(probe)

    value = "<grace-zero@example.com>|alice@example.com"
    make_check(probe_name="other_probe", observable_value=value,
               status="COMPLETED", result=CheckResult.CONFIRMED.value,
               update_time=datetime.now(timezone.utc) - timedelta(seconds=5))
    check = make_check(observable_value=value)

    worker.process(_work_item_from(check))

    db = get_db()
    db.refresh(check)
    assert check.status == CheckStatus.COMPLETED.value
    assert check.result == CheckResult.SUPERSEDED.value
    assert probe.calls == []


@pytest.mark.integration
def test_worker_loop_recovers_after_failed_commit(make_check, caplog):
    """A check whose outcome fails to commit must not poison the thread's session for the
    checks after it."""
    first = _work_item_from(make_check())
    second = _work_item_from(make_check())

    def outcome(target):
        if target.observable_value == first.observable_value:
            # leaves a row in the session without its NOT NULL max_retries, which fails when the
            # worker commits this check's outcome
            get_db().add(ExternalRemediationCheck(
                probe_name="fake_probe",
                observable_type="email_delivery",
                observable_value="invalid",
                alert_uuid=target.alert_uuid,
                status="NEW",
                deadline=datetime.now(timezone.utc) + timedelta(hours=1),
            ))
        return ProbeOutcome(not_found=True)

    worker = ExternalRemediationCheckWorker(FakeProbe(outcome_factory=outcome))
    worker.queue_wait_timeout = 0.1
    worker.handle_request(first)
    worker.handle_request(second)

    # with the shutdown event set, each pass of the loop takes one item and returns
    worker.stop()
    worker.worker_loop(Event())
    worker.worker_loop(Event())

    check = get_db().query(ExternalRemediationCheck).filter(ExternalRemediationCheck.id == second.id).one()
    assert check.status == CheckStatus.COMPLETED.value
    assert check.result == CheckResult.NOT_FOUND.value

    errors = [r for r in caplog.records if r.levelno == logging.ERROR and r.exc_info]
    assert any(f"external remediation check {first.id} " in r.getMessage() and r.alert_uuid == first.alert_uuid for r in errors)




class _RecordingEvent:
    """Stands in for the worker's shutdown event: records how long the worker waited and answers
    whether the service began stopping during the wait."""

    def __init__(self, stopping: bool = False):
        self.stopping = stopping
        self.waits: list[float] = []

    def wait(self, timeout=None):
        self.waits.append(timeout)
        return self.stopping

    def is_set(self):
        return self.stopping

    def set(self):
        self.stopping = True


@pytest.mark.integration
def test_worker_rate_limited_releases_row_without_using_an_attempt(make_check, caplog):
    caplog.set_level(logging.INFO)
    probe = FakeProbe(outcome_factory=lambda t: ProbeOutcome(rate_limited_seconds=61, message="HTTP 429"))
    worker = ExternalRemediationCheckWorker(probe)

    updated = datetime(2026, 12, 1, 12, 0, 0)
    check = make_check(retry_count=2, max_retries=3, update_time=updated, status="IN_PROGRESS",
                       lock="some-lock", lock_time=updated)
    worker.process(_work_item_from(check, max_retries=3))

    db = get_db()
    db.refresh(check)
    # the vendor never looked at the target: back in the queue, unlocked, the attempt not counted
    # (at 2 of 3, a counted attempt would have finalized the row), the backoff clock untouched
    assert check.status == CheckStatus.NEW.value
    assert check.result is None
    assert check.lock is None
    assert check.retry_count == 2
    assert check.update_time == updated
    assert check.result_message == "HTTP 429"
    assert any("RATE_LIMITED fake_probe" in r.getMessage() and "61 seconds" in r.getMessage()
               for r in caplog.records)


@pytest.mark.integration
def test_worker_waits_out_rate_limit_pause_before_calling_the_vendor_again(make_check):
    outcomes = iter([ProbeOutcome(rate_limited_seconds=30), ProbeOutcome(pending=True, message="not yet")])
    probe = FakeProbe(outcome_factory=lambda t: next(outcomes))
    worker = ExternalRemediationCheckWorker(probe)
    worker.shutdown_event = _RecordingEvent()

    worker.process(_work_item_from(make_check()))
    assert worker.shutdown_event.waits == []  # nothing to wait out before the first call

    second = make_check()
    worker.process(_work_item_from(second))

    assert len(worker.shutdown_event.waits) == 1
    assert 25 < worker.shutdown_event.waits[0] <= 30
    assert len(probe.calls) == 2
    get_db().refresh(second)
    assert second.retry_count == 1


@pytest.mark.integration
def test_worker_whose_row_was_taken_back_leaves_it_to_its_new_holder(make_check):
    # the collector re-locked the row after lock_timeout_seconds while this worker was still probing
    probe = FakeProbe(outcome_factory=lambda t: ProbeOutcome(not_found=True))
    worker = ExternalRemediationCheckWorker(probe)
    check = make_check(status="IN_PROGRESS", lock="new-holder", lock_time=datetime(2026, 12, 1, 12, 0, 0))
    work = _work_item_from(check).model_copy(update={"lock": "taken-back"})

    worker.process(work)

    get_db().expire_all()
    get_db().refresh(check)
    assert len(probe.calls) == 1
    assert (check.status, check.lock, check.result, check.retry_count) == ("IN_PROGRESS", "new-holder", None, 0)


@pytest.mark.integration
def test_worker_logs_no_verdict_its_row_refused(make_check, caplog):
    # a NOT_FOUND line from the node whose result was discarded would contradict the new holder's
    probe = FakeProbe(outcome_factory=lambda t: ProbeOutcome(not_found=True))
    worker = ExternalRemediationCheckWorker(probe)
    check = make_check(status="IN_PROGRESS", lock="new-holder", lock_time=datetime(2026, 12, 1, 12, 0, 0))
    work = _work_item_from(check).model_copy(update={"lock": "taken-back"})

    with caplog.at_level(logging.INFO):
        worker.process(work)

    assert len(probe.calls) == 1
    assert not [r for r in caplog.records if r.getMessage().startswith("NOT_FOUND ")]


class _Clock:
    """Stands in for the worker module's ``datetime``: ``now()`` answers a time the test moves."""

    def __init__(self, t: datetime):
        self.t = t

    def now(self, tz=None):
        return self.t


class _ClockEvent(_RecordingEvent):
    """A shutdown event whose wait moves the clock on by the time waited, as a real wait would."""

    def __init__(self, clock: _Clock):
        super().__init__()
        self.clock = clock

    def wait(self, timeout=None):
        self.clock.t += timedelta(seconds=timeout)
        return super().wait(timeout)


@pytest.fixture
def clock(monkeypatch):
    clock = _Clock(datetime.now(timezone.utc).replace(microsecond=0))
    monkeypatch.setattr("saq.remediation.external.worker.datetime", clock)
    return clock


@pytest.mark.integration
def test_worker_records_an_attempt_after_a_pause_at_the_time_it_was_made(make_check, clock):
    # recorded at the time before the wait, the attempt looks as old as the pause, and the
    # collector hands the row out again at once while the vendor is still limiting
    outcomes = iter([ProbeOutcome(rate_limited_seconds=200), ProbeOutcome(pending=True, message="not yet")])
    probe = FakeProbe(outcome_factory=lambda t: next(outcomes))
    worker = ExternalRemediationCheckWorker(probe)
    worker.shutdown_event = _ClockEvent(clock)
    worker.process(_work_item_from(make_check()))

    second = make_check()
    worker.process(_work_item_from(second))

    get_db().refresh(second)
    assert len(probe.calls) == 2
    # the column keeps whole seconds, rounded
    assert abs(second.update_time.replace(tzinfo=timezone.utc) - clock.t) <= timedelta(seconds=1)


@pytest.mark.integration
def test_worker_expires_a_row_whose_deadline_passed_during_a_pause(make_check, clock):
    probe = FakeProbe(outcome_factory=lambda t: ProbeOutcome(rate_limited_seconds=200))
    worker = ExternalRemediationCheckWorker(probe)
    worker.shutdown_event = _ClockEvent(clock)
    worker.process(_work_item_from(make_check()))

    check = make_check(deadline=clock.t + timedelta(seconds=60), **COLLECTED)
    worker.process(_work_item_from(check))

    get_db().refresh(check)
    assert len(probe.calls) == 1
    assert check.status == CheckStatus.COMPLETED.value
    assert check.result == CheckResult.EXPIRED.value
    assert check.lock is None


@pytest.mark.integration
def test_worker_releases_row_unattempted_when_stopping_during_pause(make_check):
    probe = FakeProbe(outcome_factory=lambda t: ProbeOutcome(rate_limited_seconds=30))
    worker = ExternalRemediationCheckWorker(probe)
    worker.process(_work_item_from(make_check()))

    worker.shutdown_event = _RecordingEvent(stopping=True)
    check = make_check(retry_count=1, status="IN_PROGRESS", lock="some-lock",
                       lock_time=datetime(2026, 12, 1, 12, 0, 0))
    worker.process(_work_item_from(check))

    assert len(probe.calls) == 1
    get_db().refresh(check)
    assert check.status == CheckStatus.NEW.value
    assert check.lock is None
    assert check.retry_count == 1


@pytest.mark.integration
def test_worker_caps_rate_limit_pause(make_check):
    outcomes = iter([ProbeOutcome(rate_limited_seconds=86400), ProbeOutcome(pending=True)])
    probe = FakeProbe(outcome_factory=lambda t: next(outcomes))
    worker = ExternalRemediationCheckWorker(probe)
    worker.shutdown_event = _RecordingEvent()

    worker.process(_work_item_from(make_check()))
    worker.process(_work_item_from(make_check()))

    assert worker.shutdown_event.waits[0] <= MAX_RATE_LIMIT_PAUSE_SECONDS


@pytest.mark.integration
def test_worker_reports_a_pause_once_when_threads_are_refused_together(make_check, caplog):
    caplog.set_level(logging.INFO)
    outcomes = iter([ProbeOutcome(rate_limited_seconds=60), ProbeOutcome(rate_limited_seconds=59)])
    probe = FakeProbe(outcome_factory=lambda t: next(outcomes))
    worker = ExternalRemediationCheckWorker(probe)
    # the second call was in flight when the first refusal started the pause
    worker._wait_out_rate_limit_pause = lambda work: True

    worker.process(_work_item_from(make_check()))
    worker.process(_work_item_from(make_check()))

    assert len([r for r in caplog.records if r.getMessage().startswith("RATE_LIMITED")]) == 1


@pytest.mark.integration
def test_worker_pending_log_carries_the_probe_reason(make_check, caplog):
    caplog.set_level(logging.INFO)
    probe = FakeProbe(outcome_factory=lambda t: ProbeOutcome(pending=True, message="not in the vendor's log yet"))
    worker = ExternalRemediationCheckWorker(probe)

    worker.process(_work_item_from(make_check()))

    assert any(r.getMessage().startswith("PENDING fake_probe") and
               r.getMessage().endswith(": not in the vendor's log yet") for r in caplog.records)
