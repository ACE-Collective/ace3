"""Executes one probe per item, then delegates persistence to
:mod:`saq.remediation.external.persistence`.

The decision rules (FOUND_EVENTS/NOT_FOUND/PENDING/TRANSIENT_ERROR → row
state) live in the persistence helper so that synchronous-first-probe callers
(analysis modules) make identical writes.
"""
from datetime import UTC, datetime, timedelta
import logging
from threading import Lock
import time
from typing import Optional

from saq.queue_service import QueueWorker
from saq.remediation.external.database import find_superseding_confirmation
from saq.remediation.external.persistence import (
    finalize_expired,
    finalize_superseded,
    persist_probe_outcome,
    release_check,
)
from saq.remediation.external.probe import ExternalRemediationProbe
from saq.remediation.external.types import (
    CheckWorkItem,
    ProbeOutcome,
    ProbeOutcomeKind,
    ProbeTarget,
)


# the longest a vendor's Retry-After may stop a probe's threads, so a bad header cannot stall a probe;
# under the collector's default lock timeout (300s), so a waiting row is not taken back meanwhile
MAX_RATE_LIMIT_PAUSE_SECONDS = 240

# the outcomes in which the vendor looked at the target and answered
ANSWERED_KINDS = frozenset({ProbeOutcomeKind.FOUND_EVENTS, ProbeOutcomeKind.NOT_FOUND, ProbeOutcomeKind.PENDING})


class ExternalRemediationCheckWorker(QueueWorker[CheckWorkItem]):
    """One worker = one probe = N threads pulling from a shared in-memory queue."""

    def __init__(self, probe: ExternalRemediationProbe):
        super().__init__()
        self.probe = probe
        # time.monotonic() before which no thread of this probe calls the vendor; a vendor's rate
        # limit covers every call the probe makes, so one refusal pauses all of its threads
        self._paused_until = 0.0
        self._pause_lock = Lock()
        # the start of the latest attempt the vendor answered, kept in memory, so each node knows only
        # its own probe's answers; the collector retries rows that failed before it (retry_delay_seconds)
        self._last_answer_at: Optional[datetime] = None
        self._answer_lock = Lock()

    @property
    def name(self) -> str:
        return self.probe.name

    @property
    def thread_count(self) -> int:
        return self.probe.thread_count

    def get_backoff_delays(self) -> tuple[int, int]:
        """The probe's configured retry backoff, consumed by the collector's
        eligibility check."""
        return (self.probe.initial_delay_seconds, self.probe.max_delay_seconds)

    def last_answer_at(self) -> Optional[datetime]:
        """When this probe's vendor last answered a call (the attempt's start, UTC), consumed by the
        collector's eligibility check; None until it has."""
        with self._answer_lock:
            return self._last_answer_at

    def describe(self, work_item: CheckWorkItem) -> str:
        return (
            f"external remediation check {work_item.id} ({work_item.probe_name} "
            f"{work_item.observable_type} {work_item.observable_value})"
        )

    def log_extra(self, work_item: CheckWorkItem) -> dict:
        return {"alert_uuid": work_item.alert_uuid}

    def process_one(self, work_item: CheckWorkItem):
        self.process(work_item)

    def process(self, work: CheckWorkItem):
        """Run one probe attempt for ``work`` and persist the outcome."""
        now = datetime.now(UTC)

        # Deadline guard: rows whose deadline has passed are finalized as
        # EXPIRED without calling the probe (no point asking the vendor again).
        deadline = work.deadline
        if deadline.tzinfo is None:
            deadline = deadline.replace(tzinfo=UTC)
        if deadline <= now:
            finalize_expired(work.id, now=now, lock=work.lock)
            return

        # Supersession guard: if another probe (or an ACE remediation) confirmed this target's
        # remediation long enough ago (the grace window covers the vendor's own late-surfacing
        # events), the email is gone -- finalize without spending a vendor API call.
        superseded_reason = find_superseding_confirmation(
            observable_type=work.observable_type,
            observable_value=work.observable_value,
            exclude_probe_name=work.probe_name,
            confirmed_before=now - timedelta(seconds=self.probe.supersede_grace_seconds),
        )
        if superseded_reason is not None:
            finalize_superseded(work.id, superseded_reason, now=now, lock=work.lock)
            return

        if not self._wait_out_rate_limit_pause(work):
            return
        # the pause may have lasted minutes: the attempt is made, and recorded, now, and only before
        # the deadline (recorded at the time before the wait, the row would be due again at once)
        now = datetime.now(UTC)
        if deadline <= now:
            finalize_expired(work.id, now=now, lock=work.lock)
            return

        target = ProbeTarget(
            observable_type=work.observable_type,
            observable_value=work.observable_value,
            alert_uuid=work.alert_uuid,
            deadline=work.deadline,
            retry_count=work.retry_count,
            max_retries=work.max_retries,
            context=work.context,
        )

        # retry_count counts only answers, so through an outage the attempt number stands still
        errors = f", {work.error_streak} error(s) in a row" if work.error_streak else ""
        logging.info(
            f"STARTED probing {self.probe.name} for {work.observable_type} "
            f"{work.observable_value} (attempt {work.retry_count + 1}/{work.max_retries}{errors})"
        )

        try:
            outcome = self.probe.probe(target)
        except Exception as e:
            outcome = ProbeOutcome(
                transient_error=f"{e.__class__.__name__}: {e}",
                message=f"probe raised {e.__class__.__name__}",
            )
            logging.error(f"probe {self.probe.name} raised: {e}")

        if outcome.kind in ANSWERED_KINDS:
            with self._answer_lock:
                if self._last_answer_at is None or now > self._last_answer_at:
                    self._last_answer_at = now

        written = persist_probe_outcome(
            work.id,
            outcome,
            retry_count=work.retry_count,
            max_retries=work.max_retries,
            error_streak=work.error_streak,
            now=now,
            lock=work.lock,
        )

        kind = outcome.kind
        if kind is ProbeOutcomeKind.RATE_LIMITED:
            # the vendor refused this node whether or not the release landed
            self._pause_for_rate_limit(work, outcome)
        elif not written:
            # persist_probe_outcome logged why; a verdict line here would report one that was discarded
            return
        elif kind is ProbeOutcomeKind.FOUND_EVENTS:
            logging.info(
                f"CONFIRMED {self.probe.name} {work.observable_type} {work.observable_value} "
                f"with {len(outcome.found_events or [])} event(s)"
            )
        elif kind is ProbeOutcomeKind.NOT_FOUND:
            logging.info(
                f"NOT_FOUND {self.probe.name} {work.observable_type} {work.observable_value}"
            )
        elif kind is ProbeOutcomeKind.PENDING:
            logging.info(
                f"PENDING {self.probe.name} {work.observable_type} {work.observable_value} "
                f"(attempt {work.retry_count + 1}/{work.max_retries}): {outcome.message}"
            )
        elif kind is ProbeOutcomeKind.TRANSIENT_ERROR:
            error_streak = work.error_streak + 1
            # persist_probe_outcome ends the check ERROR on the same count
            giving_up = ", giving up: the check ends ERROR" if error_streak >= work.max_retries else ""
            logging.warning(
                f"ERROR {self.probe.name} {work.observable_type} {work.observable_value} "
                f"({error_streak}/{work.max_retries} errors in a row{giving_up}): {outcome.transient_error}",
                extra={"probe_name": self.probe.name, "error_streak": error_streak,
                       "check_id": work.id, "alert_uuid": work.alert_uuid},
            )
        else:
            logging.warning(
                f"ERROR {self.probe.name} {work.observable_type} {work.observable_value}: "
                f"{outcome.permanent_error}"
            )

    def _wait_out_rate_limit_pause(self, work: CheckWorkItem) -> bool:
        """Wait until the probe's rate-limit pause is over. False when the service began stopping
        during the wait: the row is then released, unattempted, for the next run to take."""
        with self._pause_lock:
            remaining = self._paused_until - time.monotonic()
        # bounded by MAX_RATE_LIMIT_PAUSE_SECONDS, and cut short by stop()
        if remaining > 0 and self.shutdown_event.wait(remaining):
            release_check(work.id, "released unattempted: stopping during a rate-limit pause", lock=work.lock)
            return False
        return True

    def _pause_for_rate_limit(self, work: CheckWorkItem, outcome: ProbeOutcome):
        seconds = min(outcome.rate_limited_seconds, MAX_RATE_LIMIT_PAUSE_SECONDS)
        with self._pause_lock:
            until = time.monotonic() + seconds
            # every thread with a call in flight is refused too: only the one that moves the pause
            # out reports it
            if until <= self._paused_until:
                return
            self._paused_until = until
        logging.info(
            f"RATE_LIMITED {self.probe.name} {work.observable_type} {work.observable_value}: "
            f"pausing {self.probe.name} probes for {seconds:.0f} seconds ({outcome.message})",
            extra={"probe_name": self.probe.name, "pause_seconds": seconds},
        )
