import json
from datetime import datetime, timedelta, timezone

import pytest

from saq.configuration.config import get_config, get_service_config
from saq.configuration.schema import ExternalRemediationProbeConfig
from saq.constants import SERVICE_EXTERNAL_REMEDIATION_CHECK
from saq.remediation.external.collector import configured_backoff_delays
from saq.remediation.external.events import (
    events_from_check,
    summarize_alert_checks,
)
from saq.remediation.external.types import CheckResult, CheckStatus


def _confirmed_event_dict(**overrides):
    base = {
        "source": "fake",
        "event_type": "auto_remediated",
        "timestamp": "2026-05-13T12:00:00Z",
        "description": "Auto-Remediated",
        "event_time": "2026-05-13T11:55:00Z",
        "target": "alice@example.com",
    }
    base.update(overrides)
    return base


@pytest.mark.integration
def test_events_from_check_confirmed(make_check):
    check = make_check(
        status=CheckStatus.COMPLETED.value,
        result=CheckResult.CONFIRMED.value,
        events_json=json.dumps([_confirmed_event_dict()]),
    )
    events = events_from_check(check)

    assert len(events) == 1
    assert events[0].source == "fake"
    assert events[0].target == "alice@example.com"
    # ISO Z timestamps are normalized to tz-aware UTC.
    assert events[0].timestamp.tzinfo is not None


@pytest.mark.integration
def test_events_from_check_non_confirmed_returns_empty(make_check):
    pending = make_check(status=CheckStatus.NEW.value, result=None,
                         events_json=json.dumps([_confirmed_event_dict()]))
    assert events_from_check(pending) == []

    not_found = make_check(status=CheckStatus.COMPLETED.value,
                           result=CheckResult.NOT_FOUND.value,
                           events_json=json.dumps([_confirmed_event_dict()]))
    assert events_from_check(not_found) == []


@pytest.mark.integration
def test_events_from_check_malformed_json(make_check):
    check = make_check(status=CheckStatus.COMPLETED.value,
                       result=CheckResult.CONFIRMED.value,
                       events_json="not-json")
    assert events_from_check(check) == []


@pytest.mark.integration
def test_events_from_check_skips_bad_event_keeps_good(make_check):
    payload = [
        _confirmed_event_dict(timestamp="bogus"),       # bad
        _confirmed_event_dict(),                        # good
    ]
    check = make_check(status=CheckStatus.COMPLETED.value,
                       result=CheckResult.CONFIRMED.value,
                       events_json=json.dumps(payload))
    events = events_from_check(check)
    assert len(events) == 1


@pytest.mark.integration
def test_summarize_alert_checks_per_probe_split(make_check):
    confirmed = make_check(probe_name="vendor1",
                           status=CheckStatus.COMPLETED.value,
                           result=CheckResult.CONFIRMED.value)
    pending_a = make_check(probe_name="vendor1", retry_count=2,
                           update_time=datetime.now(timezone.utc) - timedelta(seconds=10))
    pending_d = make_check(probe_name="vendor2")

    footer = summarize_alert_checks(
        [confirmed, pending_a, pending_d],
        backoff_delays=lambda probe_name: (60, 3600),
    )

    by_probe = {e.probe_name: e for e in footer.entries}
    assert by_probe["vendor1"].confirmed == 1
    assert by_probe["vendor1"].pending == 1
    assert by_probe["vendor2"].pending == 1
    assert footer.any_pending is True


@pytest.mark.integration
def test_summarize_alert_checks_nothing_pending(make_check):
    assert summarize_alert_checks([]).entries == []

    finished = make_check(status=CheckStatus.COMPLETED.value, result=CheckResult.NOT_FOUND.value)
    footer = summarize_alert_checks([finished], backoff_delays=lambda probe_name: (60, 3600))
    assert [(e.probe_name, e.pending, e.not_found) for e in footer.entries] == [("fake_probe", 0, 1)]
    assert footer.any_pending is False


@pytest.mark.integration
def test_summarize_alert_checks_projects_each_probes_own_schedule(make_check):
    """The footer's next attempt is when the daemon will poll: on the row's own probe's delays,
    and on the error schedule for a row whose last call failed."""
    updated = datetime(2026, 12, 4, 23, 44, 11, tzinfo=timezone.utc)
    answered = make_check(probe_name="slow", retry_count=3, update_time=updated)
    errored = make_check(probe_name="fast", retry_count=3, error_streak=1, update_time=updated)
    delays = {"slow": (300, 7200), "fast": (15, 7200)}

    footer = summarize_alert_checks([answered, errored], backoff_delays=delays.__getitem__)

    by_probe = {e.probe_name: e for e in footer.entries}
    assert by_probe["slow"].next_attempt_at == updated + timedelta(seconds=300 * 2 ** 3)
    assert by_probe["fast"].next_attempt_at == updated + timedelta(seconds=15)


@pytest.fixture
def probe_configs(monkeypatch):
    """The probe configs get_external_remediation_probe_config resolves, by name."""
    configs: dict[str, ExternalRemediationProbeConfig] = {}

    def lookup(self, name):
        if name not in configs:
            raise ValueError(f"external remediation probe config for {name} not found")
        return configs[name]

    # pydantic refuses an attribute set on the instance
    monkeypatch.setattr(type(get_config()), "get_external_remediation_probe_config", lookup)
    return configs


def _probe_config(name: str, initial_delay_seconds: int, max_delay_seconds: int) -> ExternalRemediationProbeConfig:
    return ExternalRemediationProbeConfig(name=name, observable_type="email_delivery",
                                          python_module="m", python_class="C",
                                          initial_delay_seconds=initial_delay_seconds,
                                          max_delay_seconds=max_delay_seconds)


@pytest.mark.integration
def test_summarize_alert_checks_defaults_to_each_probes_configured_delays(make_check, probe_configs):
    """The alert page passes no delays, so the footer's next attempt comes from the probe's config."""
    probe_configs["vendor"] = _probe_config("vendor", 15, 7200)
    updated = datetime(2026, 12, 4, 23, 44, 11, tzinfo=timezone.utc)
    pending = make_check(probe_name="vendor", retry_count=3, update_time=updated)

    footer = summarize_alert_checks([pending])

    assert footer.entries[0].next_attempt_at == updated + timedelta(seconds=15 * 2 ** 3)


@pytest.mark.integration
def test_configured_backoff_delays_reads_the_probe_then_the_service(probe_configs):
    probe_configs["vendor"] = _probe_config("vendor", 15, 7200)
    service = get_service_config(SERVICE_EXTERNAL_REMEDIATION_CHECK)

    assert configured_backoff_delays("vendor") == (15, 7200)
    # a probe that is no longer configured gets the service's delays
    assert configured_backoff_delays("gone") == (service.initial_retry_delay_seconds,
                                                 service.max_retry_delay_seconds)
