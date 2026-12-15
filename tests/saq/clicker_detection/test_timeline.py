import logging
from datetime import datetime, timezone

import pytest

from saq.clicker_detection.timeline import (
    ClickerEvent,
    gather_clicker_events,
    gather_clicker_results,
    is_clicker_provider,
    register_clicker_event_provider,
)
from saq.configuration.config import get_config
from saq.configuration.schema import ClickerProviderConfig
from saq.modules.clicker_detection import SplunkClickerDetectionAnalysis


@pytest.mark.unit
def test_clicker_event_normalizes_naive_timestamp():
    e = ClickerEvent(source="splunk", timestamp=datetime(2026, 6, 17, 12, 0, 0))
    assert e.timestamp.tzinfo == timezone.utc


def _providing(*classes):
    """The clicker_detection.providers config names exactly these classes."""
    get_config().clicker_detection.providers = [
        ClickerProviderConfig(python_module=cls.__module__, python_class=cls.__qualname__) for cls in classes]


class OtherAnalysis:
    pass


@pytest.mark.unit
def test_a_provider_is_known_by_name_without_importing_it():
    # the shipped config names the Splunk provider
    assert is_clicker_provider(SplunkClickerDetectionAnalysis)
    assert is_clicker_provider(SplunkClickerDetectionAnalysis())
    # as an alert's analysis failures record it, with the module's configured instance
    assert is_clicker_provider("saq.modules.clicker_detection:SplunkClickerDetectionAnalysis:clicker_detection_splunk")
    assert is_clicker_provider("saq.modules.clicker_detection:SplunkClickerDetectionAnalysis")
    # a module path that is not importable is still told apart, by name
    assert not is_clicker_provider("vendor.gone:SplunkClickerDetectionAnalysis:x")
    assert not is_clicker_provider(OtherAnalysis)
    assert not is_clicker_provider("not a module path")


class StillRegisteredAnalysis:
    pass


@pytest.mark.unit
def test_a_provider_an_integration_still_registers_counts_with_a_warning(caplog):
    # an integration not yet updated for the providers list keeps working for a release
    register_clicker_event_provider(StillRegisteredAnalysis)
    register_clicker_event_provider(StillRegisteredAnalysis)

    assert is_clicker_provider(StillRegisteredAnalysis())
    (record,) = [r for r in caplog.records if "is deprecated" in r.getMessage()]
    assert record.levelno == logging.WARNING
    assert "clicker_detection.providers" in record.getMessage()


@pytest.mark.unit
def test_an_integration_appends_its_provider():
    _providing(SplunkClickerDetectionAnalysis, OtherAnalysis)
    assert is_clicker_provider(OtherAnalysis())


class _FakeRoot:
    """Minimal stand-in for RootAnalysis.all_analysis used by gather_clicker_events."""
    def __init__(self, *analyses):
        self.all_analysis = list(analyses)


@pytest.mark.unit
def test_gather_clicker_events_sorts_and_filters():
    class GoodAnalysis:
        def get_clicker_events(self):
            return [
                ClickerEvent(source="splunk", timestamp=datetime(2026, 6, 17, 12, 5, tzinfo=timezone.utc), user="b"),
                ClickerEvent(source="splunk", timestamp=datetime(2026, 6, 17, 12, 1, tzinfo=timezone.utc), user="a"),
                ClickerEvent(source="splunk", timestamp=None, user="no_time"),
                "not-an-event",  # ignored
            ]

    _providing(GoodAnalysis)
    root = _FakeRoot(GoodAnalysis(), OtherAnalysis())
    events = gather_clicker_events(root)

    assert [e.user for e in events] == ["a", "b", "no_time"]  # sorted asc, None last


@pytest.mark.unit
def test_gather_clicker_events_tolerates_provider_exception():
    class BoomAnalysis:
        def get_clicker_events(self):
            raise RuntimeError("boom")

    _providing(BoomAnalysis)
    root = _FakeRoot(BoomAnalysis(), OtherAnalysis())
    # must not raise; just yields nothing
    assert gather_clicker_events(root) == []


@pytest.mark.unit
def test_gather_clicker_results_ran_with_no_events():
    """A provider analysis that ran but produced no events -> ran is True, events empty."""
    class EmptyAnalysis:
        def get_clicker_events(self):
            return []

    _providing(EmptyAnalysis)
    root = _FakeRoot(EmptyAnalysis(), OtherAnalysis())
    results = gather_clicker_results(root)
    assert results.ran is True
    assert results.events == []
    assert results.errors == []


@pytest.mark.unit
def test_gather_clicker_results_collects_errors():
    """Provider exposing get_clicker_error -> error surfaced; still counts as ran."""
    class ErrorAnalysis:
        def get_clicker_events(self):
            return []

        def get_clicker_error(self):
            return "splunk: search timed out"

    _providing(ErrorAnalysis)
    root = _FakeRoot(ErrorAnalysis(), OtherAnalysis())
    results = gather_clicker_results(root)
    assert results.ran is True
    assert results.errors == ["splunk: search timed out"]


@pytest.mark.unit
def test_gather_clicker_results_not_ran_when_no_provider_analysis():
    """No provider analysis in the tree -> ran is False (card stays hidden)."""
    class NeverRanAnalysis:
        def get_clicker_events(self):
            return []

    _providing(NeverRanAnalysis)
    root = _FakeRoot(OtherAnalysis())  # provider configured, but no instance in the tree
    results = gather_clicker_results(root)
    assert results.ran is False
    assert results.events == []
    assert results.errors == []




@pytest.mark.unit
@pytest.mark.parametrize("details, delayed, pending", [
    # waiting on a delay between its searches
    ({"clicker_plan": ["first", "second"], "clicker_index": 1}, True, True),
    ({"clicker_plan": ["first", "second"], "clicker_index": 2}, False, False),
    # the engine stopped waiting on it before its last search (a refused delay, an aborted pass, a
    # resumed pass that ended without it): it never runs the rest
    ({"clicker_plan": ["first", "second"], "clicker_index": 1}, False, False),
    # a provider that publishes no plan has answered once its analysis exists
    ({}, False, False),
])
def test_gather_clicker_results_pending_while_searches_remain(details, delayed, pending):
    class PlannedAnalysis:
        def __init__(self):
            self.details = details
            self.delayed = delayed

        def get_clicker_events(self):
            return []

    _providing(PlannedAnalysis)
    results = gather_clicker_results(_FakeRoot(PlannedAnalysis()))
    assert results.pending is pending
