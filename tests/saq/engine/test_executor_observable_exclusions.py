"""Tests for the global exclusion branch of
``AnalysisExecutor._process_observable_exclusions``.

``_process_observable_exclusions`` runs once per work item, before any module is
selected, and drops the observable entirely when it matches
``EngineConfiguration.observable_exclusions`` — the ``observable_exclusions:``
section of the layered YAML config (see docs/ENGINE.md §7.5, §19.2).

Two defects are guarded against here. The dict was never populated, so the
branch could not fire at all (covered by the ``EngineConfiguration`` tests in
``test_configuration_manager.py``). And the comparison was
``observable.value in exclusion`` — a *substring* test against the exclusion
string, so an exclusion of ``google.com`` matched an observable of ``oogle.com``
but not ``mail.google.com``. Matching now goes through ``Observable.matches()``,
the same call the module-level exclusions use, which is exact for most types and
CIDR-aware for ``ip``/``ipv4``.

The helper needs nothing but ``self.config.observable_exclusions`` and a
``WorkTarget``, so these are unit tests with no DB and no engine.
"""
import pytest

from saq.analysis.root import RootAnalysis
from saq.constants import (
    DIRECTIVE_EXCLUDE_ALL,
    F_FQDN,
    F_IPV4,
    F_MAC_ADDRESS,
    F_URL,
)
from saq.engine.configuration_manager import ConfigurationManager
from saq.engine.engine_configuration import EngineConfiguration
from saq.engine.executor import AnalysisExecutor, ObservableExclusionResult
from saq.engine.tracking import NullTrackingWriter
from saq.engine.work_stack import WorkTarget
from saq.modules.test import BasicTestAnalysis


def _make_executor(observable_exclusions: dict) -> AnalysisExecutor:
    """Minimum-viable AnalysisExecutor for the exclusion helper."""
    return AnalysisExecutor(
        configuration_manager=ConfigurationManager(EngineConfiguration(observable_exclusions=observable_exclusions)),
        delayed_analysis_interface=None,
        tracking_message_manager=NullTrackingWriter("test"),
        single_threaded_mode=True,
    )


def _make_work_item(tmp_path, o_type: str, o_value: str) -> WorkTarget:
    """A WorkTarget over a real observable of the requested type, so the type's
    own ``matches()`` override (CIDR for ip/ipv4) is what gets exercised."""
    root = RootAnalysis(storage_dir=str(tmp_path))
    observable = root.add_observable_by_spec(o_type, o_value)
    assert observable
    return WorkTarget(observable=observable)


@pytest.mark.unit
def test_exclusion_matches_exactly(tmp_path):
    """The whole point: a configured exclusion drops the work item."""
    executor = _make_executor({F_FQDN: ["google.com"]})
    work_item = _make_work_item(tmp_path, F_FQDN, "google.com")

    assert (
        executor._process_observable_exclusions(work_item)
        == ObservableExclusionResult.EXCLUDED
    )


@pytest.mark.unit
def test_exclusion_does_not_match_substring_of_exclusion(tmp_path):
    """``oogle.com`` is a substring of the exclusion ``google.com`` but is a
    different domain -- the old ``value in exclusion`` test excluded it."""
    executor = _make_executor({F_FQDN: ["google.com"]})
    work_item = _make_work_item(tmp_path, F_FQDN, "oogle.com")

    assert (
        executor._process_observable_exclusions(work_item)
        == ObservableExclusionResult.OK
    )


@pytest.mark.unit
def test_exclusion_does_not_match_subdomain(tmp_path):
    """Excluding a domain does not exclude its subdomains."""
    executor = _make_executor({F_FQDN: ["google.com"]})
    work_item = _make_work_item(tmp_path, F_FQDN, "mail.google.com")

    assert (
        executor._process_observable_exclusions(work_item)
        == ObservableExclusionResult.OK
    )


@pytest.mark.unit
def test_exclusion_matches_ipv4_exactly(tmp_path):
    executor = _make_executor({F_IPV4: ["127.0.0.1", "0.0.0.0"]})
    work_item = _make_work_item(tmp_path, F_IPV4, "127.0.0.1")

    assert (
        executor._process_observable_exclusions(work_item)
        == ObservableExclusionResult.EXCLUDED
    )


@pytest.mark.unit
def test_exclusion_matches_ipv4_cidr(tmp_path):
    """CIDR membership comes from ``IPv4Observable.matches``."""
    executor = _make_executor({F_IPV4: ["10.0.0.0/8"]})
    work_item = _make_work_item(tmp_path, F_IPV4, "10.1.2.3")

    assert (
        executor._process_observable_exclusions(work_item)
        == ObservableExclusionResult.EXCLUDED
    )


@pytest.mark.unit
def test_exclusion_ipv4_outside_cidr(tmp_path):
    executor = _make_executor({F_IPV4: ["10.0.0.0/8"]})
    work_item = _make_work_item(tmp_path, F_IPV4, "192.168.1.1")

    assert (
        executor._process_observable_exclusions(work_item)
        == ObservableExclusionResult.OK
    )


@pytest.mark.unit
def test_exclusion_matches_mac_in_any_notation(tmp_path):
    """mac_address values are stored as aa-bb-cc-dd-ee-ff, but an exclusion written
    with colons or in upper case still matches (``MacAddressObservable.matches``)."""
    executor = _make_executor({F_MAC_ADDRESS: ["00:50:56:C0:00:08"]})
    work_item = _make_work_item(tmp_path, F_MAC_ADDRESS, "00-50-56-c0-00-08")

    assert (
        executor._process_observable_exclusions(work_item)
        == ObservableExclusionResult.EXCLUDED
    )


@pytest.mark.unit
def test_no_exclusion_for_unlisted_type(tmp_path):
    """An observable of a type with no exclusions configured passes through, even when another
    type excludes its value."""
    executor = _make_executor({F_URL: ["google.com"]})
    work_item = _make_work_item(tmp_path, F_FQDN, "google.com")

    assert (
        executor._process_observable_exclusions(work_item)
        == ObservableExclusionResult.OK
    )


@pytest.mark.unit
def test_exclusion_fails_waiting_dependency(tmp_path):
    """A dependency being resolved by an excluded work item has to be failed,
    otherwise its waiter is stranded."""
    root = RootAnalysis(storage_dir=str(tmp_path))
    source = root.add_observable_by_spec(F_FQDN, "example.com")
    target = root.add_observable_by_spec(F_FQDN, "google.com")
    dependency = root.add_dependency(source, BasicTestAnalysis, None, target, BasicTestAnalysis, None)
    assert dependency.ready

    executor = _make_executor({F_FQDN: ["google.com"]})
    work_item = WorkTarget(observable=target, dependency=dependency)

    assert (
        executor._process_observable_exclusions(work_item)
        == ObservableExclusionResult.EXCLUDED
    )
    assert dependency.failed
    assert dependency.failure_reason == "globally excluded observable"
    assert dependency not in root.active_dependencies


@pytest.mark.unit
def test_an_observable_tagged_whitelisted_is_analyzed(tmp_path):
    executor = _make_executor({})
    work_item = _make_work_item(tmp_path, F_FQDN, "google.com")
    work_item.observable.add_tag("whitelisted")
    work_item.observable.add_directive("whitelisted")

    assert (
        executor._process_observable_exclusions(work_item)
        == ObservableExclusionResult.OK
    )


@pytest.mark.unit
def test_exclude_all_directive_is_excluded(tmp_path):
    """The DIRECTIVE_EXCLUDE_ALL check sits below the exclusion check and is
    unaffected."""
    executor = _make_executor({})
    work_item = _make_work_item(tmp_path, F_FQDN, "google.com")
    work_item.observable.add_directive(DIRECTIVE_EXCLUDE_ALL)

    assert (
        executor._process_observable_exclusions(work_item)
        == ObservableExclusionResult.EXCLUDED
    )


@pytest.mark.unit
def test_invalid_observable_is_excluded(tmp_path):
    """An observable whose stored value its type now rejects is loaded as invalid and never analyzed."""
    executor = _make_executor({})
    work_item = _make_work_item(tmp_path, F_FQDN, "google.com")
    assert (
        executor._process_observable_exclusions(work_item)
        == ObservableExclusionResult.OK
    )

    work_item.observable.invalid = True
    assert (
        executor._process_observable_exclusions(work_item)
        == ObservableExclusionResult.EXCLUDED
    )


@pytest.mark.unit
def test_invalid_observable_fails_waiting_dependency(tmp_path):
    root = RootAnalysis(storage_dir=str(tmp_path))
    source = root.add_observable_by_spec(F_FQDN, "example.com")
    target = root.add_observable_by_spec(F_FQDN, "google.com")
    target.invalid = True
    dependency = root.add_dependency(source, BasicTestAnalysis, None, target, BasicTestAnalysis, None)
    assert dependency.ready

    executor = _make_executor({})
    work_item = WorkTarget(observable=target, dependency=dependency)

    assert (
        executor._process_observable_exclusions(work_item)
        == ObservableExclusionResult.EXCLUDED
    )
    assert dependency.failed
    assert dependency.failure_reason == "invalid observable value"
    assert dependency not in root.active_dependencies


@pytest.mark.unit
def test_work_item_without_observable(tmp_path):
    executor = _make_executor({F_FQDN: ["google.com"]})

    assert (
        executor._process_observable_exclusions(WorkTarget())
        == ObservableExclusionResult.OK
    )
