# vim: sw=4:ts=4:et:cc=120

"""URL-click timeline aggregation.

A small, source-agnostic mechanism that lets any Analysis subclass publish "click
events" (a user reaching a URL / visiting a domain, as seen in some log source) and
lets the alert UI render them as a single unified table regardless of which source
(Splunk, Logscale, ...) produced them.

Three pieces, mirroring ``saq.remediation.timeline``:
- ``ClickerEvent``: a source-agnostic record of one observed click.
- ``ClickerEventProvider``: the duck-typed protocol an Analysis implements.
- ``gather_clicker_events()``: walks an alert's analysis tree and returns all events
  from every provider the ``clicker_detection.providers`` config names, sorted by timestamp
  ascending.

The aggregator is intentionally tolerant: any provider exception or unparseable event
is logged and skipped so a misbehaving source cannot prevent the alert page from
rendering.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import logging
from typing import TYPE_CHECKING, Optional, Protocol, Union, runtime_checkable

from saq.analysis.module_path import IS_MODULE_PATH, SPLIT_MODULE_PATH
from saq.configuration.config import get_config

from saq.analysis.module_path import SPLIT_MODULE_PATH


if TYPE_CHECKING:
    from saq.analysis.observable import Observable
    from saq.analysis.root import RootAnalysis

# the state of one clicker check (clicker_check_state()); alert automation holds a disposition on
# pending and never makes one on failed or not_run
CHECK_PENDING = "pending"
CHECK_FAILED = "failed"
CHECK_NOT_RUN = "not_run"
CHECK_ANSWERED = "answered"

# a clicker analysis's details key: how many of the clicks it found its search's on_hit counts as a
# hit (the user reached the site). Absent on analyses saved before it, which count none
KEY_CLICKER_HITS = "clicker_hits"


@dataclass
class ClickerEvent:
    """One observed click on a URL / visit to a domain."""

    source: str
    """Log source that produced the event (e.g. ``"splunk"``)."""

    timestamp: Optional[datetime]
    """When the click occurred (UTC). May be None if the source omits a time."""

    user: Optional[str] = None
    """The user who clicked (e.g. the mailbox / UPN)."""

    action_type: Optional[str] = None
    """Source action label — the real allowed/blocked signal (e.g. ``ClickAllowed`` /
    ``ClickBlocked`` for MS Defender). Drives display emphasis and escalation."""

    url: Optional[str] = None
    """The per-row matched/clicked value as seen in the source log (e.g. the decoded clicked URL, or
    the full process CommandLine). Drives the fqdn crawl path; not what the URL column shows."""

    searched_value: Optional[str] = None
    """The observable value that was searched (the url/fqdn that received the clicker_detection
    directive). Shown in the URL column for analyst clarity, regardless of source."""

    network_message_id: Optional[str] = None
    """Optional id tying the click back to the originating email."""

    portal_url: Optional[str] = None
    """Optional link that opens the underlying search in the source's UI."""

    metadata: dict = field(default_factory=dict)
    """Optional source-specific extras the UI does not rely on."""

    def __post_init__(self):
        # Normalize to tz-aware UTC so sorting/formatting never mixes naive/aware.
        if self.timestamp is not None and self.timestamp.tzinfo is None:
            self.timestamp = self.timestamp.replace(tzinfo=timezone.utc)


@runtime_checkable
class ClickerEventProvider(Protocol):
    """Protocol an Analysis implements to publish events into the URL Clicks view.

    A provider class is listed in the ``clicker_detection.providers`` config, so a process can
    tell one by its name (is_clicker_provider()) without importing its module.
    """

    def get_clicker_events(self) -> list["ClickerEvent"]: ...


# the classes integrations not yet updated register at import; deprecated, removed a release after
# clicker_detection.providers replaced them
_DEPRECATED_REGISTRATIONS: set[tuple[str, str]] = set()


def register_clicker_event_provider(analysis_class: type) -> None:
    """Deprecated: list the class in clicker_detection.providers in the integration's config instead.
    It still counts as a provider in the processes that imported it."""
    key = (analysis_class.__module__, analysis_class.__qualname__)
    if key not in _DEPRECATED_REGISTRATIONS:
        _DEPRECATED_REGISTRATIONS.add(key)
        logging.warning(f"register_clicker_event_provider({analysis_class.__qualname__}) is deprecated and will be "
                        f"removed: list python_module {key[0]}, python_class {key[1]} under "
                        f"clicker_detection.providers in the integration's config")


def is_clicker_provider(target: Union[object, type, str]) -> bool:
    """Whether target, an Analysis, its class or a MODULE_PATH (with or without its instance), is
    one the clicker_detection.providers config names. Compared by name, so nothing is imported:
    a module path read from an alert's analysis failures says what it is."""
    if isinstance(target, str):
        if not IS_MODULE_PATH(target):
            return False
        module_name, class_name, _instance = SPLIT_MODULE_PATH(target)
    else:
        cls = target if isinstance(target, type) else type(target)
        module_name, class_name = cls.__module__, cls.__qualname__

    return (module_name, class_name) in _DEPRECATED_REGISTRATIONS or any(
        provider.python_module == module_name and provider.python_class == class_name
        for provider in get_config().clicker_detection.providers)


@dataclass
class ClickerResults:
    """Aggregated state of clicker detection for an alert, for the URL Clicks view.

    Distinguishes "ran but found nothing" from "never ran": ``ran`` is True whenever a configured
    clicker-provider analysis exists in the tree, regardless of how many events it produced. That
    lets the UI render the URL Clicks card (so analysts can see the searches were performed and came
    back clean) only when detection actually ran.
    """

    events: list[ClickerEvent] = field(default_factory=list)
    """All ClickerEvents from all providers, sorted by timestamp ascending (None last)."""

    ran: bool = False
    """True if at least one clicker-provider analysis is present in the tree."""

    errors: list[str] = field(default_factory=list)
    """Per-source search error messages, so the UI can show 'a search errored' vs 'ran clean'."""

    pending: bool = False
    """True while a provider analysis still has searches to run, so the UI does not read its
    empty event list as 'no clicks found'."""


def _plan_unfinished(analysis) -> bool:
    """Whether a loaded clicker provider analysis has searches in its plan it has not run. The
    analysis exists from its first search on (#1176), so its existence says nothing about whether it
    answered; ClickerDetectionMixin records its plan before it first saves. A provider that
    publishes no plan has nothing left once its analysis exists."""
    details = getattr(analysis, "details", None) or {}
    plan = details.get("clicker_plan")
    return plan is not None and details.get("clicker_index", 0) < len(plan)


def _searches_remaining(analysis) -> bool:
    """Whether a clicker provider analysis is still running its searches: one with searches left
    waits on a delay between them. One the engine stopped waiting on (it refused a delay, the
    module raised, its worker died, the root's analysis aborted, or a resumed pass ended without
    it) is no longer delayed and never runs them."""
    return _plan_unfinished(analysis) and bool(getattr(analysis, "delayed", False))


def _failed_providers(root: "RootAnalysis", observable: "Observable") -> list[str]:
    """The failures the engine recorded in the root for a clicker module on the observable, which it
    does when the module raised or its worker died before it created its analysis."""
    return [f"{SPLIT_MODULE_PATH(module_path)[1]}: {message or 'failed'}"
            for module_path, message in root.analysis_failures_of(observable).items()
            if is_clicker_provider(module_path)]


@dataclass(frozen=True)
class ClickerCheckState:
    state: str
    detail: Optional[str] = None


def clicker_check_state(root: "RootAnalysis", observable: "Observable") -> ClickerCheckState:
    """What the clicker checks of one observable came to. Read it once the alert's analysis has
    settled: before that, a check with no analysis yet reads as not_run rather than pending. Read
    it after clicks_found(), which reports an analysis it could not read, so a failure to read one
    here raises."""
    failed = _failed_providers(root, observable)
    if failed:
        return ClickerCheckState(CHECK_FAILED, "; ".join(failed))

    analyses = [analysis for analysis in observable.all_analysis if is_clicker_provider(analysis)]
    if not analyses:
        return ClickerCheckState(CHECK_NOT_RUN, "no clicker detection module checked it")

    errors = []
    for analysis in analyses:
        # a root read from disk has none of its details loaded (#1196)
        analysis.load_details()
        if _searches_remaining(analysis):
            return ClickerCheckState(CHECK_PENDING)

        if analysis.error:
            errors.append(str(analysis.error))
        elif _plan_unfinished(analysis):
            errors.append(f"{type(analysis).__name__}: stopped before its last search")

    if errors:
        return ClickerCheckState(CHECK_FAILED, "; ".join(errors))

    return ClickerCheckState(CHECK_ANSWERED)


def clicks_found(root: "RootAnalysis") -> list[tuple["Observable", Optional[int]]]:
    """Each observable a clicker check, ACE's or an analyst's, found hits on, with how many: None
    when its results can't be read, so it is not known that it found none."""
    found = []
    for analysis in root.all_analysis:
        if not is_clicker_provider(analysis):
            continue

        try:
            analysis.load_details()
        except Exception as e:
            logging.exception(f"unable to load the clicker analysis of {analysis.observable} in {root.uuid}: {e}",
                              extra={"root_uuid": root.uuid})
            found.append((analysis.observable, None))
            continue

        hits = (analysis.details or {}).get(KEY_CLICKER_HITS) or 0
        if hits:
            found.append((analysis.observable, hits))

    return found


def gather_clicker_results(root: "RootAnalysis") -> ClickerResults:
    """Collect clicker detection state for an alert from every configured provider.

    Returns a :class:`ClickerResults` with events sorted by ``timestamp`` ascending (events lacking
    a timestamp sort to the end), whether any provider analysis ran, and any per-source errors.
    """
    events: list[ClickerEvent] = []
    ran = False
    pending = False
    errors: list[str] = []

    # one pass over the tree, as get_analysis_by_type() makes for each class
    for analysis in root.all_analysis:
        if not is_clicker_provider(analysis):
            continue

        provider_class = type(analysis)
        # The analysis exists, so detection ran for this observable — record that even if
        # loading its details fails below.
        ran = True

        loader = getattr(analysis, "load_details", None)
        if callable(loader):
            try:
                loader()
            except Exception:
                logging.exception(
                    "load_details() failed for clicker event provider %s; skipping",
                    provider_class.__name__,
                )
                continue

        if _searches_remaining(analysis):
            pending = True

        error_getter = getattr(analysis, "get_clicker_error", None)
        if callable(error_getter):
            try:
                error = error_getter()
            except Exception:
                error = None
            if error:
                errors.append(error)

        try:
            produced = analysis.get_clicker_events() or []
        except Exception:
            logging.exception(
                "clicker event provider %s raised; skipping",
                provider_class.__name__,
            )
            continue

        for event in produced:
            if isinstance(event, ClickerEvent):
                events.append(event)
            else:
                logging.warning(
                    "clicker event provider %s returned non-ClickerEvent %r; skipping",
                    provider_class.__name__, type(event).__name__,
                )

    # Sort by click time ascending; events without a timestamp slot to the bottom.
    _MAX = datetime.max.replace(tzinfo=timezone.utc)

    def _sort_key(e: ClickerEvent):
        if e.timestamp is None:
            return (1, _MAX)
        return (0, e.timestamp)

    events.sort(key=_sort_key)
    return ClickerResults(events=events, ran=ran, errors=errors, pending=pending)


def gather_clicker_events(root: "RootAnalysis") -> list[ClickerEvent]:
    """Collect every ClickerEvent for an alert, from every configured provider.

    Returns events sorted by ``timestamp`` ascending; events lacking a timestamp sort
    to the end. Thin wrapper over :func:`gather_clicker_results` for callers that only need events.
    """
    return gather_clicker_results(root).events
