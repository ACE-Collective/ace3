"""The screens that have filter lists, saved filters and share links.

Every list screen (the alert manage page, the SVS screens, Remediations, File Collections)
filters with the same {name, inverted, values} entries and stores them in the same saved_filters
table, keyed by screen. What differs per screen is which filter names exist, what their values
may be, and the URL slugs its share links use, and who may use it. A FilterScreen carries exactly
that.

A screen built as a shell over the API (the SVS screens, Remediations, File Collections) also
describes its filters as fields, so a generic filter editor (app/static/js/filter_list_page.js)
can be built from the descriptor GET /api/v2/filter-screens/{screen} returns. The alert manage
page has its own editor and describes none."""

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Iterable, Mapping

from pydantic import BaseModel

from saq.detection_verdicts.constants import SOURCES
from saq.gui.filter_entry import (
    CATALOG_STATUSES,
    COVERAGE_LEVELS,
    COVERAGE_STATES,
    FILE_COLLECTION_FILTER_OPTIONS,
    REMEDIATION_FILTER_OPTIONS,
    SAMPLE_BOOL_OPTIONS,
    SIGNATURE_FAMILIES,
    TUNING_STATES,
    WORKLIST_KINDS,
    WORKLIST_RESOLUTIONS,
    WORKLIST_STATUSES,
    DetectionPointFilterEntry,
    FileCollectionFilterEntry,
    FilterEntry,
    FilterEntryBase,
    RemediationFilterEntry,
    SampleFilterEntry,
    SignatureTuningFilterEntry,
    CatalogTestFilterEntry,
    CoverageFilterEntry,
    CoverageHistoryFilterEntry,
    RunFilterEntry,
    ValidationFilterEntry,
    WorklistFilterEntry,
)
from saq.gui.filter_names import (
    DETECTION_POINT_FILTER_SLUGS,
    FILE_COLLECTION_FILTER_SLUGS,
    FILTER_SLUGS,
    REMEDIATION_FILTER_SLUGS,
    SIGNATURE_TUNING_FILTER_SLUGS,
    SVS_COVERAGE_FILTER_SLUGS,
    SVS_COVERAGE_HISTORY_FILTER_SLUGS,
    SVS_RUN_FILTER_SLUGS,
    SVS_SAMPLE_FILTER_SLUGS,
    SVS_TEST_FILTER_SLUGS,
    SVS_VALIDATION_FILTER_SLUGS,
    SVS_WORKLIST_FILTER_SLUGS,
)
from saq.svs.constants import LABEL_FILTER_NONE, LABELS, RUN_STATES, VALIDATION_STATES


class UnknownFilterScreen(LookupError):
    """No screen with that name is registered."""


class FilterFieldKind(StrEnum):
    TEXT = "text"              # free text, one or more values
    MULTI = "multi"            # one or more of a fixed set of options
    DATE_RANGE = "date_range"  # a relative token (-7d) or an absolute range
    BOOL = "bool"              # true or false


@dataclass(frozen=True)
class FilterField:
    """How a generic editor edits one filter of a screen."""
    # the filter's display name, a key of FilterScreen.slugs
    name: str
    kind: FilterFieldKind
    # the values a MULTI field offers
    options: tuple[str, ...] = ()


@dataclass(frozen=True)
class FilterScreen:
    # the saved_filters.screen value; never rename one, saved filters are keyed on it
    name: str
    # validates one entry: the filter names this screen supports and their values
    entry_model: type[FilterEntryBase]
    # display name -> URL slug, a permanent contract (see saq/gui/filter_names.py)
    slugs: Mapping[str, str]
    # filters whose values are [type, value] pairs in a share link
    pair_filter_names: frozenset[str] = field(default_factory=frozenset)
    # (major, minor): the permission that reads this screen's data, which is also the one its
    # saved filters and its filter descriptor require
    permission: tuple[str, str] = ("alert", "read")
    # how a generic editor edits each filter, for screens that have one
    fields: tuple[FilterField, ...] = ()

    def __post_init__(self):
        unknown = [f.name for f in self.fields if f.name not in self.slugs]
        if unknown:
            raise ValueError(f"filter screen {self.name!r} describes unknown filters: {', '.join(unknown)}")

    @property
    def filter_names(self) -> frozenset[str]:
        return frozenset(self.slugs)

    @property
    def names_by_slug(self) -> dict[str, str]:
        return {slug: name for name, slug in self.slugs.items()}

    def validate_entries(self, entries: Iterable) -> list[FilterEntryBase]:
        """Validate a filter list for this screen. Raises pydantic.ValidationError."""
        return [
            self.entry_model.model_validate(entry.model_dump() if isinstance(entry, BaseModel) else entry)
            for entry in entries or []
        ]


ALERTS_SCREEN = FilterScreen(
    name="alerts",
    entry_model=FilterEntry,
    slugs=FILTER_SLUGS,
    pair_filter_names=frozenset(["Observable", "Observable Pattern", "Remediation"]),
)

# detections with their verdicts (GET /api/v2/detection-points, docs/SVS_API.md)
DETECTION_POINTS_SCREEN = FilterScreen(
    name="detection_points",
    entry_model=DetectionPointFilterEntry,
    slugs=DETECTION_POINT_FILTER_SLUGS,
)

# the YARA samples SVS captured, with their labels (GET /api/v2/svs/samples, docs/SVS_API.md);
# part of the Signatures area, so it is read with signature:read
SVS_SAMPLES_SCREEN = FilterScreen(
    name="svs_samples",
    entry_model=SampleFilterEntry,
    slugs=SVS_SAMPLE_FILTER_SLUGS,
    permission=("signature", "read"),
    fields=(
        FilterField("Signature", FilterFieldKind.TEXT),
        FilterField("Rule", FilterFieldKind.TEXT),
        FilterField("SHA256", FilterFieldKind.TEXT),
        FilterField("Alert", FilterFieldKind.TEXT),
        FilterField("File Name", FilterFieldKind.TEXT),
        FilterField("Label", FilterFieldKind.MULTI, (*LABELS, LABEL_FILTER_NONE)),
        FilterField("Label Source", FilterFieldKind.MULTI, SOURCES),
        FilterField("Last Captured", FilterFieldKind.DATE_RANGE),
        FilterField("Stored", FilterFieldKind.BOOL, SAMPLE_BOOL_OPTIONS),
        FilterField("Missing Data", FilterFieldKind.BOOL, SAMPLE_BOOL_OPTIONS),
        FilterField("Unknown Version", FilterFieldKind.BOOL, SAMPLE_BOOL_OPTIONS),
        FilterField("Retired", FilterFieldKind.BOOL, SAMPLE_BOOL_OPTIONS),
    ),
)

# the YARA validations and their reports (GET /api/v2/svs/yara/validations, docs/SVS_API.md); part
# of the Signatures area, so it is read with signature:read
SVS_VALIDATIONS_SCREEN = FilterScreen(
    name="svs_validations",
    entry_model=ValidationFilterEntry,
    slugs=SVS_VALIDATION_FILTER_SLUGS,
    permission=("signature", "read"),
    fields=(
        FilterField("Repository", FilterFieldKind.TEXT),
        FilterField("Branch", FilterFieldKind.TEXT),
        FilterField("Head", FilterFieldKind.TEXT),
        FilterField("State", FilterFieldKind.MULTI, VALIDATION_STATES),
        FilterField("Has Regressions", FilterFieldKind.BOOL, SAMPLE_BOOL_OPTIONS),
        FilterField("Has New FP", FilterFieldKind.BOOL, SAMPLE_BOOL_OPTIONS),
        FilterField("Compile Errors", FilterFieldKind.BOOL, SAMPLE_BOOL_OPTIONS),
        FilterField("Created", FilterFieldKind.DATE_RANGE),
    ),
)

# the Atomic Red Team test catalog, each row with its test's state and run history (GET
# /api/v2/svs/tests, docs/SVS_API.md); read with svs:run_read
SVS_TESTS_SCREEN = FilterScreen(
    name="svs_tests",
    entry_model=CatalogTestFilterEntry,
    slugs=SVS_TEST_FILTER_SLUGS,
    permission=("svs", "run_read"),
    fields=(
        FilterField("Technique", FilterFieldKind.TEXT),
        FilterField("Name", FilterFieldKind.TEXT),
        FilterField("Platform", FilterFieldKind.TEXT),
        FilterField("Executor", FilterFieldKind.TEXT),
        FilterField("Repository", FilterFieldKind.TEXT),
        FilterField("Removed", FilterFieldKind.BOOL, SAMPLE_BOOL_OPTIONS),
        FilterField("Excluded", FilterFieldKind.BOOL, SAMPLE_BOOL_OPTIONS),
    ),
)

# the test runs (GET /api/v2/svs/runs, docs/SVS_API.md); read with svs:run_read. Needs Attention is
# one filter rather than a list of them because it is an OR (saq.svs.run_filters)
SVS_RUNS_SCREEN = FilterScreen(
    name="svs_runs",
    entry_model=RunFilterEntry,
    slugs=SVS_RUN_FILTER_SLUGS,
    permission=("svs", "run_read"),
    fields=(
        FilterField("Needs Attention", FilterFieldKind.BOOL, SAMPLE_BOOL_OPTIONS),
        FilterField("State", FilterFieldKind.MULTI, RUN_STATES),
        FilterField("Test", FilterFieldKind.TEXT),
        FilterField("Test Name", FilterFieldKind.TEXT),
        FilterField("Technique", FilterFieldKind.TEXT),
        FilterField("Target", FilterFieldKind.TEXT),
        FilterField("Platform", FilterFieldKind.TEXT),
        FilterField("Launcher", FilterFieldKind.TEXT),
        FilterField("Batch", FilterFieldKind.TEXT),
        FilterField("Created", FilterFieldKind.DATE_RANGE),
        FilterField("Started", FilterFieldKind.DATE_RANGE),
        FilterField("Ended", FilterFieldKind.DATE_RANGE),
        FilterField("Reviewed", FilterFieldKind.DATE_RANGE),
        FilterField("Owner", FilterFieldKind.TEXT),
        FilterField("Reviewer", FilterFieldKind.TEXT),
        FilterField("Reason", FilterFieldKind.TEXT),
        FilterField("Changed Since Review", FilterFieldKind.BOOL, SAMPLE_BOOL_OPTIONS),
        FilterField("Has Open Alerts", FilterFieldKind.BOOL, SAMPLE_BOOL_OPTIONS),
        FilterField("Has Missing", FilterFieldKind.BOOL, SAMPLE_BOOL_OPTIONS),
        FilterField("Has Possibly Suppressed", FilterFieldKind.BOOL, SAMPLE_BOOL_OPTIONS),
        FilterField("Has Candidates", FilterFieldKind.BOOL, SAMPLE_BOOL_OPTIONS),
        FilterField("Has Late", FilterFieldKind.BOOL, SAMPLE_BOOL_OPTIONS),
        FilterField("Has Context Only", FilterFieldKind.BOOL, SAMPLE_BOOL_OPTIONS),
    ),
)

# ATT&CK coverage per technique and platform (GET /api/v2/svs/coverage, docs/SVS_API.md); read
# with svs:run_read. Technique finds a technique's sub-techniques too; Tactic takes an id or a
# shortname of the pinned release
SVS_COVERAGE_SCREEN = FilterScreen(
    name="svs_coverage",
    entry_model=CoverageFilterEntry,
    slugs=SVS_COVERAGE_FILTER_SLUGS,
    permission=("svs", "run_read"),
    fields=(
        FilterField("Technique", FilterFieldKind.TEXT),
        FilterField("Name", FilterFieldKind.TEXT),
        FilterField("Tactic", FilterFieldKind.TEXT),
        FilterField("Platform", FilterFieldKind.TEXT),
        FilterField("State", FilterFieldKind.MULTI, COVERAGE_STATES),
        FilterField("Own State", FilterFieldKind.MULTI, COVERAGE_STATES),
        FilterField("Level", FilterFieldKind.MULTI, COVERAGE_LEVELS),
        FilterField("ATT&CK Platform", FilterFieldKind.BOOL, SAMPLE_BOOL_OPTIONS),
        FilterField("Catalog Status", FilterFieldKind.MULTI, CATALOG_STATUSES),
        FilterField("Has Manual", FilterFieldKind.BOOL, SAMPLE_BOOL_OPTIONS),
        FilterField("State Changed", FilterFieldKind.DATE_RANGE),
        FilterField("Retired", FilterFieldKind.BOOL, SAMPLE_BOOL_OPTIONS),
    ),
)

# the daily coverage snapshots (GET /api/v2/svs/coverage/history, docs/SVS_API.md); read with
# svs:run_read
SVS_COVERAGE_HISTORY_SCREEN = FilterScreen(
    name="svs_coverage_history",
    entry_model=CoverageHistoryFilterEntry,
    slugs=SVS_COVERAGE_HISTORY_FILTER_SLUGS,
    permission=("svs", "run_read"),
    fields=(
        FilterField("Date", FilterFieldKind.DATE_RANGE),
        FilterField("Technique", FilterFieldKind.TEXT),
        FilterField("Platform", FilterFieldKind.TEXT),
        FilterField("State", FilterFieldKind.MULTI, COVERAGE_STATES),
        FilterField("Own State", FilterFieldKind.MULTI, COVERAGE_STATES),
        FilterField("Level", FilterFieldKind.MULTI, COVERAGE_LEVELS),
    ),
)

# the declared-vs-measured worklist (GET /api/v2/svs/worklist, docs/SVS_API.md); read with
# svs:run_read
SVS_WORKLIST_SCREEN = FilterScreen(
    name="svs_worklist",
    entry_model=WorklistFilterEntry,
    slugs=SVS_WORKLIST_FILTER_SLUGS,
    permission=("svs", "run_read"),
    fields=(
        FilterField("Status", FilterFieldKind.MULTI, WORKLIST_STATUSES),
        FilterField("Signature", FilterFieldKind.TEXT),
        FilterField("Family", FilterFieldKind.MULTI, SIGNATURE_FAMILIES),
        FilterField("Technique", FilterFieldKind.TEXT),
        FilterField("Kind", FilterFieldKind.MULTI, WORKLIST_KINDS),
        FilterField("Resolution", FilterFieldKind.MULTI, WORKLIST_RESOLUTIONS),
        FilterField("Resolved By", FilterFieldKind.TEXT),
        FilterField("Resolved", FilterFieldKind.DATE_RANGE),
    ),
)

# the signature tuning queue (GET /api/v2/signatures/tuning/items, docs/SIGNATURE_TUNING.md); part of
# the Signatures area, so it is read with signature:read
SIGNATURE_TUNING_SCREEN = FilterScreen(
    name="signature_tuning",
    entry_model=SignatureTuningFilterEntry,
    slugs=SIGNATURE_TUNING_FILTER_SLUGS,
    permission=("signature", "read"),
    fields=(
        FilterField("Signature", FilterFieldKind.TEXT),
        FilterField("Family", FilterFieldKind.MULTI, SIGNATURE_FAMILIES),
        FilterField("State", FilterFieldKind.MULTI, TUNING_STATES),
        FilterField("Has Live Requests", FilterFieldKind.BOOL, SAMPLE_BOOL_OPTIONS),
        FilterField("Last Requested", FilterFieldKind.DATE_RANGE),
        FilterField("Closed", FilterFieldKind.DATE_RANGE),
    ),
)

# the remediations the remediation service works through, and their history (GET
# /api/v2/remediation/remediations, the Remediations page)
REMEDIATIONS_SCREEN = FilterScreen(
    name="remediations",
    entry_model=RemediationFilterEntry,
    slugs=REMEDIATION_FILTER_SLUGS,
    permission=("remediation", "read"),
    fields=(
        FilterField("ID", FilterFieldKind.TEXT),
        FilterField("Remediator", FilterFieldKind.TEXT),
        FilterField("Type", FilterFieldKind.TEXT),
        FilterField("Value", FilterFieldKind.TEXT),
        FilterField("Analyst", FilterFieldKind.TEXT),
        FilterField("Action", FilterFieldKind.MULTI, REMEDIATION_FILTER_OPTIONS["Action"]),
        FilterField("Status", FilterFieldKind.MULTI, REMEDIATION_FILTER_OPTIONS["Status"]),
        FilterField("Result", FilterFieldKind.MULTI, REMEDIATION_FILTER_OPTIONS["Result"]),
        FilterField("Created", FilterFieldKind.DATE_RANGE),
    ),
)

# the file collection requests the file collection service works through, and their history (GET
# /api/v2/file-collections, the File Collections page)
FILE_COLLECTIONS_SCREEN = FilterScreen(
    name="file_collections",
    entry_model=FileCollectionFilterEntry,
    slugs=FILE_COLLECTION_FILTER_SLUGS,
    permission=("file_collection", "read"),
    fields=(
        FilterField("ID", FilterFieldKind.TEXT),
        FilterField("Collector", FilterFieldKind.TEXT),
        FilterField("Type", FilterFieldKind.TEXT),
        FilterField("Value", FilterFieldKind.TEXT),
        FilterField("Alert", FilterFieldKind.TEXT),
        FilterField("Status", FilterFieldKind.MULTI, FILE_COLLECTION_FILTER_OPTIONS["Status"]),
        FilterField("Result", FilterFieldKind.MULTI, FILE_COLLECTION_FILTER_OPTIONS["Result"]),
        FilterField("Created", FilterFieldKind.DATE_RANGE),
    ),
)

FILTER_SCREENS: dict[str, FilterScreen] = {
    ALERTS_SCREEN.name: ALERTS_SCREEN,
    DETECTION_POINTS_SCREEN.name: DETECTION_POINTS_SCREEN,
    SVS_SAMPLES_SCREEN.name: SVS_SAMPLES_SCREEN,
    SVS_VALIDATIONS_SCREEN.name: SVS_VALIDATIONS_SCREEN,
    SVS_TESTS_SCREEN.name: SVS_TESTS_SCREEN,
    SVS_RUNS_SCREEN.name: SVS_RUNS_SCREEN,
    SVS_COVERAGE_SCREEN.name: SVS_COVERAGE_SCREEN,
    SVS_COVERAGE_HISTORY_SCREEN.name: SVS_COVERAGE_HISTORY_SCREEN,
    SVS_WORKLIST_SCREEN.name: SVS_WORKLIST_SCREEN,
    SIGNATURE_TUNING_SCREEN.name: SIGNATURE_TUNING_SCREEN,
    REMEDIATIONS_SCREEN.name: REMEDIATIONS_SCREEN,
    FILE_COLLECTIONS_SCREEN.name: FILE_COLLECTIONS_SCREEN,
}


def register_filter_screen(screen: FilterScreen) -> None:
    if screen.name in FILTER_SCREENS:
        raise ValueError(f"filter screen {screen.name!r} is already registered")

    FILTER_SCREENS[screen.name] = screen


def get_filter_screen(name: str) -> FilterScreen:
    try:
        return FILTER_SCREENS[name]
    except KeyError:
        raise UnknownFilterScreen(f"unknown filter screen {name!r}") from None
