"""The engine on a root with an observable whose stored value its type now rejects, which loading
the root keeps and marks invalid (#1415)."""
import json
from types import SimpleNamespace

import pytest

from saq.analysis.root import RootAnalysis, load_root
from saq.analysis.serialize.root_serializer import KEY_OBSERVABLE_STORE
from saq.constants import F_MD5
from saq.database.util.delayed_analysis import add_delayed_analysis_request
from saq.engine.core import Engine
from saq.engine.enums import EngineExecutionMode
from saq.modules.test import DelayedAnalysisTestAnalysis, DelayedAnalysisTestModule, GenericTestAnalysis
from saq.util.hashing import EMPTY_CONTENT_MD5
from saq.util.uuid import get_storage_dir
from tests.saq.helpers import log_count

VALID_MD5 = "a3aa6e1cf9973fd30868021b2dd7b5cf"
OTHER_VALID_MD5 = "5d41402abc4b2a76b9719d911017c592"


def _store_value(root: RootAnalysis, observable_uuid: str, value: str):
    """Rewrites the stored value of an observable in data.json, as a root saved before its type's rule
    got stricter has it."""
    with open(root.json_path, "r") as fp:
        stored = json.load(fp)

    stored[KEY_OBSERVABLE_STORE][observable_uuid]["value"] = value

    with open(root.json_path, "w") as fp:
        json.dump(stored, fp)


@pytest.mark.integration
def test_engine_does_not_analyze_an_invalid_observable(root_analysis):
    root_analysis.analysis_mode = "test_groups"
    invalid = root_analysis.add_observable_by_spec(F_MD5, VALID_MD5)
    valid = root_analysis.add_observable_by_spec(F_MD5, OTHER_VALID_MD5)
    root_analysis.save()
    _store_value(root_analysis, invalid.uuid, EMPTY_CONTENT_MD5)
    root_analysis.schedule()

    engine = Engine()
    # generic_test accepts every type
    engine.configuration_manager.enable_module("generic_test", "test_groups")
    engine.start_single_threaded(execution_mode=EngineExecutionMode.SINGLE_SHOT)

    root = load_root(get_storage_dir(root_analysis.uuid))
    assert root.get_observable(invalid.uuid).invalid
    assert root.get_observable(invalid.uuid).value == EMPTY_CONTENT_MD5
    assert root.get_observable(invalid.uuid).get_analysis(GenericTestAnalysis) is None
    assert root.get_observable(valid.uuid).get_analysis(GenericTestAnalysis)
    assert log_count("entering final analysis for") == 1


@pytest.mark.integration
@pytest.mark.parametrize("invalid", [True, False], ids=["invalid", "valid"])
def test_delayed_analysis_on_an_invalid_observable_does_not_hold_the_root(root_analysis, monkeypatch, invalid):
    # the module would accept the observable but for its value, so that is the only thing that stops it
    monkeypatch.setattr(DelayedAnalysisTestModule, "valid_observable_types", property(lambda self: F_MD5))
    root_analysis.analysis_mode = "test_groups"
    observable = root_analysis.add_observable_by_spec(F_MD5, VALID_MD5)
    # the delayed analysis was outstanding when the deploy that tightened the type's rule went out
    analysis = DelayedAnalysisTestAnalysis()
    observable.add_analysis(analysis)
    analysis.completed = False
    analysis.delayed = True
    root_analysis.save()
    assert add_delayed_analysis_request(
        root_analysis, observable, SimpleNamespace(name="test_delayed_analysis"), 0, 0, 0,
    )
    if invalid:
        _store_value(root_analysis, observable.uuid, EMPTY_CONTENT_MD5)

    engine = Engine()
    engine.configuration_manager.enable_module("test_delayed_analysis", "test_groups")
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root_analysis.uuid))
    assert root.get_observable(observable.uuid).invalid is invalid
    assert not root.delayed
    analysis = root.get_observable(observable.uuid).get_and_load_analysis(DelayedAnalysisTestAnalysis)
    # the module is called on it again only when its value is valid
    assert analysis.request_count == (1 if invalid else 2)
    assert log_count("entering final analysis for") == 1
