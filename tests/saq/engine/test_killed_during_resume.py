# vim: sw=4:ts=4:et:cc=120
#
# a worker that dies while its pass resumes delayed analyses of its own root loses nothing that a resume
# in a pass of its own would have kept (docs/ENGINE.md 10.2)
#

import os
from unittest.mock import Mock

import pytest

from saq.analysis.root import load_root
from saq.configuration.config import get_config
from saq.constants import F_TEST, STATE_ANALYSIS_PASS_RUNNING, AnalysisExecutionResult
from saq.database.model import Alert, DelayedAnalysis
from saq.database.pool import get_db
from saq.engine.configuration_manager import ConfigurationManager
from saq.engine.core import Engine
from saq.engine.engine_configuration import EngineConfiguration
from saq.engine.enums import EngineExecutionMode
from saq.engine.lock_manager.adapter import LockManagerAdapter
from saq.engine.lock_manager.distributed import DistributedLockManager
from saq.engine.node_manager.node_manager_interface import NodeManagerInterface
from saq.engine.tracking import TrackingReader, TrackingWriter
from saq.engine.worker import Worker
from saq.modules.test import DelayedAnalysisTestAnalysis, DelayedAnalysisTestModule
from saq.util.uuid import get_storage_dir
from tests.saq.helpers import create_root_analysis, log_count, make_delayed_analysis_due

# what AnalysisModuleMonitor does to a module that hangs, with an exit code of our own
KILLED = 7


def _run_engine(execution_mode=EngineExecutionMode.UNTIL_COMPLETE):
    engine = Engine()
    engine.configuration_manager.enable_module("test_delayed_analysis", "test_groups")
    engine.start_single_threaded(execution_mode=execution_mode)


def _run_engine_until_killed():
    """Runs the engine in a child process whose module kills it, then does what the worker that replaces
    it does first."""
    pid = os.fork()
    if pid == 0:
        try:
            with pytest.MonkeyPatch.context() as patch:
                # a single threaded worker does not track what it runs
                patch.setattr("saq.engine.worker.NullTrackingWriter", TrackingWriter)
                _run_engine()
        finally:
            os._exit(1)

    assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == KILLED
    get_db().rollback()
    (record,) = TrackingReader().recover_pending_failures()
    worker = Worker(
        name="replacement",
        configuration_manager=ConfigurationManager(EngineConfiguration()),
        node_manager=Mock(spec=NodeManagerInterface),
    )
    worker.lock_manager = LockManagerAdapter(lock_manager=DistributedLockManager(lock_owner="replacement"))
    assert worker._handle_failed_analysis(record)


def _delay(module, observable):
    return module.delay_analysis(observable, module.create_analysis(observable), minutes=5)


def _find(module, observable, description):
    observable.add_detection_point(description)
    module.create_analysis(observable)
    return AnalysisExecutionResult.COMPLETED


@pytest.fixture
def start(monkeypatch):
    """Queues a root whose observables the delaying module analyzes with the given methods. resume() also
    gets how many resumes came before it."""
    monkeypatch.setattr("saq.engine.executor.DUE_ANALYSIS_CHECK_FREQUENCY", 0)
    # a root that ends without an alert is deleted, like in the modes that detect
    monkeypatch.setattr(get_config().get_analysis_mode_config("test_groups"), "cleanup", True)
    # the only thing that saves the tree inside a pass is a resume
    get_config().global_settings.root_save_frequency = None
    resumes = []

    def _start(execute, resume, *values):
        def counted(self, observable, analysis):
            resumes.append(observable.value)
            return resume(self, observable, analysis, len(resumes) - 1)

        monkeypatch.setattr(DelayedAnalysisTestModule, "execute_analysis", execute)
        monkeypatch.setattr(DelayedAnalysisTestModule, "continue_analysis", counted)
        root = create_root_analysis(analysis_mode="test_groups")
        root.initialize_storage()
        for value in values:
            root.add_observable_by_spec(F_TEST, value)

        root.save()
        root.schedule()
        return root

    return _start


def _assert_alert(root, *detections: str):
    """Runs what is left of the root's work, and checks that it ends as one alert with the detections."""
    _run_engine()
    get_db().rollback()
    assert get_db().query(DelayedAnalysis).filter(DelayedAnalysis.uuid == root.uuid).count() == 0
    assert get_db().query(Alert).filter(Alert.uuid == root.uuid).count() == 1
    assert log_count("unable to create alert") == 0

    root = load_root(get_storage_dir(root.uuid))
    assert [d.description for d in root.all_detection_points] == list(detections)
    assert STATE_ANALYSIS_PASS_RUNNING not in root.state
    return root


@pytest.mark.integration
def test_what_the_first_answer_of_a_resume_pass_added_is_analyzed(start):
    def execute(self, observable):
        return _find(self, observable, "in new") if observable.value == "new" else _delay(self, observable)

    def resume(self, observable, analysis, earlier):
        if earlier:
            os._exit(KILLED)

        # the remote side gives its result once, so this must not be asked for again
        analysis.add_observable_by_spec(F_TEST, "new")
        return AnalysisExecutionResult.COMPLETED

    root = start(execute, resume, "a", "b")
    _run_engine(EngineExecutionMode.SINGLE_SHOT)
    assert make_delayed_analysis_due(root.uuid) == 2
    _run_engine_until_killed()

    # the answer is on disk, and what it added has not been analyzed
    saved = load_root(get_storage_dir(root.uuid))
    assert saved.get_observable_by_spec(F_TEST, "new").get_analysis(DelayedAnalysisTestAnalysis) is None

    root = _assert_alert(root, "in new")
    assert sorted(bool(o.get_analysis(DelayedAnalysisTestAnalysis).error)
                  for o in root.observables if o.value != "new") == [False, True]


@pytest.mark.integration
def test_the_rest_of_a_first_pass_is_analyzed(start):
    delayed = []

    def execute(self, observable):
        if observable.value == "late":
            return _find(self, observable, "in late")

        result = _delay(self, observable)
        delayed.append(observable.value)
        if len(delayed) == 2:
            make_delayed_analysis_due(self.get_root().uuid)

        return result

    def resume(self, observable, analysis, earlier):
        if earlier:
            os._exit(KILLED)

        analysis.add_observable_by_spec(F_TEST, "late")
        return AnalysisExecutionResult.COMPLETED

    root = start(execute, resume, "a", "b")
    # the row of the resume that hung is picked up before the first pass is run again
    _run_engine_until_killed()
    _assert_alert(root, "in late")


@pytest.mark.integration
def test_what_the_hung_module_found_before_it_delayed_is_kept(start):
    def execute(self, observable):
        observable.add_detection_point("before the delay")
        return self.delay_analysis(observable, self.create_analysis(observable), seconds=0)

    def resume(self, observable, analysis, earlier):
        os._exit(KILLED)

    root = start(execute, resume, "a")
    _run_engine_until_killed()
    _assert_alert(root, "before the delay")


@pytest.mark.integration
@pytest.mark.parametrize("root_save_frequency, values", [
    # what is on disk is from the save after the second resume
    (None, ["a", "b"]),
    # and here from the save after the module call that answered
    (0, ["a"]),
])
def test_what_is_left_when_a_later_module_call_hangs_is_analyzed(start, root_save_frequency, values):

    def execute(self, observable):
        if not observable.value.startswith("new"):
            return _delay(self, observable)

        os._exit(KILLED)

    def resume(self, observable, analysis, earlier):
        if not earlier:
            for value in ("new_1", "new_2"):
                analysis.add_observable_by_spec(F_TEST, value)

        return AnalysisExecutionResult.COMPLETED

    get_config().global_settings.root_save_frequency = root_save_frequency
    root = start(execute, resume, *values)
    _run_engine(EngineExecutionMode.SINGLE_SHOT)
    assert make_delayed_analysis_due(root.uuid) == len(values)
    _run_engine_until_killed()

    # whichever of the two did not hang
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(DelayedAnalysisTestModule, "execute_analysis", lambda self, o: _find(self, o, "in the other"))
        _assert_alert(root, "in the other")
