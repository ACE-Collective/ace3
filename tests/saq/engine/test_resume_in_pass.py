# vim: sw=4:ts=4:et:cc=120
#
# a pass resumes the delayed analyses of its own root that come due while it runs, between its module
# calls and under the lock it already holds (AnalysisExecutor._resume_due_analysis, docs/ENGINE.md 10.2)
#

import logging
from datetime import datetime, timedelta
from functools import partial
from types import SimpleNamespace

import pytest

from saq.analysis.root import RootAnalysis, load_root
from saq.configuration.config import get_analysis_module_config, get_config
from saq.constants import ANALYSIS_MODE_CORRELATION, DIRECTIVE_EXCLUDE_ALL, F_TEST, AnalysisExecutionResult
from saq.database.model import Alert, DelayedAnalysis
from saq.database.pool import get_db
from saq.database.util.delayed_analysis import add_delayed_analysis_request
from saq.engine.configuration_manager import ConfigurationManager
from saq.engine.core import Engine
from saq.engine.delayed_analysis import DelayedAnalysisRequest
from saq.engine.engine_configuration import EngineConfiguration
from saq.engine.enums import EngineExecutionMode
from saq.engine.errors import AnalysisTimeoutError
from saq.engine.execution_context import EngineExecutionContext
from saq.engine.executor import AnalysisExecutor
from saq.engine.tracking import NullTrackingWriter
from saq.engine.workload_manager.database import DatabaseWorkloadManager
from saq.engine.workload_manager.memory import MemoryWorkloadManager
from saq.modules.test import (
    KEY_ABANDONED,
    DelayedAnalysisTestAnalysis,
    DelayedAnalysisTestModule,
    WaitAnalysis_A,
    WaitAnalysis_B,
    WaitAnalyzerModule_A,
    WaitAnalyzerModule_B,
)
from saq.util.uuid import get_storage_dir
from tests.saq.helpers import (
    create_root_analysis,
    log_count,
    logged_with,
    make_delayed_analysis_due,
    search_log,
    the_error_with_traceback,
)

MODULE = "test_delayed_analysis"

# "delay|timeout" values for DelayedAnalysisTestModule, whose delays are over as soon as they are made
DUE_AT_ONCE = "0:00|1:00"


@pytest.fixture(autouse=True)
def look_for_due_analysis_after_every_module_call(monkeypatch):
    monkeypatch.setattr("saq.engine.executor.DUE_ANALYSIS_CHECK_FREQUENCY", 0)


@pytest.fixture
def recorded_calls(monkeypatch):
    """Logs each call of the delaying module, and gives it something to do that is not delayed: the
    engine's worker can be a child process, so what the module did comes back through the log."""
    execute_analysis = DelayedAnalysisTestModule.execute_analysis
    continue_analysis = DelayedAnalysisTestModule.continue_analysis

    def execute(self, test):
        logging.info(f"module call: execute {test.value}")
        if "|" not in test.value:
            return AnalysisExecutionResult.COMPLETED

        return execute_analysis(self, test)

    def resume(self, observable, analysis):
        logging.info(f"module call: continue {observable.value}")
        return continue_analysis(self, observable, analysis)

    monkeypatch.setattr(DelayedAnalysisTestModule, "execute_analysis", execute)
    monkeypatch.setattr(DelayedAnalysisTestModule, "continue_analysis", resume)
    return lambda: [r.getMessage().removeprefix("module call: ") for r in search_log("module call: ")]


def _create_root(*values: str) -> RootAnalysis:
    root = create_root_analysis(analysis_mode="test_groups")
    root.initialize_storage()
    for value in values:
        root.add_observable_by_spec(F_TEST, value)

    root.save()
    return root


def _run_engine(*modules: str, execution_mode=EngineExecutionMode.SINGLE_SHOT):
    engine = Engine()
    for module in (MODULE, *modules):
        engine.configuration_manager.enable_module(module, "test_groups")

    engine.start_single_threaded(execution_mode=execution_mode)


def _analysis(root: RootAnalysis, value: str) -> DelayedAnalysisTestAnalysis:
    """The delaying module's analysis of the observable with the given value, as saved on disk."""
    root = load_root(get_storage_dir(root.uuid))
    return root.get_observable_by_spec(F_TEST, value).get_and_load_analysis(DelayedAnalysisTestAnalysis)


def _requests(root: RootAnalysis):
    get_db().rollback()
    return get_db().query(DelayedAnalysis).filter(DelayedAnalysis.uuid == root.uuid)


@pytest.mark.integration
def test_a_first_pass_resumes_what_comes_due_before_it_ends(recorded_calls):
    values = [DUE_AT_ONCE, "0:00|2:00", "0:00|3:00"]
    root = _create_root(*values)
    root.schedule()
    _run_engine("test_post_analysis")

    # one work item did it all, and no resume waited for the rest of the stack
    calls = [call.split() for call in recorded_calls()]
    assert [action for action, _ in calls] == ["execute", "continue"] * 3
    assert all(calls[n][1] == calls[n + 1][1] for n in (0, 2, 4))
    for value in values:
        analysis = _analysis(root, value)
        assert analysis.request_count == 2
        assert analysis.completed
        assert not analysis.delayed

    assert _requests(root).count() == 0
    assert log_count("entering final analysis for") >= 1
    assert log_count("execute_post_analysis called") == 1


@pytest.mark.integration
def test_a_pass_looks_once_more_before_it_ends(monkeypatch):
    # after its first look, the pass is over long before the next one is allowed
    monkeypatch.setattr("saq.engine.executor.DUE_ANALYSIS_CHECK_FREQUENCY", 3600)
    values = [DUE_AT_ONCE, "0:00|2:00", "0:00|3:00"]
    root = _create_root(*values)
    root.schedule()
    _run_engine()

    assert all(_analysis(root, value).completed for value in values)
    assert _requests(root).count() == 0


@pytest.mark.integration
def test_a_resume_pass_resumes_everything_else_that_is_due(monkeypatch):
    continue_analysis = DelayedAnalysisTestModule.continue_analysis

    def detect(self, observable, analysis):
        observable.add_detection_point(f"found in {observable.value}")
        return continue_analysis(self, observable, analysis)

    monkeypatch.setattr(DelayedAnalysisTestModule, "continue_analysis", detect)
    values = ["5:00|10:00", "6:00|10:00", "7:00|10:00"]
    root = _create_root(*values)
    root.schedule()
    _run_engine()

    assert make_delayed_analysis_due(root.uuid) == 3
    _run_engine("test_post_analysis")

    for value in values:
        analysis = _analysis(root, value)
        assert analysis.request_count == 2
        assert analysis.completed

    # the pass that resumed the last of them is the root's last: it left no work outstanding, so its
    # detections were handled
    assert _requests(root).count() == 0
    assert log_count("execute_post_analysis called") == 1
    root = load_root(get_storage_dir(root.uuid))
    assert len(root.all_detection_points) == 3
    assert root.analysis_mode == ANALYSIS_MODE_CORRELATION


@pytest.mark.integration
def test_a_module_that_delays_again_is_not_resumed_early_by_the_request_the_pass_is_for(monkeypatch):
    def delay_again(self, observable, analysis):
        logging.info("module call: delayed again")
        return self.delay_analysis(observable, analysis, minutes=5, timeout_minutes=10)

    monkeypatch.setattr(DelayedAnalysisTestModule, "continue_analysis", delay_again)
    root = _create_root("5:00|10:00")
    root.schedule()
    _run_engine()
    assert make_delayed_analysis_due(root.uuid) == 1
    _run_engine()

    # that request is still queued, and due, until the pass ends
    assert log_count("module call: delayed again") == 1
    assert _analysis(root, "5:00|10:00").delayed
    assert _requests(root).count() == 1


@pytest.mark.integration
@pytest.mark.parametrize("again, on_disk", [
    (False, "completed=True delayed=False"),
    (True, "completed=False delayed=True"),
])
def test_the_tree_is_saved_before_the_request_is_deleted(monkeypatch, again, on_disk):
    delete_request = DatabaseWorkloadManager.delete_delayed_analysis_request

    def check_disk(self, request):
        analysis = load_root(request.storage_dir).get_observable(request.observable_uuid).get_analysis(
            DelayedAnalysisTestAnalysis)
        logging.info(f"on disk completed={analysis.completed} delayed={analysis.delayed}")
        return delete_request(self, request)

    monkeypatch.setattr(DatabaseWorkloadManager, "delete_delayed_analysis_request", check_disk)
    if again:
        monkeypatch.setattr(DelayedAnalysisTestModule, "continue_analysis",
                            lambda self, observable, analysis: self.delay_analysis(observable, analysis, minutes=5))

    # the only thing that can have saved the tree is the resume
    get_config().global_settings.root_save_frequency = None
    root = _create_root(DUE_AT_ONCE)
    root.schedule()
    _run_engine()

    assert [r.getMessage() for r in search_log("on disk completed=")] == [f"on disk {on_disk}"]
    # what is left is the row of the new delay
    assert _requests(root).count() == (1 if again else 0)


@pytest.mark.integration
def test_what_a_resume_answered_is_on_disk_before_the_next_one_runs(monkeypatch):
    # a module that hangs gets its worker killed, and a module that took its result from the remote side
    # cannot always take it twice
    continue_analysis = DelayedAnalysisTestModule.continue_analysis

    def look_at_disk(self, observable, analysis):
        root = load_root(self.get_root().storage_dir)
        completed = [o.value for o in root.observables if o.get_analysis(DelayedAnalysisTestAnalysis).completed]
        logging.info(f"on disk for {observable.value}: completed={sorted(completed)} rows={_requests(root).count()}")
        return continue_analysis(self, observable, analysis)

    monkeypatch.setattr(DelayedAnalysisTestModule, "continue_analysis", look_at_disk)
    # the only thing that can have saved the tree is the resume
    get_config().global_settings.root_save_frequency = None
    values = ["5:00|10:00", "6:00|10:00", "7:00|10:00"]
    root = _create_root(*values)
    root.schedule()
    _run_engine()
    assert make_delayed_analysis_due(root.uuid) == 3
    _run_engine()

    # the rows are all still there: a cancel would leave them to bring the work item that takes over
    assert [r.getMessage() for r in search_log("on disk for")] == [
        f"on disk for {values[0]}: completed=[] rows=3",
        f"on disk for {values[1]}: completed={values[:1]} rows=3",
        f"on disk for {values[2]}: completed={values[:2]} rows=3",
    ]
    assert all(_analysis(root, value).completed for value in values)
    assert _requests(root).count() == 0


@pytest.mark.integration
def test_a_second_resume_in_the_pass_sees_what_the_first_one_changed(monkeypatch):
    # a resume reads the details from disk, so what the resume this pass was queued for changed has to be
    # there: the module would poll the job it is done with, and start the next one again
    def poll_twice(self, observable, analysis):
        logging.info(f"details at resume: {analysis.request_count}")
        analysis.details["request_count"] += 1
        if analysis.request_count == 2:
            return self.delay_analysis(observable, analysis, seconds=0)

        return AnalysisExecutionResult.COMPLETED

    monkeypatch.setattr(DelayedAnalysisTestModule, "continue_analysis", poll_twice)
    get_config().global_settings.root_save_frequency = None
    root = _create_root("5:00|10:00")
    root.schedule()
    _run_engine()
    assert make_delayed_analysis_due(root.uuid) == 1
    _run_engine()

    assert [r.getMessage() for r in search_log("details at resume")] == ["details at resume: 1", "details at resume: 2"]
    analysis = _analysis(root, "5:00|10:00")
    assert analysis.completed
    assert analysis.request_count == 3


def _wait_on_b(monkeypatch, **methods):
    """Runs one pass with test_wait_a and test_wait_b on one observable, whose methods are given as
    a_execute, b_continue and so on. Returns the calls they made, and the two analyses."""
    for name, method in methods.items():
        module, action = name.split("_")

        def logged(self, *args, name=name, method=method):
            logging.info(f"wait call: {name}")
            return method(self, *args)

        monkeypatch.setattr(
            {"a": WaitAnalyzerModule_A, "b": WaitAnalyzerModule_B}[module], f"{action}_analysis", logged, raising=False)

    root = _create_root("test")
    root.schedule()
    engine = Engine()
    for module in ("test_wait_a", "test_wait_b"):
        engine.configuration_manager.enable_module(module, "test_groups")

    engine.start_single_threaded(execution_mode=EngineExecutionMode.SINGLE_SHOT)
    observable = load_root(get_storage_dir(root.uuid)).get_observable_by_spec(F_TEST, "test")
    calls = [r.getMessage().removeprefix("wait call: ") for r in search_log("wait call: ")]
    return calls, observable.get_analysis(WaitAnalysis_A), observable.get_analysis(WaitAnalysis_B)


def _complete(self, observable, *args):
    self.create_analysis(observable)
    return AnalysisExecutionResult.COMPLETED


def _delay_by_zero(self, observable):
    return self.delay_analysis(observable, self.create_analysis(observable), seconds=0)


def _complete_after_b(self, observable, *args):
    self.wait_for_analysis(observable, WaitAnalysis_B)
    return _complete(self, observable)


@pytest.mark.integration
def test_a_module_that_waits_on_a_delayed_analysis_runs_in_the_pass_that_resumes_it(monkeypatch):
    # so that the resume is the one at the end of the pass
    monkeypatch.setattr("saq.engine.executor.DUE_ANALYSIS_CHECK_FREQUENCY", 3600)
    calls, a, b = _wait_on_b(
        monkeypatch, a_execute=_complete_after_b, b_execute=_delay_by_zero, b_continue=_complete)

    assert calls[-2:] == ["b_continue", "a_execute"]
    assert b.completed
    assert a.completed


@pytest.mark.integration
def test_a_module_that_waits_while_it_is_resumed_is_continued_and_not_started_over(monkeypatch):
    calls, a, b = _wait_on_b(
        monkeypatch, a_execute=_delay_by_zero, a_continue=_complete_after_b, b_execute=_complete)

    assert calls.count("a_execute") == 1
    assert calls[-1] == "a_continue"
    assert b.completed
    assert a.completed


@pytest.mark.integration
def test_a_module_that_always_delays_by_zero_does_not_keep_the_pass_going(recorded_calls, monkeypatch):
    def delay_again(self, observable, analysis):
        logging.info("module call: delayed again")
        return self.delay_analysis(observable, analysis, seconds=0)

    monkeypatch.setattr(DelayedAnalysisTestModule, "continue_analysis", delay_again)
    # what a pass that never ends would run into
    get_config().global_settings.maximum_cumulative_analysis_fail_time = 15
    root = _create_root(DUE_AT_ONCE, "other_1", "other_2", "other_3")
    root.schedule()
    _run_engine()

    assert log_count("ACE took too long to analyze") == 0
    calls = recorded_calls()
    assert {"execute other_1", "execute other_2", "execute other_3"} < set(calls)
    # it is resumed at most once for each thing the pass takes off its stack: the four observables, and
    # its own observable again because it gained an analysis
    assert 1 <= calls.count("delayed again") <= 5
    # and a later pass goes on with it
    assert _analysis(root, DUE_AT_ONCE).delayed
    assert _requests(root).count() == 1


class _Requests:
    """A workload manager that always has the same delayed analysis requests due."""

    def __init__(self, *requests):
        self.requests = requests
        self.checks = 0
        self.deleted = []

    def get_due_delayed_analysis_requests(self, root):
        self.checks += 1
        return list(self.requests)

    def delete_delayed_analysis_request(self, request):
        self.deleted.append(request)


@pytest.fixture
def due_analysis():
    """An executor and context in the middle of a pass on a root with one delayed analysis that is due."""
    root = create_root_analysis()
    root.initialize_storage()
    observable = root.add_observable_by_spec(F_TEST, DUE_AT_ONCE)
    analysis = DelayedAnalysisTestAnalysis()
    observable.add_analysis(analysis)
    analysis.delayed = True

    configuration_manager = ConfigurationManager(EngineConfiguration())
    configuration_manager.enable_module(MODULE, "test_groups")
    configuration_manager.load_modules()
    requests = _Requests(
        DelayedAnalysisRequest(root.uuid, observable.uuid, MODULE, datetime.now(), root.storage_dir, database_id=1))
    executor = AnalysisExecutor(
        configuration_manager=configuration_manager,
        delayed_analysis_interface=None,
        tracking_message_manager=NullTrackingWriter("test"),
        workload_manager=requests,
    )
    return SimpleNamespace(executor=executor, context=EngineExecutionContext(root), requests=requests, analysis=analysis)


@pytest.mark.unit
@pytest.mark.parametrize("seconds_on_repeats, stack_empty, expected", [
    (1, False, True),
    # more than half of the 10 seconds the pass has run
    (6, False, False),
    # nothing else to do: a pass of its own goes on with it
    (1, True, False),
])
def test_an_analysis_is_resumed_again_only_while_the_rest_of_the_stack_gets_its_share(
        due_analysis, monkeypatch, seconds_on_repeats, stack_empty, expected):
    monkeypatch.setattr(due_analysis.executor, "_resume_in_pass", lambda *args: True)
    due_analysis.context.resumed_in_pass.add(due_analysis.analysis.uuid)
    due_analysis.context.repeat_resume_seconds = seconds_on_repeats

    started = datetime.now() - timedelta(seconds=10)
    assert due_analysis.executor._resume_due_analysis(due_analysis.context, started, 0, stack_empty) is expected
    assert len(due_analysis.requests.deleted) == (1 if expected else 0)


@pytest.mark.unit
@pytest.mark.parametrize("second", ["repeat over its share", "cancelled first"])
def test_only_the_answered_request_of_a_round_is_finished(due_analysis, monkeypatch, second):
    # an analysis whose row is deleted without a resume stays delayed for good
    context = due_analysis.context
    observable = context.root.add_observable_by_spec(F_TEST, "0:00|2:00")
    analysis = DelayedAnalysisTestAnalysis()
    observable.add_analysis(analysis)
    analysis.delayed = True
    (answered,) = due_analysis.requests.requests
    due_analysis.requests.requests = (answered, DelayedAnalysisRequest(
        context.root.uuid, observable.uuid, MODULE, datetime.now(), context.root.storage_dir, database_id=2))

    def answer(context, request, *args):
        request.analysis.delayed = False
        if second == "cancelled first":
            # an analyst's disposition while the first one's module ran
            context.cancel_analysis()

        return True

    monkeypatch.setattr(due_analysis.executor, "_resume_in_pass", answer)
    if second == "repeat over its share":
        context.resumed_in_pass.add(analysis.uuid)
        context.repeat_resume_seconds = 1000

    assert due_analysis.executor._resume_due_analysis(context, datetime.now(), 0)
    assert list(context.finished_requests.values()) == [answered]
    assert analysis.delayed


@pytest.mark.unit
def test_time_spent_on_repeats_counts_against_their_share(due_analysis, monkeypatch):
    context = due_analysis.context
    clock = SimpleNamespace(now=100.0)

    def takes(seconds, result=None):
        def call(*args):
            clock.now += seconds
            return result

        return call

    monkeypatch.setattr("saq.engine.executor.time", SimpleNamespace(monotonic=lambda: clock.now))
    monkeypatch.setattr(due_analysis.executor, "_resume_in_pass", takes(5, result=True))
    monkeypatch.setattr(context.root, "save", takes(2))
    resume = partial(due_analysis.executor._resume_due_analysis, context, datetime.now(), 0)

    # the first resume of an analysis is not a repeat
    assert resume()
    assert context.repeat_resume_seconds == 0

    # a repeat is, and so are the saves before and after it
    context.resumed_in_pass.add(due_analysis.analysis.uuid)
    assert resume()
    assert context.repeat_resume_seconds == 9

    # which is more than half of a pass that started just now
    assert not resume()
    assert len(due_analysis.requests.deleted) == 2


@pytest.mark.unit
def test_a_due_request_whose_module_produced_nothing_is_dropped(due_analysis, caplog):
    # a worker died with the request queued and nothing saved, and on the rerun the module had no answer
    context = due_analysis.context
    observable = context.root.add_observable_by_spec(F_TEST, "no answer")
    observable.add_no_analysis(DelayedAnalysisTestAnalysis())
    request = DelayedAnalysisRequest(
        context.root.uuid, observable.uuid, MODULE, datetime.now(), context.root.storage_dir, database_id=2)
    due_analysis.requests.requests = (request,)

    # once, however often the pass looks before it ends and the row is deleted
    for _ in range(2):
        assert not due_analysis.executor._resume_due_analysis(context, datetime.now(), 0)

    assert list(context.finished_requests.values()) == [request]
    (record,) = logged_with(caplog, logging.INFO, observable_uuid=observable.uuid)
    assert record.getMessage() == f"dropping {request}: its module produced no analysis when it ran again"


@pytest.mark.integration
def test_a_request_whose_module_produced_nothing_does_not_lose_the_alert(monkeypatch):
    # the same request, as the last work of its root: the pass before it left the detections to this one
    def detect(self, observable):
        observable.add_detection_point("found")
        return AnalysisExecutionResult.COMPLETED

    monkeypatch.setattr(DelayedAnalysisTestModule, "execute_analysis", detect)
    root = _create_root("no answer")
    assert add_delayed_analysis_request(
        root, root.get_observable_by_spec(F_TEST, "no answer"), SimpleNamespace(name=MODULE), 0, 5, 0)
    root.schedule()
    _run_engine()
    assert load_root(get_storage_dir(root.uuid)).analysis_mode == "test_groups"

    assert make_delayed_analysis_due(root.uuid) == 1
    _run_engine()
    assert log_count("error orchestrating analysis") == 0
    assert _requests(root).count() == 0
    assert get_db().query(Alert).filter(Alert.uuid == root.uuid).count() == 1
    assert load_root(get_storage_dir(root.uuid)).analysis_mode == ANALYSIS_MODE_CORRELATION


@pytest.mark.unit
@pytest.mark.parametrize("nothing_to_resume", ["nothing due", "a repeat over its share"])
def test_a_pass_that_resumes_nothing_does_not_save_the_tree(due_analysis, monkeypatch, nothing_to_resume):
    context = due_analysis.context
    if nothing_to_resume == "nothing due":
        due_analysis.requests.requests = ()
    else:
        context.resumed_in_pass.add(due_analysis.analysis.uuid)
        context.repeat_resume_seconds = 1000

    monkeypatch.setattr(context.root, "save", lambda: pytest.fail("the tree was saved"))
    assert not due_analysis.executor._resume_due_analysis(context, datetime.now(), 0)


@pytest.mark.unit
def test_an_analysis_not_resumed_yet_does_not_wait_for_a_share(due_analysis, monkeypatch):
    monkeypatch.setattr(due_analysis.executor, "_resume_in_pass", lambda *args: True)
    due_analysis.context.repeat_resume_seconds = 1000
    assert due_analysis.executor._resume_due_analysis(due_analysis.context, datetime.now(), 0, stack_empty=True)


@pytest.mark.unit
def test_due_analysis_is_looked_for_at_most_once_per_interval(due_analysis, monkeypatch):
    monkeypatch.setattr("saq.engine.executor.DUE_ANALYSIS_CHECK_FREQUENCY", 60)
    monkeypatch.setattr(due_analysis.executor, "_resume_in_pass", lambda *args: False)
    for _ in range(5):
        due_analysis.executor._resume_due_analysis(due_analysis.context, datetime.now(), 0)

    assert due_analysis.requests.checks == 1


@pytest.mark.unit
def test_a_root_with_nothing_delayed_is_not_looked_up(due_analysis):
    due_analysis.analysis.delayed = False
    assert not due_analysis.executor._resume_due_analysis(due_analysis.context, datetime.now(), 0)
    assert due_analysis.requests.checks == 0


def _interrupt_resume_in_pass(monkeypatch, method: str, interrupt):
    """interrupt(context) runs before method, but only while a resume inside the pass has not called
    its module yet."""
    original = getattr(AnalysisExecutor, method)

    def interrupted(self, context, *args, **kwargs):
        if context.resuming_request not in (None, context.delayed_analysis_request):
            interrupt(context)

        return original(self, context, *args, **kwargs)

    monkeypatch.setattr(AnalysisExecutor, method, interrupted)


@pytest.mark.integration
def test_a_resume_cancelled_before_its_module_ran_stays_queued(monkeypatch):
    # an analyst's disposition, a shutdown or a lost lock
    with monkeypatch.context() as patch:
        _interrupt_resume_in_pass(patch, "_check_for_alert_disposition", lambda context: context.cancel_analysis())
        root = _create_root(DUE_AT_ONCE)
        root.schedule()
        _run_engine()

    analysis = _analysis(root, DUE_AT_ONCE)
    assert analysis.delayed
    assert analysis.request_count == 1
    assert _requests(root).count() == 1
    assert log_count("was not continued") == 0

    _run_engine()
    analysis = _analysis(root, DUE_AT_ONCE)
    assert analysis.completed
    assert analysis.request_count == 2


@pytest.mark.integration
def test_a_resume_aborted_before_its_module_ran_is_handed_to_its_module(monkeypatch):
    def out_of_time(context):
        raise AnalysisTimeoutError("cumulative analysis time exceeded")

    values = ["5:00|10:00", "6:00|10:00", "7:00|10:00"]
    root = _create_root(*values)
    root.schedule()
    _run_engine()

    # the pass queued for the first aborts as it resumes the second, which drops the third too
    assert make_delayed_analysis_due(root.uuid) == 3
    _interrupt_resume_in_pass(monkeypatch, "_check_for_analysis_timeout", out_of_time)
    _run_engine()

    assert _analysis(root, values[0]).completed
    assert KEY_ABANDONED not in _analysis(root, values[0]).details
    for value in values[1:]:
        analysis = _analysis(root, value)
        assert analysis.details[KEY_ABANDONED] is True
        assert analysis.request_count == 1
        assert not analysis.delayed

    assert _requests(root).count() == 0


@pytest.mark.integration
def test_a_resume_its_module_turns_down_is_released(recorded_calls):
    values = ["5:00|10:00", "6:00|10:00"]
    root = _create_root(*values)
    root.schedule()
    _run_engine()

    # excluded from all analysis after it was delayed
    saved = load_root(get_storage_dir(root.uuid))
    saved.get_observable_by_spec(F_TEST, values[1]).add_directive(DIRECTIVE_EXCLUDE_ALL)
    saved.save()
    assert make_delayed_analysis_due(root.uuid) == 2
    _run_engine()

    assert _analysis(root, values[0]).completed
    analysis = _analysis(root, values[1])
    assert not analysis.delayed
    assert not analysis.completed
    assert f"continue {values[1]}" not in recorded_calls()
    assert log_count("was not continued") == 1
    assert _requests(root).count() == 0


@pytest.mark.integration
def test_a_request_that_does_not_resolve_is_dropped():
    root = _create_root(DUE_AT_ONCE)
    # its observable never made it to disk: the worker that recorded it died first
    assert add_delayed_analysis_request(
        root, SimpleNamespace(uuid="00000000-0000-0000-0000-000000000000"), SimpleNamespace(name=MODULE), 0, 0, 0)
    # the pass is on the root, not on the request, which would otherwise be picked up first
    get_db().query(DelayedAnalysis).update({"delayed_until": datetime.now() + timedelta(seconds=2)})
    get_db().commit()
    root.schedule()
    with pytest.MonkeyPatch.context() as patch:
        # due as soon as the pass looks
        get_due = DatabaseWorkloadManager.get_due_delayed_analysis_requests

        def make_due(self, root):
            get_db().query(DelayedAnalysis).update({"delayed_until": datetime.now() - timedelta(minutes=1)})
            get_db().commit()
            return get_due(self, root)

        patch.setattr(DatabaseWorkloadManager, "get_due_delayed_analysis_requests", make_due)
        _run_engine()

    assert log_count("unable to load observable 00000000-0000-0000-0000-000000000000") == 1
    assert _analysis(root, DUE_AT_ONCE).completed
    assert _requests(root).count() == 0


def _fail(*args, **kwargs):
    raise RuntimeError("database is gone")


@pytest.mark.integration
def test_a_failed_lookup_leaves_the_resume_to_a_pass_of_its_own(monkeypatch, caplog):
    monkeypatch.setattr(DatabaseWorkloadManager, "get_due_delayed_analysis_requests", _fail)
    root = _create_root(DUE_AT_ONCE, "0:00|2:00")
    root.schedule()
    _run_engine(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    errors = logged_with(caplog, logging.ERROR, root_uuid=root.uuid)
    assert errors
    assert all("unable to get the due delayed analysis of" in r.getMessage() and r.exc_info[1] for r in errors)
    for value in (DUE_AT_ONCE, "0:00|2:00"):
        assert _analysis(root, value).completed
        assert _analysis(root, value).request_count == 2


@pytest.mark.integration
def test_a_request_that_could_not_be_deleted_is_not_continued_twice(monkeypatch, caplog):
    monkeypatch.setattr(DatabaseWorkloadManager, "delete_delayed_analysis_request", _fail)
    root = _create_root(DUE_AT_ONCE)
    root.schedule()
    _run_engine(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    error = the_error_with_traceback(caplog, root_uuid=root.uuid)
    assert "unable to delete the resumed delayed analysis request" in error.getMessage()
    analysis = _analysis(root, DUE_AT_ONCE)
    assert analysis.completed
    assert analysis.request_count == 2
    # the request was still queued, and a pass of its own cleared it
    assert _requests(root).count() == 0


@pytest.mark.integration
def test_a_delay_requested_in_final_analysis_is_continued(monkeypatch):
    def wait_for_the_final_tree(self, test):
        # not completed, or the module is not called again in final analysis
        self.create_analysis(test).completed = False
        return AnalysisExecutionResult.INCOMPLETE

    def delay(self, test):
        return self.delay_analysis(test, test.get_and_load_analysis(DelayedAnalysisTestAnalysis), seconds=0)

    monkeypatch.setattr(DelayedAnalysisTestModule, "execute_analysis", wait_for_the_final_tree)
    monkeypatch.setattr(DelayedAnalysisTestModule, "execute_final_analysis", delay)
    root = _create_root("test")
    root.schedule()
    _run_engine()

    # through continue_analysis, not a second execute_final_analysis
    analysis = _analysis(root, "test")
    assert analysis.request_count == 2
    assert analysis.completed
    assert _requests(root).count() == 0


@pytest.mark.integration
def test_an_analysis_that_fails_when_resumed_is_not_retried_by_the_same_pass(recorded_calls, monkeypatch):
    # its observable is still on the stack, and a retry would do what the module did before the delay again,
    # remote calls included, which nobody asked for
    def fail(self, observable, analysis):
        logging.info("module call: failed")
        analysis.error = "the host is offline"
        return AnalysisExecutionResult.COMPLETED

    monkeypatch.setattr(DelayedAnalysisTestModule, "allow_reanalysis_on_failure", True)
    monkeypatch.setattr(DelayedAnalysisTestModule, "continue_analysis", fail)
    root = _create_root(DUE_AT_ONCE)
    root.schedule()
    _run_engine()

    assert recorded_calls() == [f"execute {DUE_AT_ONCE}", "failed"]
    assert _analysis(root, DUE_AT_ONCE).error == "the host is offline"

    # the next work item on the root does retry it
    load_root(get_storage_dir(root.uuid)).schedule()
    _run_engine()
    assert recorded_calls().count(f"execute {DUE_AT_ONCE}") == 2


@pytest.mark.integration
def test_the_automation_limit_does_not_stop_a_resume_inside_the_pass():
    get_analysis_module_config(MODULE).automation_limit = 2
    root = _create_root(DUE_AT_ONCE, "0:00|2:00", "0:00|3:00")
    root.schedule()
    _run_engine()

    analyses = load_root(get_storage_dir(root.uuid)).get_analysis_by_type(DelayedAnalysisTestAnalysis)
    assert [a.completed for a in analyses] == [True, True]
    assert log_count("was not continued") == 0


@pytest.mark.integration
def test_an_analysis_resumed_inside_the_pass_is_cached_whole(recorded_calls, monkeypatch):
    execute_analysis = DelayedAnalysisTestModule.execute_analysis

    def tag_then_delay(self, test):
        test.add_tag("before_the_delay")
        return execute_analysis(self, test)

    monkeypatch.setattr(DelayedAnalysisTestModule, "execute_analysis", tag_then_delay)
    get_analysis_module_config(MODULE).cache_ttl = timedelta(hours=1)
    first = _create_root(DUE_AT_ONCE)
    first.schedule()
    _run_engine()
    assert recorded_calls() == [f"execute {DUE_AT_ONCE}", f"continue {DUE_AT_ONCE}"]

    # the replay has what the module did before the delay and what it answered after it
    second = _create_root(DUE_AT_ONCE)
    second.schedule()
    _run_engine()
    assert len(recorded_calls()) == 2
    assert _analysis(second, DUE_AT_ONCE).request_count == 2
    assert load_root(get_storage_dir(second.uuid)).get_observable_by_spec(F_TEST, DUE_AT_ONCE).has_tag(
        "before_the_delay")


@pytest.mark.integration
@pytest.mark.parametrize("manager_class", [DatabaseWorkloadManager, MemoryWorkloadManager])
def test_only_the_due_requests_of_the_root_are_returned_and_deleted(manager_class):
    # neither method takes a lock, so there is no lock manager to give them
    manager = manager_class(
        lock_manager=None, configuration_manager=ConfigurationManager(EngineConfiguration()), node_manager=None)
    root = _create_root("first", "second", "later")
    other_root = _create_root("first")
    module = SimpleNamespace(name=MODULE)
    first, second, later = (root.get_observable_by_spec(F_TEST, v) for v in ("first", "second", "later"))
    assert manager.add_delayed_analysis_request(root, second, module, 0, 0, -10)
    assert manager.add_delayed_analysis_request(root, first, module, 0, 0, -20)
    assert manager.add_delayed_analysis_request(root, later, module, 1, 0, 0)
    assert manager.add_delayed_analysis_request(other_root, other_root.observables[0], module, 0, 0, -10)

    due = manager.get_due_delayed_analysis_requests(root)
    assert [r.observable_uuid for r in due] == [first.uuid, second.uuid]
    assert {(r.uuid, r.analysis_module_str, r.storage_dir) for r in due} == {(root.uuid, MODULE, root.storage_dir)}

    manager.delete_delayed_analysis_request(due[0])
    assert [r.observable_uuid for r in manager.get_due_delayed_analysis_requests(root)] == [second.uuid]
    assert len(manager.get_due_delayed_analysis_requests(other_root)) == 1
    assert manager.delayed_analysis_queue_size == 3
