from datetime import datetime, timedelta
from glob import glob
import json
import logging
from multiprocessing import cpu_count
import os
import re
import signal
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
import uuid
import pytest

from saq.analysis.analysis import Analysis, UnknownAnalysis
from saq.analysis.io_tracking import _get_io_read_count, _get_io_write_count
from saq.analysis.observable import Observable
from saq.analysis.root import RootAnalysis, load_root
from saq.configuration.config import get_analysis_module_config, get_config, get_engine_config
from saq.constants import ANALYSIS_MODE_CORRELATION, ANALYSIS_MODE_DISPOSITIONED, DIRECTIVE_ARCHIVE, DIRECTIVE_IGNORE_AUTOMATION_LIMITS, DISPOSITION_FALSE_POSITIVE, DISPOSITION_IGNORE, F_FILE, F_FQDN, F_HOSTNAME, F_IPV4, NODE_STATUS_RUNNING, F_TEST, F_USER, STATE_POST_ANALYSIS_EXECUTED
from saq.database.model import Alert, DelayedAnalysis, User, Workload, load_alert
from saq.database.pool import get_db, get_db_connection
from saq.database.util.alert import set_dispositions
from saq.database.util.delayed_analysis import add_delayed_analysis_request
from saq.database.util.locking import acquire_lock
from saq.database.util.node import get_node_excluded_analysis_modes, get_node_included_analysis_modes, node_supports_any_analysis_mode, set_node_status
from saq.database.util.tag_mapping import add_observable_tag_mapping
from saq.database.util.workload import add_workload
from saq.engine.core import Engine
from saq.engine.engine_configuration import EngineConfiguration
from saq.engine.enums import EngineExecutionMode, EngineType
from saq.engine.errors import AnalysisTimeoutError
from saq.engine.executor import AnalysisExecutor
from saq.engine.execution_context import EngineExecutionContext
from saq.environment import get_data_dir, get_global_runtime_settings, get_temp_dir, reset_node
from saq.modules.test import BasicTestAnalysis, ConfigurableModuleTestAnalysis, CrossDepTargetAnalysis, CrossReqSourceAnalysis, CustomReqFalseAnalysis, CustomReqFalseDependentAnalysis, CustomReqSeesDepAnalysis, DeclaredDepAnalysis_A, DeclaredDepAnalysis_B, DeclaredDepAnalysis_C, DeclaredDepOnNoProduceAnalysis, DelayedAnalysisTestAnalysis, DelayedAnalysisTestModule, DependsOnRetryAnalysis, DependsOnRetryModule, FileSizeLimitAnalysis, FinalAnalysisTestAnalysis, GenericTestAnalysis, GroupedByTimeRangeAnalysis, GroupingTargetAnalysis, LowPriorityAnalysis, RetryOnFailureAnalysis, TestInstanceAnalysis, WaitAnalysis_A, WaitAnalysis_B, WaitAnalysis_C, WaitAnalyzerModule_B
from saq.observables.file import FileObservable
from saq.util.maintenance import cleanup_alerts
from saq.util.time import parse_event_time
from saq.util.uuid import get_storage_dir, workload_storage_dir
from tests.saq.helpers import create_root_analysis, create_test_orchestrator, log_count, make_delayed_analysis_due, person, search_log, search_log_condition, search_log_regex, track_io, wait_for_log_count, wait_for_process

@pytest.mark.system
def test_signal_TERM():
    engine = Engine()
    engine_process = engine.start_nonblocking()
    engine.wait_for_start()
    assert engine_process.pid
    os.kill(engine_process.pid, signal.SIGTERM)
    wait_for_process(engine_process)
    # SIGTERM's default action also ends the process; only the shutdown handler logs this
    assert log_count("shutdown requested (received SIGTERM)") == 1

@pytest.mark.system
def test_signal_INT():
    engine = Engine()
    engine_process = engine.start_nonblocking()
    engine.wait_for_start()
    assert engine_process.pid
    os.kill(engine_process.pid, signal.SIGINT)
    wait_for_process(engine_process)

@pytest.mark.system
def test_engine_default_pools():

    get_engine_config().pool_size_limit = None

    # test starting with no analysis pools defined
    engine = Engine()
    engine_process = engine.start_nonblocking()
    engine.wait_for_start()
    assert engine_process.pid
    os.kill(engine_process.pid, signal.SIGTERM)
    wait_for_process(engine_process)

    # we should see this log message
    regex = re.compile(r'no analysis pools defined -- defaulting to (\d+) workers assigned to any pool')
    results = search_log_regex(regex)
    assert len(results) == 1
    match = regex.search(results[0].getMessage())
    assert match
    assert int(match.group(1)) == cpu_count()

@pytest.mark.integration
def test_acquire_node_id():

    engine = Engine()

    # when an Engine starts up it should acquire a node_id for g(G_SAQ_NODE)
    assert get_global_runtime_settings().saq_node_id
    with get_db_connection() as db:
        cursor = db.cursor()
        cursor.execute("""SELECT name, location, company_id, is_primary, any_mode
                        FROM nodes WHERE id = %s""", (get_global_runtime_settings().saq_node_id,))
        row = cursor.fetchone()
        assert row
        _name, _location, _company_id, _is_primary, _any_mode = row
        assert _name == get_global_runtime_settings().saq_node
        assert _location == get_global_runtime_settings().api_prefix
        assert _company_id == get_global_runtime_settings().company_id

@pytest.mark.integration
def test_analysis_modes():

    engine = Engine()

    assert "test_empty" not in engine.configuration_manager.analysis_mode_mapping

    engine = Engine()
    engine.configuration_manager.enable_module('basic_test', 'test_empty')
    engine.configuration_manager.enable_module('test_delayed_analysis', 'test_empty')
    engine.configuration_manager.enable_module('test_engine_locking', 'test_empty')
    engine.configuration_manager.enable_module('test_final_analysis', 'test_empty')
    engine.configuration_manager.enable_module('test_post_analysis', 'test_empty')
    engine.configuration_manager.load_modules()

    # analysis mode test_single should have 1 module
    assert len(engine.configuration_manager.analysis_mode_mapping['test_single']) == 1
    assert engine.configuration_manager.analysis_mode_mapping['test_single'][0].name == 'basic_test'

    # analysis mode test_groups should have 5 modules
    assert len(engine.configuration_manager.analysis_mode_mapping['test_groups']) == 5

    # analysis mode test_disabled should have 4 modules (minus basic_test)
    assert len(engine.configuration_manager.analysis_mode_mapping['test_disabled']) == 4
    assert 'basic_test' not in [m.name for m in engine.configuration_manager.analysis_mode_mapping['test_disabled']]

@pytest.mark.integration
def test_single_process_analysis(root_analysis: RootAnalysis):

    observable = root_analysis.add_observable_by_spec(F_TEST, 'test_1')
    root_analysis.analysis_mode = 'test_single'
    root_analysis.save()
    root_analysis.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('basic_test')
    engine.start_single_threaded(analysis_priority_mode='test_single', execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root_analysis = load_root(get_storage_dir(root_analysis.uuid))
    observable = root_analysis.get_observable(observable.uuid)
    assert observable
    analysis = observable.get_and_load_analysis(BasicTestAnalysis)
    assert isinstance(analysis, BasicTestAnalysis)

@pytest.mark.system
def test_multi_process_analysis(root_analysis: RootAnalysis):

    observable = root_analysis.add_observable_by_spec(F_TEST, 'test_1')
    root_analysis.analysis_mode = 'test_single'
    root_analysis.save()
    root_analysis.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('basic_test')
    engine.start_single_shot()

    root_analysis = load_root(get_storage_dir(root_analysis.uuid))
    observable = root_analysis.get_observable(observable.uuid)
    assert observable
    analysis = observable.get_and_load_analysis(BasicTestAnalysis)
    assert isinstance(analysis, BasicTestAnalysis)

@pytest.mark.integration
def test_missing_analysis_mode(root_analysis: RootAnalysis):

    root_analysis.analysis_mode = None
    observable = root_analysis.add_observable_by_spec(F_TEST, 'test_1')
    root_analysis.save()
    root_analysis.schedule()

    engine = Engine(config=EngineConfiguration(default_analysis_mode="test_single"))
    engine.configuration_manager.enable_module('basic_test')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    # the analysis mode should default to test_single
    root_analysis = load_root(get_storage_dir(root_analysis.uuid))
    observable = root_analysis.get_observable(observable.uuid)
    assert observable
    analysis = observable.get_and_load_analysis(BasicTestAnalysis)
    assert isinstance(analysis, BasicTestAnalysis)

@pytest.mark.integration
def test_analysis_queues(root_analysis: RootAnalysis):
    root_analysis.analysis_mode = 'test_queues'
    root_analysis.queue = 'test'
    observable = root_analysis.add_observable_by_spec(F_TEST, 'test')
    root_analysis.save()
    root_analysis.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('basic_test')
    engine.configuration_manager.enable_module('valid_queues_test')
    engine.configuration_manager.enable_module('invalid_queues_test')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root_analysis = load_root(get_storage_dir(root_analysis.uuid))
    observable = root_analysis.get_observable(observable.uuid)
    assert observable

    # make sure modules with no valid_queues or invlaid_queues run on all queues
    # XXX was this always a mistake?
    #analysis = observable.get_and_load_analysis('BasicTestAnalysis')
    #assert analysis

    # make sure modules with valid_queues run
    analysis = observable.get_and_load_analysis('ValidQueueAnalysis')
    assert analysis

    # make sure modules with invalid queues do not run
    analysis = observable.get_and_load_analysis('InvalidQueueAnalysis')
    assert analysis is None

@pytest.mark.integration
def test_invalid_analysis_mode(root_analysis: RootAnalysis):

    # an invalid analysis mode happens when you submit an analysis to an engine
    # that supports any analysis mode but doesn't have any configuration settings
    # for the one that was submitted
    # in that case we use the default_analysis_mode

    # we're setting the analysis mode to an invalid value
    root_analysis.analysis_mode = "foobar"
    observable = root_analysis.add_observable_by_spec(F_TEST, 'test_1')
    root_analysis.save()
    root_analysis.schedule()

    engine = Engine(config=EngineConfiguration(local_analysis_modes=[], default_analysis_mode="test_single"))
    engine.configuration_manager.enable_module('basic_test')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    # the analysis mode should default to test_empty but we should also get a warning
    root_analysis = load_root(get_storage_dir(root_analysis.uuid))
    observable = root_analysis.get_observable(observable.uuid)
    assert observable
    analysis = observable.get_and_load_analysis(BasicTestAnalysis)
    assert analysis is None # analysis now fails if the analysis mode is invalid
    assert log_count('invalid analysis mode') > 0

@pytest.mark.system
def test_multi_process_multi_analysis():

    uuids = []

    for _ in range(3):
        root_uuid = str(uuid.uuid4())
        root = create_root_analysis(uuid=root_uuid, storage_dir=get_storage_dir(root_uuid))
        root.initialize_storage()
        observable = root.add_observable_by_spec(F_TEST, 'test_1')
        root.analysis_mode = 'test_single'
        root.save()
        root.schedule()
        uuids.append((root.uuid, observable.uuid))

    engine = Engine()
    engine.configuration_manager.enable_module('basic_test')
    engine.start(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    for root_uuid, observable_uuid in uuids:
        root = RootAnalysis(uuid=root_uuid, storage_dir=get_storage_dir(root_uuid))
        root.load()
        observable = root.get_observable(observable_uuid)
        assert observable
        from saq.modules.test import BasicTestAnalysis
        analysis = observable.get_and_load_analysis(BasicTestAnalysis)
        assert analysis

@pytest.mark.integration
def test_no_enabled_modules():

    # by default the analysis modules specified for the unit tests are disabled (globally)
    # so just starting up an engine should load no modules at all
    # even though there are modules enabled for the "test_groups" analysis mode
    engine = Engine(config=EngineConfiguration(analysis_pools={'test_groups': 1}))
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)
    assert len(engine.configuration_manager.analysis_modules) == 0

@pytest.mark.integration
def test_locally_enabled_modules():
    
    # if we enable modules locally then ONLY those should get loaded
    # first we change the config to globally enable all modules
    for analysis_module_config in get_config().analysis_modules:
        analysis_module_config.enabled = True

    engine = Engine(config=EngineConfiguration(analysis_pools={'test_groups': 1}))
    # this is the only module that should get loaded
    engine.configuration_manager.enable_module('basic_test')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)
    # even though 5 are specified and globally enabled, only 1 is loaded
    assert len(engine.configuration_manager.analysis_modules) == 1
    assert engine.configuration_manager.analysis_modules[0].name == "basic_test"

@pytest.mark.integration
def test_no_analysis(root_analysis: RootAnalysis):

    # this test should return False instead of an Analysis
    observable = root_analysis.add_observable_by_spec(F_TEST, 'test_2')
    root_analysis.analysis_mode = 'test_single'
    root_analysis.save()
    root_analysis.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('basic_test')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root_analysis = load_root(get_storage_dir(root_analysis.uuid))
    observable = root_analysis.get_observable(observable.uuid)

    # so this should come back as False
    assert isinstance(observable.get_and_load_analysis(BasicTestAnalysis), bool)
    assert not observable.get_and_load_analysis(BasicTestAnalysis)

@pytest.mark.integration
def test_configurable_module(root_analysis: RootAnalysis):

    # some settings of an AnalysisModule can be specified in the configuration file
    # we should have the following configuration settings for this module
    #
    # [configurable_module_test]
    # module = saq.modules.test
    # class = ConfigurableModuleTestAnalyzer
    # enabled = no
    # 
    # valid_observable_types = ipv4,test
    # required_directives = archive
    #

    # wrong type, correct directive and tag
    user_observable = root_analysis.add_observable_by_spec(F_USER, 'username')
    assert user_observable
    user_observable.add_directive(DIRECTIVE_ARCHIVE)
    user_observable.add_tag('test')

    # right type, no directive or tag
    test_observable = root_analysis.add_observable_by_spec(F_TEST, 'test1')

    # right type with directive, no tag
    test_observable_with_directive = root_analysis.add_observable_by_spec(F_TEST, 'test2')
    assert test_observable_with_directive
    test_observable_with_directive.add_directive(DIRECTIVE_ARCHIVE)

    # right type, directive and tag
    test_observable_with_tag = root_analysis.add_observable_by_spec(F_TEST, 'test_with_tag')
    assert test_observable_with_tag
    test_observable_with_tag.add_directive(DIRECTIVE_ARCHIVE)
    test_observable_with_tag.add_tag('test')

    root_analysis.analysis_mode = 'test_single'
    root_analysis.save()
    root_analysis.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('configurable_module_test', "test_single")
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root_analysis = load_root(get_storage_dir(root_analysis.uuid))
    user_observable = root_analysis.get_observable(user_observable.uuid)
    assert user_observable
    analysis = user_observable.get_and_load_analysis(ConfigurableModuleTestAnalysis)

    # this should be empty since this module does not analyze user
    assert analysis is None

    test_observable = root_analysis.get_observable(test_observable.uuid)
    assert test_observable
    analysis = test_observable.get_and_load_analysis(ConfigurableModuleTestAnalysis)

    # this should also be empty since this module requires the directive
    assert analysis is None

    test_observable_with_directive = root_analysis.get_observable(test_observable_with_directive.uuid)
    assert test_observable_with_directive
    analysis = test_observable_with_directive.get_and_load_analysis(ConfigurableModuleTestAnalysis)

    # this should NOT have analysis since it is missing the tag requirement
    assert analysis is None

    test_observable_with_tag = root_analysis.get_observable(test_observable_with_tag.uuid)
    assert test_observable_with_tag
    analysis = test_observable_with_tag.get_and_load_analysis(ConfigurableModuleTestAnalysis)

    # this should have analysis since it meets all the requirements in the configuration settings
    assert analysis

@pytest.mark.integration
def test_time_range_grouped_analysis(root_analysis):

    observable_1 = root_analysis.add_observable_by_spec(F_TEST, 'test_1', parse_event_time('2019-04-16 12:00:00'))
    observable_2 = root_analysis.add_observable_by_spec(F_TEST, 'test_1', parse_event_time('2019-04-16 12:10:00'))
    observable_3 = root_analysis.add_observable_by_spec(F_TEST, 'test_1', parse_event_time('2019-04-16 14:00:00'))
    observable_4 = root_analysis.add_observable_by_spec(F_TEST, 'test_1', parse_event_time('2019-04-16 10:00:00'))
    root_analysis.analysis_mode = 'test_groups'
    root_analysis.save()
    root_analysis.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('grouped_time_range')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root_analysis = load_root(get_storage_dir(root_analysis.uuid))
    observable_1 = root_analysis.get_observable(observable_1.uuid)
    observable_2 = root_analysis.get_observable(observable_2.uuid)
    observable_3 = root_analysis.get_observable(observable_3.uuid)
    observable_4 = root_analysis.get_observable(observable_4.uuid)

    # observations 3 and 4 should have analysis
    assert bool(observable_3.get_and_load_analysis(GroupedByTimeRangeAnalysis))
    assert bool(observable_4.get_and_load_analysis(GroupedByTimeRangeAnalysis))

    # either 1 or 2 should have it but not both (logical xor)
    assert bool(observable_1.get_and_load_analysis(GroupedByTimeRangeAnalysis)) ^ bool(observable_2.get_and_load_analysis(GroupedByTimeRangeAnalysis))
    # and one of these should be a grouping target
    assert observable_1.grouping_target or observable_2.grouping_target

    # remember which one was the grouping target
    grouping_target = observable_1 if observable_1.grouping_target else observable_2

    root_analysis.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('grouping_target')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root_analysis = load_root(get_storage_dir(root_analysis.uuid))
    observable_1 = root_analysis.get_observable(observable_1.uuid)
    observable_2 = root_analysis.get_observable(observable_2.uuid)
    grouping_target = root_analysis.get_observable(grouping_target.uuid)

    # either 1 or 2 should have it but not both (logical xor)
    assert bool(observable_1.get_and_load_analysis(GroupingTargetAnalysis)) ^ bool(observable_2.get_and_load_analysis(GroupingTargetAnalysis))
    # and the one that was previously marked as the grouping target is the one that should have the analysis
    assert bool(grouping_target.get_and_load_analysis(GroupingTargetAnalysis))

@pytest.mark.integration
def test_no_analysis_no_return(root_analysis):

    observable = root_analysis.add_observable_by_spec(F_TEST, 'test_3')
    root_analysis.analysis_mode = "test_single"
    root_analysis.save()
    root_analysis.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('basic_test')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root_analysis = load_root(get_storage_dir(root_analysis.uuid))
    observable = root_analysis.get_observable(observable.uuid)

    # so what happens here is even though you return nothing from execute_analysis
    # execute_final_analysis defaults to returning False
    assert observable.get_and_load_analysis(BasicTestAnalysis) is False

    # you should also get a error log
    assert log_count('should return an AnalysisExecutionResult') == 1

@pytest.mark.integration
def test_delayed_analysis_single(root_analysis):

    observable = root_analysis.add_observable_by_spec(F_TEST, '0:00|0:01')
    root_analysis.analysis_mode = "test_groups"
    root_analysis.save()
    root_analysis.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('test_delayed_analysis')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root_analysis = load_root(get_storage_dir(root_analysis.uuid))
    analysis = root_analysis.get_observable(observable.uuid).get_and_load_analysis(DelayedAnalysisTestAnalysis)
    assert analysis
    assert analysis.load_details()
    assert analysis.initial_request
    assert analysis.delayed_request 
    assert analysis.request_count == 2
    assert analysis.completed

@pytest.mark.integration
def test_delayed_analysis_single_instance(root_analysis):

    # same as previous test test_delayed_analysis_single except this module we're testing is instanced

    observable = root_analysis.add_observable_by_spec(F_TEST, '0:00|0:01')
    root_analysis.analysis_mode = "test_groups"
    root_analysis.save()
    root_analysis.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('test_delayed_analysis_instance')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root_analysis = load_root(get_storage_dir(root_analysis.uuid))
    analysis = root_analysis.get_observable(observable.uuid).get_and_load_analysis(DelayedAnalysisTestAnalysis, instance='instance1')
    assert analysis
    assert analysis.load_details()
    assert analysis.initial_request
    assert analysis.delayed_request
    assert analysis.request_count == 2
    assert analysis.completed
    assert analysis.instance == 'instance1'

@pytest.mark.integration
def test_resumed_analysis_is_delayed_while_its_module_continues(root_analysis, monkeypatch):
    # the tree alone says what is pending: the analysis being resumed is, until its module answers.
    # the engine's worker is a child process, so what the module saw comes back through the log
    continue_analysis = DelayedAnalysisTestModule.continue_analysis

    def recording_continue_analysis(self, observable, analysis):
        logging.info(f"resumed analysis delayed={analysis.delayed} root delayed={self.get_root().delayed}")
        return continue_analysis(self, observable, analysis)

    monkeypatch.setattr(DelayedAnalysisTestModule, "continue_analysis", recording_continue_analysis)
    observable = root_analysis.add_observable_by_spec(F_TEST, '0:00|0:01')
    root_analysis.analysis_mode = "test_groups"
    root_analysis.save()
    root_analysis.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('test_delayed_analysis')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    assert log_count("resumed analysis delayed=") == 1
    assert log_count("resumed analysis delayed=True root delayed=True") == 1
    root_analysis = load_root(get_storage_dir(root_analysis.uuid))
    analysis = root_analysis.get_observable(observable.uuid).get_and_load_analysis(DelayedAnalysisTestAnalysis)
    assert analysis.completed
    assert not analysis.delayed
    assert analysis.request_count == 2

@pytest.mark.integration
def test_resumed_analysis_delayed_again(root_analysis, monkeypatch):
    continue_analysis = DelayedAnalysisTestModule.continue_analysis

    def delay_once_more(self, observable, analysis):
        if not analysis.details.get("delayed_again"):
            analysis.details["delayed_again"] = True
            return self.delay_analysis(observable, analysis, seconds=0, timeout_minutes=1)

        return continue_analysis(self, observable, analysis)

    monkeypatch.setattr(DelayedAnalysisTestModule, "continue_analysis", delay_once_more)
    observable = root_analysis.add_observable_by_spec(F_TEST, '0:00|0:01')
    root_analysis.analysis_mode = "test_groups"
    root_analysis.save()
    root_analysis.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('test_delayed_analysis')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root_analysis = load_root(get_storage_dir(root_analysis.uuid))
    analysis = root_analysis.get_observable(observable.uuid).get_and_load_analysis(DelayedAnalysisTestAnalysis)
    assert analysis.completed
    assert not analysis.delayed
    assert analysis.request_count == 2
    assert log_count("added delayed analysis uuid") == 2
    assert log_count("seems to already be scheduled") == 0
    assert get_db().query(DelayedAnalysis).filter(DelayedAnalysis.uuid == root_analysis.uuid).count() == 0

@pytest.mark.integration
def test_resumed_analysis_its_module_no_longer_accepts(root_analysis, monkeypatch):
    # nothing resumes the analysis after this pass, so it must not be left delayed, or the
    # root never finishes (no final analysis, no post-analysis)
    accepted = []

    def accept_once(self, observable):
        accepted.append(observable)
        return len(accepted) == 1

    monkeypatch.setattr(DelayedAnalysisTestModule, "should_analyze", accept_once)
    observable = root_analysis.add_observable_by_spec(F_TEST, '0:00|0:01')
    root_analysis.analysis_mode = "test_groups"
    root_analysis.save()
    root_analysis.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('test_delayed_analysis')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root_analysis = load_root(get_storage_dir(root_analysis.uuid))
    analysis = root_analysis.get_observable(observable.uuid).get_and_load_analysis(DelayedAnalysisTestAnalysis)
    assert not analysis.delayed
    assert not analysis.completed
    assert analysis.request_count == 1
    assert not root_analysis.delayed
    assert log_count("was not continued") == 1
    assert log_count("entering final analysis for") == 1

def _interrupt_resume_pass(monkeypatch, method: str, interrupt):
    # interrupt(context) runs before method on the pass that resumes a delayed analysis only
    original = getattr(AnalysisExecutor, method)

    def interrupted(self, context, *args, **kwargs):
        if context.is_delayed_analysis:
            interrupt(context)

        return original(self, context, *args, **kwargs)

    monkeypatch.setattr(AnalysisExecutor, method, interrupted)

def _raise_analysis_timeout(context):
    raise AnalysisTimeoutError("cumulative analysis time exceeded")

@pytest.mark.integration
@pytest.mark.parametrize("method, interrupt", [
    # a shutdown or lost lock before the executor starts the pass
    ("execute", lambda context: context.cancel_analysis()),
    # a cancel before the main loop's first iteration
    ("_execute_pre_analysis", lambda context: context.cancel_analysis()),
    # the pass starts already past the cumulative analysis time of the pass that delayed it
    ("_check_for_analysis_timeout", _raise_analysis_timeout),
], ids=["cancel-before-execute", "cancel-before-loop", "timeout-before-module"])
def test_resume_pass_ended_before_its_module_ran(root_analysis, monkeypatch, method, interrupt):
    # the pass's delayed_analysis row is deleted however it ends, so the saved analysis must
    # not stay delayed, or the root never finishes (no final analysis, no post-analysis)
    _interrupt_resume_pass(monkeypatch, method, interrupt)
    observable = root_analysis.add_observable_by_spec(F_TEST, '5:00|10:00')
    root_analysis.analysis_mode = "test_groups"
    root_analysis.save()
    root_analysis.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('test_delayed_analysis')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.SINGLE_SHOT)
    assert make_delayed_analysis_due(root_analysis.uuid) == 1
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root_analysis = load_root(get_storage_dir(root_analysis.uuid))
    analysis = root_analysis.get_observable(observable.uuid).get_and_load_analysis(DelayedAnalysisTestAnalysis)
    assert not analysis.delayed
    assert not analysis.completed
    assert analysis.request_count == 1
    assert not root_analysis.delayed
    assert log_count("was not continued") == 1
    assert get_db().query(DelayedAnalysis).filter(DelayedAnalysis.uuid == root_analysis.uuid).count() == 0

@pytest.mark.integration
def test_stale_delayed_request_for_completed_analysis(root_analysis):
    # a second row for an analysis its module already finished: nothing is continued or unmarked
    observable = root_analysis.add_observable_by_spec(F_TEST, '0:00|0:01')
    root_analysis.analysis_mode = "test_groups"
    root_analysis.save()
    root_analysis.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('test_delayed_analysis')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root_analysis = load_root(get_storage_dir(root_analysis.uuid))
    assert add_delayed_analysis_request(
        root_analysis, root_analysis.get_observable(observable.uuid),
        SimpleNamespace(name="test_delayed_analysis"), 0, 0, 0,
    )

    engine = Engine()
    engine.configuration_manager.enable_module('test_delayed_analysis')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root_analysis = load_root(get_storage_dir(root_analysis.uuid))
    analysis = root_analysis.get_observable(observable.uuid).get_and_load_analysis(DelayedAnalysisTestAnalysis)
    assert analysis.completed
    assert not analysis.delayed
    assert analysis.request_count == 2
    assert log_count("was not continued") == 0
    assert get_db().query(DelayedAnalysis).filter(DelayedAnalysis.uuid == root_analysis.uuid).count() == 0

@pytest.mark.integration
def test_delayed_analysis_timing():
    root_1 = create_root_analysis(analysis_mode='test_groups')
    root_1.initialize_storage()
    o_1 = root_1.add_observable_by_spec(F_TEST, '0:00|0:01')
    root_1.save()
    root_1.schedule()

    root_2 = create_root_analysis(analysis_mode='test_groups')
    root_2.initialize_storage()
    o_2 = root_2.add_observable_by_spec(F_TEST, '0:05|0:10')
    root_2.save()
    root_2.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('test_delayed_analysis', "test_groups")
    # o_2 will delay (1 execution)
    # o_1 will delay, pick back up, and then change mode (3 executions)
    engine.start_single_threaded(execution_mode=EngineExecutionMode.SINGLE_SHOT)
    engine.start_single_threaded(execution_mode=EngineExecutionMode.SINGLE_SHOT)
    engine.start_single_threaded(execution_mode=EngineExecutionMode.SINGLE_SHOT)
    engine.start_single_threaded(execution_mode=EngineExecutionMode.SINGLE_SHOT)
    
    # the second one should finish before the first one
    root_1 = load_root(get_storage_dir(root_1.uuid))
    analysis_1 = root_1.get_observable(o_1.uuid).get_and_load_analysis(DelayedAnalysisTestAnalysis)
    assert isinstance(analysis_1, DelayedAnalysisTestAnalysis)
    assert analysis_1.load_details()
    assert analysis_1.initial_request
    assert analysis_1.delayed_request
    assert analysis_1.request_count == 2
    assert analysis_1.completed


    root_2 = load_root(get_storage_dir(root_2.uuid))
    analysis_2 = root_2.get_observable(o_2.uuid).get_and_load_analysis(DelayedAnalysisTestAnalysis)
    assert isinstance(analysis_2, DelayedAnalysisTestAnalysis)
    assert analysis_2.load_details()
    assert analysis_2.initial_request
    assert not analysis_2.delayed_request
    assert analysis_2.request_count == 1
    assert not analysis_2.completed
    
    #assert analysis_2.complete_time < analysis_1.complete_time


@pytest.mark.integration
@track_io
def test_io_count():
    assert _get_io_write_count() == 0
    assert _get_io_read_count() == 0

    root = create_root_analysis(analysis_mode='test_single')
    root.initialize_storage()
    observable = root.add_observable_by_spec(F_TEST, 'test_1')
    root.save() 
    root.schedule()

    # a save writes the details of the root and data.json
    assert _get_io_write_count() == 2
    assert _get_io_read_count() == 0

    engine = Engine()
    engine.configuration_manager.enable_module('basic_test')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    # the engine loads data.json and the root's details, then saves the root after the module runs
    # and when the analysis ends; a save rewrites every analysis whose details were loaded or
    # modified, because loaded details are always treated as modified
    assert _get_io_write_count() == 8
    assert _get_io_read_count() == 2

    root = load_root(get_storage_dir(root.uuid))
    # already loaded: no read
    root.load()
    assert _get_io_write_count() == 8
    # data.json and the root's details, once each
    assert _get_io_read_count() == 4
    analysis = root.get_observable(observable.uuid).get_analysis(BasicTestAnalysis)
    assert _get_io_read_count() == 4 # the details of an analysis are read only on request
    assert analysis.load_details()
    assert _get_io_read_count() == 5
    assert analysis.test_result

@pytest.mark.integration
@track_io
def test_delayed_analysis_io_count():
    assert _get_io_write_count() == 0
    assert _get_io_read_count() == 0

    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    observable = root.add_observable_by_spec(F_TEST, '5:00|10:00')
    root.save() 
    root.schedule()

    assert _get_io_write_count() == 2
    assert _get_io_read_count() == 0

    engine = Engine()
    engine.configuration_manager.enable_module('test_delayed_analysis')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.SINGLE_SHOT)
    assert make_delayed_analysis_due(root.uuid) == 1
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    # the root is loaded twice, once for each request, and the second time the details of the
    # delayed analysis are read too
    assert _get_io_write_count() == 14
    assert _get_io_read_count() == 5

    root = load_root(get_storage_dir(root.uuid))
    assert root.load()
    assert _get_io_write_count() == 14
    assert _get_io_read_count() == 7
    analysis = root.get_observable(observable.uuid).get_analysis(DelayedAnalysisTestAnalysis)
    assert analysis
    assert _get_io_read_count() == 7
    assert analysis.load_details()
    assert _get_io_read_count() == 8
    assert analysis.delayed_request

@pytest.mark.system
def test_autorefresh():
    get_engine_config().auto_refresh_frequency = 1
    engine = Engine(config=EngineConfiguration(pool_size_limit=1))
    engine_process = engine.start_nonblocking()
    engine.wait_for_start()
    wait_for_log_count('triggered reload of worker modules', 1)
    wait_for_log_count('detected death of process', 1)
    assert engine_process.pid
    os.kill(engine_process.pid, signal.SIGTERM)
    wait_for_process(engine_process)

@pytest.mark.integration
def test_final_analysis():
    """Test final analysis execution."""

    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    observable = root.add_observable_by_spec(F_TEST, 'test')
    root.save() 
    root.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('test_final_analysis')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    # we should have a single observable now
    root = load_root(get_storage_dir(root.uuid))
    assert len(root.all_observables) == 1
    assert root.has_observable_by_spec(F_TEST, 'test')
    analysis = root.get_observable(observable.uuid).get_and_load_analysis(FinalAnalysisTestAnalysis)
    assert analysis
    # we should have seen this twice since the modification of adding an analysis will triggert
    # final analysis again
    assert log_count('entering final analysis for ') == 2

@pytest.mark.integration
@track_io
def test_final_analysis_io_count():
    assert _get_io_write_count() == 0
    assert _get_io_read_count() == 0

    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    observable = root.add_observable_by_spec(F_TEST, 'test')
    root.save() 
    root.schedule()

    assert _get_io_write_count() == 2
    assert _get_io_read_count() == 0

    engine = Engine()
    engine.configuration_manager.enable_module('test_final_analysis')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    # the root is saved after each of the two passes of the module and when the analysis ends
    assert _get_io_write_count() == 10
    assert _get_io_read_count() == 2
    assert log_count('entering final analysis for ') == 2

@pytest.mark.integration
@track_io
def test_final_analysis_io_count_2():
    """Same thing as before but we test with multiple observables."""
    assert _get_io_write_count() == 0
    assert _get_io_read_count() == 0

    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    observable_1 = root.add_observable_by_spec(F_TEST, 'test_01')
    observable_2 = root.add_observable_by_spec(F_TEST, 'test_02')
    root.save() 
    root.schedule()

    assert _get_io_write_count() == 2
    assert _get_io_read_count() == 0

    engine = Engine()
    engine.configuration_manager.enable_module('test_final_analysis')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    # the root is saved after each of the four module runs and when the analysis ends
    assert _get_io_write_count() == 18
    assert _get_io_read_count() == 2
    assert log_count('entering final analysis for ') == 3

# ensure that post analysis is executed even if delayed analysis times out
@pytest.mark.integration
def test_delayed_analysis_timeout():
    root = create_root_analysis(analysis_mode='test_groups')
    test_observable = root.add_observable_by_spec(F_TEST, '0:00|0:00')
    root.save()
    root.schedule()
    
    engine = Engine()
    engine.configuration_manager.enable_module('test_delayed_analysis_timeout', 'test_groups')
    engine.configuration_manager.enable_module('test_post_analysis', 'test_groups')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    # wait for delayed analysis to time out
    assert wait_for_log_count('has timed out', 1, 5)

    # post analysis should have executed
    assert wait_for_log_count('execute_post_analysis called', 1, 5)

# a delayed analysis request that could not be recorded must not leave the
# analysis (and therefore the root) delayed forever -- see docs/ENGINE.md 19.4
@pytest.mark.integration
def test_delayed_analysis_insert_failure(monkeypatch):
    from saq.database.util import delayed_analysis as delayed_analysis_util

    original_execute_with_retry = delayed_analysis_util.execute_with_retry

    def failing_execute_with_retry(db, c, sql, *args, **kwargs):
        # fail only the delayed analysis insert so that everything else
        # (clearing requests, the workload, locks) keeps working
        if 'INSERT INTO delayed_analysis' in sql:
            raise RuntimeError("simulated delayed_analysis insert failure")

        return original_execute_with_retry(db, c, sql, *args, **kwargs)

    monkeypatch.setattr(delayed_analysis_util, 'execute_with_retry', failing_execute_with_retry)

    root_uuid = str(uuid.uuid4())
    root = create_root_analysis(uuid=root_uuid, analysis_mode='test_groups', storage_dir=get_storage_dir(root_uuid))
    root.initialize_storage()
    # delay for 0 seconds with a 10 second timeout: the delay is well within the
    # deadline, so the only reason it can fail is the insert
    test_observable = root.add_observable_by_spec(F_TEST, '0:00|0:10')
    root.save()
    root.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('test_delayed_analysis', 'test_groups')
    engine.configuration_manager.enable_module('test_post_analysis', 'test_groups')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    # the insert failed so there is no delayed analysis request to resume
    assert log_count('unable to insert delayed analysis') == 1
    get_db().close()
    assert get_db().query(DelayedAnalysis.id).count() == 0

    # the analysis is closed out instead of waiting on a request that does not exist
    root = load_root(get_storage_dir(root.uuid))
    analysis = root.get_observable(test_observable.uuid).get_and_load_analysis(DelayedAnalysisTestAnalysis)
    assert isinstance(analysis, DelayedAnalysisTestAnalysis)
    assert analysis.load_details()
    assert analysis.initial_request
    # continue_analysis never executed because the analysis was never delayed
    assert not analysis.delayed_request
    assert analysis.request_count == 1
    assert analysis.completed
    assert not analysis.delayed
    assert not root.delayed

    # and the root was not stuck: post analysis executed
    assert wait_for_log_count('execute_post_analysis called', 1, 5)

@pytest.mark.integration
def test_delayed_analysis_recovery():

    # scenario: delayed analysis starts, ace engine stops and then starts back up
    # the delayed analysis should pick back up and complete

    root_uuid = str(uuid.uuid4())
    root = create_root_analysis(uuid=root_uuid, analysis_mode='test_groups', storage_dir=get_storage_dir(root_uuid))
    root.initialize_storage()
    observable = root.add_observable_by_spec(F_TEST, '5:00|10:00')
    root.save()
    root.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('test_delayed_analysis', "test_groups")
    engine.start_single_threaded(execution_mode=EngineExecutionMode.SINGLE_SHOT)

    # we should have one delayed analysis still in the queue
    assert get_db().query(DelayedAnalysis.id).count() == 1
    # and nothing in the workload queue
    assert get_db().query(Workload.id).count() == 0

    # start another engine back up, once the delay is over
    assert make_delayed_analysis_due(root.uuid) == 1
    engine = Engine()
    engine.configuration_manager.enable_module('test_delayed_analysis', "test_groups")
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    analysis = root.get_observable(observable.uuid).get_and_load_analysis(DelayedAnalysisTestAnalysis)
    assert isinstance(analysis, DelayedAnalysisTestAnalysis)
    assert analysis.load_details()
    assert analysis.initial_request
    assert analysis.delayed_request
    assert analysis.request_count == 2
    assert analysis.completed

    # queue should be empty
    get_db().close()
    assert get_db().query(DelayedAnalysis.id).count() == 0
    assert get_db().query(Workload.id).count() == 0

@pytest.mark.integration
def test_wait_for_analysis():

    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    test_observable = root.add_observable_by_spec(F_TEST, 'test_1')
    root.save()
    root.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('test_wait_a', 'test_groups')
    engine.configuration_manager.enable_module('test_wait_b', 'test_groups')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    test_observable = root.get_observable(test_observable.uuid)
    assert test_observable
    assert test_observable.get_and_load_analysis(WaitAnalysis_A)
    assert test_observable.get_and_load_analysis(WaitAnalysis_B)

    assert log_count("depends on") == 1

@pytest.mark.integration
def test_wait_for_analysis_instance():
    # same as test_wait_for_analysis except we wait for instanced modules

    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    test_observable = root.add_observable_by_spec(F_TEST, 'test_7') # <-- test 7
    root.save()
    root.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('test_wait_a_instance', 'test_groups')
    engine.configuration_manager.enable_module('test_wait_b_instance', 'test_groups')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    test_observable = root.get_observable(test_observable.uuid)
    assert test_observable
    assert test_observable.get_and_load_analysis(WaitAnalysis_A, instance='instance1')
    assert test_observable.get_and_load_analysis(WaitAnalysis_B, instance='instance1')

    assert log_count("depends on") == 1

@pytest.mark.integration
def test_wait_for_analysis_instance_multi():

    # same as test_wait_for_analysis_instance except we wait for another instance of the same module

    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    test_observable = root.add_observable_by_spec(F_TEST, 'test_8') # <-- test 8
    root.save()
    root.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('test_wait_a_instance', 'test_groups')
    engine.configuration_manager.enable_module('test_wait_a_instance_2', 'test_groups')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    test_observable = root.get_observable(test_observable.uuid)
    assert test_observable
    assert test_observable.get_and_load_analysis(WaitAnalysis_A, instance='instance1')
    assert test_observable.get_and_load_analysis(WaitAnalysis_A, instance='instance2')

    assert log_count("depends on") == 1

@pytest.mark.integration
def test_wait_for_disabled_analysis():
    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    test_observable = root.add_observable_by_spec(F_TEST, 'test_1')
    root.save()
    root.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('test_wait_a_instance', 'test_groups')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    test_observable = root.get_observable(test_observable.uuid)
    assert test_observable
    assert not test_observable.get_and_load_analysis(WaitAnalysis_A)

    assert log_count("requested to wait for disabled (or missing) module") == 1

@pytest.mark.integration
def test_wait_for_analysis_missing_analysis():
    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    test_observable = root.add_observable_by_spec(F_TEST, 'test_3')
    root.save()
    root.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('test_wait_a', 'test_groups')
    engine.configuration_manager.enable_module('test_wait_b', 'test_groups')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    test_observable = root.get_observable(test_observable.uuid)
    assert test_observable
    assert not test_observable.get_and_load_analysis(WaitAnalysis_A)
    assert test_observable.get_and_load_analysis(WaitAnalysis_B)

    # we would only see this log if A waited on B
    #assert log_count("did not generate analysis to resolve dep") == 1

@pytest.mark.integration
def test_wait_for_analysis_target_cancelled(caplog):
    # B is stopped mid-run (as at shutdown) while A waits on it: the dependency must survive
    # the requeue unresolved, so the next pass runs B again rather than handing A nothing
    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    test_observable = root.add_observable_by_spec(F_TEST, 'test_wait_for_analysis_target_cancelled')
    root.save()
    root.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('test_wait_a', 'test_groups')
    engine.configuration_manager.enable_module('test_wait_b', 'test_groups')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.SINGLE_SHOT)

    root = load_root(get_storage_dir(root.uuid))
    observable = root.get_observable(test_observable.uuid)
    assert [d.status for d in observable.dependencies] == ["ready"]
    assert observable.get_analysis(WaitAnalysis_B) is None
    assert "leaving it unresolved" in caplog.text

    root.schedule()
    engine = Engine()
    engine.configuration_manager.enable_module('test_wait_a', 'test_groups')
    engine.configuration_manager.enable_module('test_wait_b', 'test_groups')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.SINGLE_SHOT)

    root = load_root(get_storage_dir(root.uuid))
    observable = root.get_observable(test_observable.uuid)
    assert observable.get_and_load_analysis(WaitAnalysis_B)
    assert observable.get_and_load_analysis(WaitAnalysis_A)
    assert not [d for d in observable.dependencies if d.failed]

@pytest.mark.integration
def test_wait_for_analysis_target_incomplete(caplog):
    # without a cancel, a target that answers INCOMPLETE with nothing still fails the dependency
    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    test_observable = root.add_observable_by_spec(F_TEST, 'test_wait_for_analysis_target_incomplete')
    root.save()
    root.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('test_wait_a', 'test_groups')
    engine.configuration_manager.enable_module('test_wait_b', 'test_groups')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    observable = root.get_observable(test_observable.uuid)
    assert [d.failure_reason for d in observable.dependencies] == ["analysis not generated"]
    assert not observable.get_and_load_analysis(WaitAnalysis_A)
    assert "leaving it unresolved" not in caplog.text

@pytest.mark.integration
def test_wait_for_analysis_circ_dep_chained():
    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    test_observable = root.add_observable_by_spec(F_TEST, 'test_4')
    root.save()
    root.schedule()
    
    engine = Engine()
    engine.configuration_manager.enable_module('test_wait_a', 'test_groups')
    engine.configuration_manager.enable_module('test_wait_b', 'test_groups')
    engine.configuration_manager.enable_module('test_wait_c', 'test_groups')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    test_observable = root.get_observable(test_observable.uuid)
    assert test_observable
    assert not test_observable.get_and_load_analysis(WaitAnalysis_A)
    assert not test_observable.get_and_load_analysis(WaitAnalysis_B)
    assert not test_observable.get_and_load_analysis(WaitAnalysis_C)

    assert log_count("CIRCULAR DEPENDENCY ERROR") == 1

@pytest.mark.integration
def test_wait_for_analysis_chained():
    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    test_observable = root.add_observable_by_spec(F_TEST, 'test_5')
    root.save()
    root.schedule()
    
    engine = Engine()
    engine.configuration_manager.enable_module('test_wait_a', 'test_groups')
    engine.configuration_manager.enable_module('test_wait_b', 'test_groups')
    engine.configuration_manager.enable_module('test_wait_c', 'test_groups')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    test_observable = root.get_observable(test_observable.uuid)
    assert test_observable
    assert test_observable.get_and_load_analysis(WaitAnalysis_A)
    assert test_observable.get_and_load_analysis(WaitAnalysis_B)
    assert test_observable.get_and_load_analysis(WaitAnalysis_C)

    assert log_count("CIRCULAR DEPENDENCY ERROR") == 0

@pytest.mark.integration
def test_wait_for_analysis_target_delayed():
    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    test_observable = root.add_observable_by_spec(F_TEST, 'test_6')
    root.save()
    root.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('test_wait_a', 'test_groups')
    engine.configuration_manager.enable_module('test_wait_b', 'test_groups')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.SINGLE_SHOT)

    root = load_root(get_storage_dir(root.uuid))
    test_observable = root.get_observable(test_observable.uuid)
    assert test_observable
    assert not test_observable.get_and_load_analysis(WaitAnalysis_A)
    analysis = test_observable.get_and_load_analysis(WaitAnalysis_B)
    assert isinstance(analysis, WaitAnalysis_B)
    assert analysis.delayed

@pytest.mark.integration
def test_wait_for_analysis_source_delayed():
    # XXX not sure what this is actually testing for
    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    test_observable = root.add_observable_by_spec(F_TEST, 'test_wait_for_analysis_source_delayed')
    root.save()
    root.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('test_wait_a', 'test_groups')
    engine.configuration_manager.enable_module('test_wait_b', 'test_groups')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    test_observable = root.get_observable(test_observable.uuid)
    assert test_observable
    assert test_observable.get_and_load_analysis(WaitAnalysis_A)
    assert test_observable.get_and_load_analysis(WaitAnalysis_B)

@pytest.mark.integration
def test_wait_for_analysis_rejected():
    
    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    test_observable = root.add_observable_by_spec(F_TEST, 'test_engine_032a')
    test_observable.exclude_analysis(WaitAnalyzerModule_B)
    root.save()
    root.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('test_wait_a', 'test_groups')
    engine.configuration_manager.enable_module('test_wait_b', 'test_groups')
    engine.configuration_manager.enable_module('test_wait_c', 'test_groups')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    test_observable = root.get_observable(test_observable.uuid)
    assert test_observable
    assert test_observable.get_and_load_analysis(WaitAnalysis_A)
    assert not test_observable.get_and_load_analysis(WaitAnalysis_B)
    assert test_observable.get_and_load_analysis(WaitAnalysis_C)

@pytest.mark.integration
def test_declared_dependency_chained():
    # declared_dep_a depends on declared_dep_b which depends on declared_dep_c;
    # the engine must run c, then b, then a -- without any wait_for_analysis calls
    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    test_observable = root.add_observable_by_spec(F_TEST, 'declared_dep_test')
    root.save()
    root.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('declared_dep_a', 'test_groups')
    engine.configuration_manager.enable_module('declared_dep_b', 'test_groups')
    engine.configuration_manager.enable_module('declared_dep_c', 'test_groups')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    test_observable = root.get_observable(test_observable.uuid)
    assert test_observable

    analysis_a = test_observable.get_and_load_analysis(DeclaredDepAnalysis_A)
    analysis_b = test_observable.get_and_load_analysis(DeclaredDepAnalysis_B)
    analysis_c = test_observable.get_and_load_analysis(DeclaredDepAnalysis_C)
    assert analysis_a
    assert analysis_b
    assert analysis_c

    # ordering is guaranteed by the declared dependencies: a ran after b, b after c
    assert analysis_a.details["saw_dependency"] is True
    assert analysis_b.details["saw_dependency"] is True

    # a declared (acyclic) dependency graph must not report a circular dependency
    assert log_count("CIRCULAR DEPENDENCY ERROR") == 0

@pytest.mark.integration
def test_declared_dependency_missing_soft_skip():
    # declared_dep_a depends on declared_dep_b, but b is not enabled -- a must still
    # run (a missing/disabled declared dependency is treated as vacuously satisfied)
    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    test_observable = root.add_observable_by_spec(F_TEST, 'declared_dep_test')
    root.save()
    root.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('declared_dep_a', 'test_groups')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    test_observable = root.get_observable(test_observable.uuid)
    assert test_observable
    analysis_a = test_observable.get_and_load_analysis(DeclaredDepAnalysis_A)
    assert analysis_a
    # b never ran (not enabled), so a did not see its dependency but still executed
    assert analysis_a.details["saw_dependency"] is False
    assert not test_observable.get_and_load_analysis(DeclaredDepAnalysis_B)

@pytest.mark.integration
def test_declared_dependency_no_analysis_target():
    # declared_dep_on_no_produce depends on declared_no_produce, which produces no
    # analysis -- the dependent must still run (exercises the False no-analysis sentinel)
    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    test_observable = root.add_observable_by_spec(F_TEST, 'declared_dep_test')
    root.save()
    root.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('declared_no_produce', 'test_groups')
    engine.configuration_manager.enable_module('declared_dep_on_no_produce', 'test_groups')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    test_observable = root.get_observable(test_observable.uuid)
    assert test_observable
    assert test_observable.get_and_load_analysis(DeclaredDepOnNoProduceAnalysis)

@pytest.mark.integration
def test_retry_on_failure_retries_once_per_work_item(caplog):
    # retry_on_failure fails on its first two runs and succeeds on the third. a work item
    # retries a failed analysis once, so a failure that persists cannot rerun the module on
    # every pass; the next work item on the root retries it again. each retry replaces the
    # failed analysis, and the observables a replaced analysis added go with it.
    # retry_child adds a hostname under each of those observables it analyzes: it must not run
    # on one a retry has already removed, or what it adds is saved with no way to reach it
    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    test_observable = root.add_observable_by_spec(F_TEST, 'retry_test')
    root.save()
    root.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('retry_on_failure', 'test_groups')
    engine.configuration_manager.enable_module('retry_child', 'test_groups')
    with caplog.at_level(logging.INFO):
        engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    analysis = root.get_observable(test_observable.uuid).get_and_load_analysis(RetryOnFailureAnalysis)
    assert analysis.details == {"run": 2}
    assert analysis.error == "run 2 failed"
    assert [o.value for o in root.get_observables_by_type(F_USER)] == ["retry_run_2"]
    assert [o.value for o in root.get_observables_by_type(F_HOSTNAME)] == ["child_of_retry_run_2"]

    root.schedule()
    with caplog.at_level(logging.INFO):
        engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    analysis = root.get_observable(test_observable.uuid).get_and_load_analysis(RetryOnFailureAnalysis)
    assert analysis.details == {"run": 3}
    assert analysis.error is None
    assert [o.value for o in root.get_observables_by_type(F_USER)] == ["retry_run_3"]
    assert [o.value for o in root.get_observables_by_type(F_HOSTNAME)] == ["child_of_retry_run_3"]

    # each retry of a failed run is logged, with what an operator needs to find it
    records = [r for r in caplog.records if "deleting its failed analysis" in r.getMessage()]
    assert [r.levelno for r in records] == [logging.INFO, logging.INFO]
    assert [(r.root_uuid, r.observable_uuid, r.module_name) for r in records] == [
        (root.uuid, test_observable.uuid, "retry_on_failure")
    ] * 2

@pytest.mark.integration
def test_delayed_analysis_request_leaves_failed_analysis_in_place(monkeypatch):
    # a delayed analysis request's work item reaches the observable with the failed analysis
    # only in final analysis mode, where the module cannot run again: a retry there would
    # delete the failed analysis and record no analysis in its place
    monkeypatch.setattr(DelayedAnalysisTestModule, "should_analyze", lambda self, o: o.value != "retry_test")
    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    retry_observable = root.add_observable_by_spec(F_TEST, 'retry_test')
    delayed_observable = root.add_observable_by_spec(F_TEST, '0:00|0:01')
    root.save()
    root.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('retry_on_failure', 'test_groups')
    engine.configuration_manager.enable_module('test_delayed_analysis', 'test_groups')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    assert root.get_observable(delayed_observable.uuid).get_and_load_analysis(DelayedAnalysisTestAnalysis).delayed_request
    analysis = root.get_observable(retry_observable.uuid).get_and_load_analysis(RetryOnFailureAnalysis)
    assert isinstance(analysis, RetryOnFailureAnalysis)
    assert analysis.details == {"run": 2}
    assert analysis.error == "run 2 failed"
    assert [o.value for o in root.get_observables_by_type(F_USER)] == ["retry_run_2"]

@pytest.mark.integration
@pytest.mark.parametrize("earlier_failure, dependent_saw, final_run", [
    # the root comes in with a failed analysis (run 0) from an earlier work item:
    # retry_on_failure's own pass runs first and retries it (run 1), which is final, so the
    # dependent finds its dependency satisfied without seeding an edge
    (True, 1, 1),
    # run 1 is not a retry, so the dependent's edge retries it (run 2), and that is final
    (False, 2, 2),
])
def test_declared_dependency_check_leaves_failed_analysis_in_place(earlier_failure, dependent_saw, final_run):
    # depends_on_retry declares a dependency on retry_on_failure, which fails on its first
    # two runs. a failed analysis its module will retry in this work item does not satisfy
    # the dependency, so the dependent runs on what the retry left. checking the dependency
    # must not remove that analysis (the dependent would see none).
    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    test_observable = root.add_observable_by_spec(F_TEST, 'retry_test')
    if earlier_failure:
        earlier = test_observable.add_analysis(RetryOnFailureAnalysis())
        earlier.details = {"run": 0}
        earlier.error = "an earlier work item failed"
        earlier.completed = True
    root.save()
    root.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('retry_on_failure', 'test_groups')
    engine.configuration_manager.enable_module('depends_on_retry', 'test_groups')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    test_observable = root.get_observable(test_observable.uuid)
    assert test_observable.get_and_load_analysis(DependsOnRetryAnalysis).details == {"saw_dependency_run": dependent_saw}
    assert test_observable.get_and_load_analysis(RetryOnFailureAnalysis).details == {"run": final_run}

@pytest.mark.integration
def test_dependency_edge_completed_by_retried_analysis(monkeypatch):
    # depends_on_retry runs first (lower priority number) on a root with a failed
    # retry_on_failure analysis from an earlier work item, so it seeds its dependency edge
    # before retry_on_failure's own pass uses the retry (run 1). the edge then finds run 1,
    # which this work item already retried, and takes it as the answer rather than asking
    # for another retry the work item would refuse ("unaccepted for analysis")
    monkeypatch.setattr(DependsOnRetryModule, "priority", property(lambda self: 1))
    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    test_observable = root.add_observable_by_spec(F_TEST, 'retry_test')
    earlier = test_observable.add_analysis(RetryOnFailureAnalysis())
    earlier.details = {"run": 0}
    earlier.error = "an earlier work item failed"
    earlier.completed = True
    root.save()
    root.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('retry_on_failure', 'test_groups')
    engine.configuration_manager.enable_module('depends_on_retry', 'test_groups')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    test_observable = root.get_observable(test_observable.uuid)
    assert [(d.status, d.failure_reason) for d in test_observable.dependencies] == [("resolved", None)]
    assert test_observable.get_and_load_analysis(DependsOnRetryAnalysis).details == {"saw_dependency_run": 1}
    assert test_observable.get_and_load_analysis(RetryOnFailureAnalysis).details == {"run": 1}

@pytest.mark.integration
def test_declared_dependency_startup_cycle():
    # declared_cycle_x and declared_cycle_y declare a dependency on each other;
    # building the dependency graph at startup must fail fast with a RuntimeError
    engine = Engine()
    engine.configuration_manager.enable_module('declared_cycle_x', 'test_groups')
    engine.configuration_manager.enable_module('declared_cycle_y', 'test_groups')
    with pytest.raises(RuntimeError, match="CIRCULAR DEPENDENCY"):
        engine.configuration_manager.load_modules()

@pytest.mark.integration
def test_custom_requirement_sees_declared_dependency():
    # custom_req_sees_dep depends on declared_dep_c; its custom_requirement returns
    # True only if declared_dep_c's analysis is already present. this proves
    # custom_requirement is evaluated AFTER declared dependencies are satisfied --
    # if it ran first (the old behavior) it would return False and never produce analysis
    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    test_observable = root.add_observable_by_spec(F_TEST, 'custom_req_test')
    root.save()
    root.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('declared_dep_c', 'test_groups')
    engine.configuration_manager.enable_module('custom_req_sees_dep', 'test_groups')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    test_observable = root.get_observable(test_observable.uuid)
    assert test_observable
    # the dependency ran and custom_requirement saw it, so the module produced analysis
    assert test_observable.get_and_load_analysis(CustomReqSeesDepAnalysis)
    assert test_observable.get_and_load_analysis(DeclaredDepAnalysis_C)

@pytest.mark.integration
def test_custom_requirement_false_no_sentinel_and_unblocks_dependent():
    # custom_req_false's custom_requirement is always False: it must produce no
    # analysis AND no no-analysis sentinel (so it stays eligible on later passes).
    # custom_req_false_dependent declares a dependency on it and must still run.
    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    test_observable = root.add_observable_by_spec(F_TEST, 'custom_req_test')
    root.save()
    root.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('custom_req_false', 'test_groups')
    engine.configuration_manager.enable_module('custom_req_false_dependent', 'test_groups')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    test_observable = root.get_observable(test_observable.uuid)
    assert test_observable
    # no analysis and, crucially, no False no-analysis sentinel was recorded
    assert test_observable.get_analysis(CustomReqFalseAnalysis) is None
    # the dependent still ran even though its dependency was gated out by custom_requirement
    assert test_observable.get_and_load_analysis(CustomReqFalseDependentAnalysis)

@pytest.mark.integration
def test_custom_requirement_cross_observable_wait():
    # cross_req_source's custom_requirement waits (cross-observable) on the analysis
    # of a sibling observable via wait_for_analysis, raising WaitForAnalysisException
    # until it is present. the engine must run the target first, then the source
    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    source_observable = root.add_observable_by_spec(F_TEST, 'cross_dep_source')
    target_observable = root.add_observable_by_spec(F_TEST, 'cross_dep_target')
    root.save()
    root.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('cross_req_target', 'test_groups')
    engine.configuration_manager.enable_module('cross_req_source', 'test_groups')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    source_observable = root.get_observable(source_observable.uuid)
    target_observable = root.get_observable(target_observable.uuid)
    assert source_observable and target_observable

    assert target_observable.get_and_load_analysis(CrossDepTargetAnalysis)
    source_analysis = source_observable.get_and_load_analysis(CrossReqSourceAnalysis)
    assert source_analysis
    # the source waited for the target's analysis before running
    assert source_analysis.details["saw_target"] is True
    # a cross-observable wait is not a circular dependency
    assert log_count("CIRCULAR DEPENDENCY ERROR") == 0

@pytest.mark.integration
def test_maximum_cumulative_analysis_warning_time():
    # setting this to zero should cause it to happen right away
    get_config().global_settings.maximum_cumulative_analysis_warning_time = 0

    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    test_observable = root.add_observable_by_spec(F_TEST, 'test_1')
    root.save()
    root.schedule()
    
    engine = Engine()
    engine.configuration_manager.enable_module('basic_test', 'test_groups')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)
    
    assert log_count('ACE has been analyzing') == 1

@pytest.mark.integration
def test_maximum_cumulative_analysis_warning_time_analysis_mode():
    # same thing as before except we set the timeout for just the analysis mode
    # setting this to zero should cause it to happen right away
    get_config().get_analysis_mode_config('test_groups').maximum_cumulative_analysis_warning_time = 0

    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    test_observable = root.add_observable_by_spec(F_TEST, 'test_1')
    root.save()
    root.schedule()
    
    engine = Engine()
    engine.configuration_manager.enable_module('basic_test', 'test_groups')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)
    
    assert log_count('ACE has been analyzing') == 1

@pytest.mark.integration
def test_maximum_cumulative_analysis_fail_time():
    # setting this to zero should cause it to happen right away
    get_config().global_settings.maximum_cumulative_analysis_fail_time = 0

    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    test_observable = root.add_observable_by_spec(F_TEST, 'test_1')
    root.save()
    root.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('basic_test', 'test_groups')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    assert log_count('ACE took too long to analyze') == 2

    # Even when the analysis times out, we still want to fire off execute_post_analysis()
    assert log_count('executing post analysis routines') == 1

@pytest.mark.integration
def test_maximum_cumulative_analysis_fail_time_ignore():
    # setting this to zero should cause it to happen right away
    get_config().global_settings.maximum_cumulative_analysis_fail_time = 0

    # setting this should cause this analysis mode to ignore the cumulative fail time
    get_engine_config().analysis_modes_ignore_cumulative_timeout = ['test_groups']

    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    test_observable = root.add_observable_by_spec(F_TEST, 'test_1')
    root.save()
    root.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('basic_test', 'test_groups')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    assert log_count('ACE took too long to analyze') == 0
    assert log_count('ACE is ignoring cumulative timeout') >= 1

    # Even when the analysis times out, we still want to fire off execute_post_analysis()
    assert log_count('executing post analysis routines') == 1

@pytest.mark.integration
def test_maximum_cumulative_analysis_fail_time_analysis_mode():
    # same thing as before except we set the timeout for just the analysis mode
    # setting this to zero should cause it to happen right away
    get_config().get_analysis_mode_config('test_groups').maximum_cumulative_analysis_fail_time = 0

    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    test_observable = root.add_observable_by_spec(F_TEST, 'test_1')
    root.save()
    root.schedule()
    
    engine = Engine()
    engine.configuration_manager.enable_module('basic_test', 'test_groups')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    assert log_count('ACE took too long to analyze') == 2

    # Even when the analysis times out, we still want to fire off execute_post_analysis()
    assert log_count('executing post analysis routines') == 1

@pytest.mark.integration
def test_maximum_analysis_time_global():
    # setting this to zero should cause it to happen right away
    get_config().global_settings.maximum_analysis_time = 0
    # this needs to be set explicitly because it defaults to the global maximum if not set

    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    test_observable = root.add_observable_by_spec(F_TEST, 'test_4')
    root.save()
    root.schedule()
    
    engine = Engine()
    engine.configuration_manager.enable_module('basic_test', 'test_groups')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    # 6/10/2025 - reduced to 1 since execute_analysis now returns COMPLETE
    assert log_count('excessive time - analysis module') == 1

    # Even when the analysis times out, we still want to fire off execute_post_analysis()
    assert log_count('executing post analysis routines') == 1

@pytest.mark.integration
def test_maximum_analysis_time_analysis_mode():
    # same thing as before except we set the timeout for just the analysis mode
    # setting this to zero should cause it to happen right away
    get_config().get_analysis_mode_config("test_groups").maximum_analysis_time = 0

    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    test_observable = root.add_observable_by_spec(F_TEST, 'test_4')
    root.save()
    root.schedule()
    
    engine = Engine()
    engine.configuration_manager.enable_module('basic_test', 'test_groups')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    # 6/10/2025 - reduced to 1 since execute_analysis now returns COMPLETE
    assert log_count('excessive time - analysis module') == 1

    # Even when the analysis times out, we still want to fire off execute_post_analysis()
    assert log_count('executing post analysis routines') == 1

@pytest.mark.integration
def test_is_module_enabled():
    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    test_observable = root.add_observable_by_spec(F_TEST, 'test')
    root.save()
    root.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('dependency_test', 'test_groups')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    test_observable = root.get_observable(test_observable.uuid)
    assert test_observable
    
    from saq.modules.test import DependencyTestAnalysis, KEY_SUCCESS, KEY_FAIL
    analysis = test_observable.get_and_load_analysis(DependencyTestAnalysis)
    assert isinstance(analysis, DependencyTestAnalysis)
    assert analysis.load_details()
    for key in analysis.details[KEY_SUCCESS].keys():
        assert analysis.details[KEY_SUCCESS][key]
    for key in analysis.details[KEY_FAIL].keys():
        assert not analysis.details[KEY_FAIL][key]

@pytest.mark.integration
def test_analysis_mode_priority():

    root = create_root_analysis(analysis_mode='test_single')
    root.initialize_storage()
    test_observable = root.add_observable_by_spec(F_TEST, 'test_1')
    root.save()
    root.schedule()
    test_1_uuid = root.uuid

    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    test_observable = root.add_observable_by_spec(F_TEST, 'test_2')
    root.save()
    root.schedule()
    test_2_uuid = root.uuid

    engine = Engine(config=EngineConfiguration(analysis_mode_priority="test_groups"))
    engine.configuration_manager.enable_module('basic_test')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.SINGLE_SHOT)

    # we should see test_2_uuid get selected BEFORE test_1_uuid gets selected
    results = [_.getMessage() for _ in search_log('got work item')]
    assert len(results) == 1
    assert results.index('got work item RootAnalysis({})'.format(test_2_uuid)) == 0

@pytest.mark.integration
def test_module_failure_writes_no_error_report():
    """A module that raises is logged at WARNING with its traceback and gets a crash report
    (see the crash report tests below). An error report would only repeat the crash report."""
    # remember what was already in the error reporting directory
    def _enum_error_reporting():
        return set(os.listdir(os.path.join(get_data_dir(), 'error_reports')))

    existing_reports = _enum_error_reporting()

    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    target_path = root.create_file_path('test.txt')
    with open(target_path, 'w') as fp:
        fp.write('test')
    observable = root.add_file_observable(target_path)
    root.save()
    root.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('basic_test')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    records = search_log_condition(lambda r: 'analysis module' in r.getMessage() and 'testing failure case' in r.getMessage())
    assert len(records) == 1
    assert records[0].levelno == logging.WARNING

    assert _enum_error_reporting() - existing_reports == set()

#
# analysis module crash reports
#

def _enum_crash_reports() -> list[str]:
    """Every crash report id currently on disk."""
    from saq.crash_report import get_crash_report_root_dir

    root_dir = get_crash_report_root_dir()
    if not os.path.isdir(root_dir):
        return []

    return [os.path.basename(path) for path in glob(os.path.join(root_dir, "*", "*", "*", "*"))
            if os.path.isdir(path)]


@pytest.mark.integration
def test_crash_report_on_module_exception():
    """A module that raises leaves a crash report naming it, with no config changes."""
    from saq.crash_report import (
        CRASH_TYPE_EXCEPTION,
        FILE_DIR,
        ROOT_JSON_FILE,
        STACK_TRACE_FILE,
        find_crash_report_dir,
        read_crash_report,
    )

    existing = set(_enum_crash_reports())

    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    target_path = root.create_file_path('test.txt')
    with open(target_path, 'w') as fp:
        fp.write('Hello, world!')

    observable = root.add_file_observable(target_path)
    root.save()
    root.schedule()

    # BasicTestAnalyzer.execute_file_analysis() raises on any file observable
    engine = Engine()
    engine.configuration_manager.enable_module('basic_test')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    new_reports = set(_enum_crash_reports()) - existing
    assert len(new_reports) == 1

    crash_id = new_reports.pop()
    metadata = read_crash_report(crash_id)

    assert metadata['crash_type'] == CRASH_TYPE_EXCEPTION
    assert metadata['module_name'] == 'basic_test'
    assert 'BasicTestAnalysis' in metadata['module_path']
    assert metadata['root_uuid'] == root.uuid
    assert metadata['analysis_mode'] == 'test_groups'
    assert metadata['exception_type'] == 'RuntimeError'
    assert metadata['exception_message'] == 'testing failure case'
    assert metadata['observable_type'] == F_FILE
    assert metadata['complete'] is True

    crash_dir = find_crash_report_dir(crash_id)

    # the traceback travels with the report, not only with the log
    with open(os.path.join(crash_dir, STACK_TRACE_FILE)) as fp:
        assert 'testing failure case' in fp.read()

    # the tree travels with it
    assert os.path.exists(os.path.join(crash_dir, ROOT_JSON_FILE))

    # and so does the file the module actually died on
    with open(os.path.join(crash_dir, FILE_DIR, 'test.txt')) as fp:
        assert fp.read() == 'Hello, world!'

    assert metadata['file_sha256'] == observable.value

    # the module raised before creating its analysis, so the analyst sees the failure, with the
    # crash id, under the observable: no analysis that other modules would take as a result
    root = load_root(root.storage_dir)
    observable = root.get_observable(observable.uuid)
    assert not observable.get_analysis(BasicTestAnalysis)
    assert root.get_analysis_failed_message(BasicTestAnalysis, observable) == (
        f"RuntimeError: testing failure case (crash_id {crash_id})"
    )


@pytest.mark.integration
def test_module_that_raised_runs_again_after_a_reset():
    """A module that raised is not run again on that observable in the same pass, but a reset
    (ace alert reset) gives it another chance, which is how a fixed module gets re-run."""
    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    target_path = root.create_file_path('test.txt')
    with open(target_path, 'w') as fp:
        fp.write('Hello, world!')

    observable = root.add_file_observable(target_path)
    root.save()
    root.schedule()

    # BasicTestAnalyzer.execute_file_analysis() raises on any file observable
    engine = Engine()
    engine.configuration_manager.enable_module('basic_test')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(root.storage_dir)
    assert root.is_analysis_failed(BasicTestAnalysis, root.get_observable(observable.uuid))

    root._reset()
    root.save()
    assert not root.is_analysis_failed(BasicTestAnalysis, root.get_observable(observable.uuid))

    existing = set(_enum_crash_reports())
    root.schedule()
    engine = Engine()
    engine.configuration_manager.enable_module('basic_test')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    # it ran, and raised, again
    assert len(set(_enum_crash_reports()) - existing) == 1


@pytest.mark.integration
def test_crash_report_is_indexed_in_the_database():
    """The index is what lets an analyst find a crash from the alert instead of the logs."""
    from saq.database.model import AnalysisModuleCrash
    from saq.database.pool import get_db

    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    target_path = root.create_file_path('test.txt')
    with open(target_path, 'w') as fp:
        fp.write('test')

    root.add_file_observable(target_path)
    root.save()
    root.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('basic_test')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    rows = get_db().query(AnalysisModuleCrash).filter(
        AnalysisModuleCrash.root_uuid == root.uuid).all()

    assert len(rows) == 1
    assert rows[0].crash_type == 'exception'
    assert rows[0].module_name == 'basic_test'
    assert rows[0].has_file is True
    assert rows[0].report_dir

    # the row points at a report that is actually there
    from saq.crash_report import find_crash_report_dir
    assert find_crash_report_dir(rows[0].uuid, rows[0].report_dir) is not None


@pytest.mark.integration
def test_crash_report_disabled():
    """The kill switch stops the subsystem writing anything at all."""
    get_config().crash_reporting.enabled = False

    existing = set(_enum_crash_reports())

    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    target_path = root.create_file_path('test.txt')
    with open(target_path, 'w') as fp:
        fp.write('test')

    root.add_file_observable(target_path)
    root.save()
    root.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('basic_test')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    assert set(_enum_crash_reports()) - existing == set()


@pytest.mark.system
def test_crash_report_on_terminated_analysis():
    """A module killed for running too long produces a crash report the analyst can reach.

    This covers the case the user called out: the module gets stuck, the worker process is
    killed, and until now the only record was a three-line text file in a directory nobody
    reads. Asserts the whole loop -- the report exists, it names the module and carries the
    file, and the crash id is written into the alert's own tree so an analyst looking at the
    alert can get to it without finding the log line first.
    """
    from saq.crash_report import FILE_DIR, find_crash_report_dir, read_crash_report

    get_analysis_module_config("basic_test").maximum_analysis_time = 0

    existing = set(_enum_crash_reports())

    root_uuid = str(uuid.uuid4())
    root = create_root_analysis(uuid=root_uuid, storage_dir=get_storage_dir(root_uuid))
    root.initialize_storage()
    target_path = root.create_file_path('test_worker_timeout')
    with open(target_path, 'w') as fp:
        fp.write('Hello, world!')

    observable = root.add_file_observable(target_path)
    root.save()
    root.schedule()

    engine = Engine(config=EngineConfiguration(pool_size_limit=1))
    engine.configuration_manager.enable_module('basic_test')
    engine_process = engine.start_nonblocking()
    engine.wait_for_start()
    wait_for_log_count('detected death of', 1, 5)
    wait_for_log_count('started worker', 2, 5)
    assert engine_process.pid
    os.kill(engine_process.pid, signal.SIGINT)
    wait_for_process(engine_process)

    new_reports = set(_enum_crash_reports()) - existing
    assert new_reports

    # the in-process watchdog and the manager race, so either or both kinds may be present;
    # what matters is that the module that hung is named and its file was captured
    reports = [read_crash_report(crash_id) for crash_id in new_reports]
    reports = [report for report in reports if report and report.get('module_path')]
    assert reports

    for report in reports:
        assert report['crash_type'] in ('timeout', 'killed')
        assert 'BasicTestAnalysis' in report['module_path']

    # a timeout report is the only thing in ACE that can say where a module was stuck
    timeout_reports = [r for r in reports if r['crash_type'] == 'timeout']
    if timeout_reports:
        from saq.crash_report import THREAD_STACKS_FILE
        crash_dir = find_crash_report_dir(timeout_reports[0]['crash_id'])
        assert os.path.exists(os.path.join(crash_dir, THREAD_STACKS_FILE))

        # and it is indexed, even though the watchdog that wrote it never touched the database:
        # the replacement worker drained the spool on startup. without this the listing shows
        # only the stackless killed report
        from saq.database.model import AnalysisModuleCrash
        from saq.database.pool import get_db
        get_db().expire_all()
        indexed_types = {
            row.crash_type for row in get_db().query(AnalysisModuleCrash).filter(
                AnalysisModuleCrash.root_uuid == root_uuid).all()
        }
        assert indexed_types == {'timeout', 'killed'}

    # the killed path is deterministic here: the test above waited for the manager to detect the
    # death and start a replacement, and it is the replacement that writes this report
    killed_reports = [r for r in reports if r['crash_type'] == 'killed']
    assert killed_reports

    # it reconstructs the file from the tracking record, without the dead process's help
    crash_dir = find_crash_report_dir(killed_reports[0]['crash_id'])
    with open(os.path.join(crash_dir, FILE_DIR, 'test_worker_timeout')) as fp:
        assert fp.read() == 'Hello, world!'

    # and the crash id is written into the alert's own tree, so an analyst who is looking at the
    # alert that lost a module can reach the crash report without finding the log line first
    root = RootAnalysis(storage_dir=get_storage_dir(root_uuid))
    root.load()
    observable = root.get_observable(observable.uuid)
    from saq.modules.test import BasicTestAnalysis
    message = root.get_analysis_failed_message(BasicTestAnalysis, observable)
    assert message
    assert killed_reports[0]['crash_id'] in message

    # when the watchdog got its report out first, the alert also leads to the thread stacks
    if timeout_reports:
        assert f"thread stacks in crash_id {timeout_reports[0]['crash_id']}" in message



@pytest.mark.system
def test_crash_report_on_gil_hang():
    """A module stuck in C code that holds the GIL still leaves a report saying where.

    The regex starves the in-process watchdog thread, so no timeout report is ever written; the
    manager's SIGKILL is the only thing that ends it. The pre-kill faulthandler dump runs in a C
    thread that does not need the GIL, and the replacement worker attaches it to the killed report.
    """
    from saq.crash_report import (
        THREAD_STACKS_FILE,
        find_crash_report_dir,
        get_hang_stacks_dir,
        read_crash_report,
    )

    # the dump fires at 2 seconds, the manager kills at 4, the regex alone would run ~18
    get_analysis_module_config("basic_test").maximum_analysis_time = 4

    existing = set(_enum_crash_reports())

    root_uuid = str(uuid.uuid4())
    root = create_root_analysis(uuid=root_uuid, storage_dir=get_storage_dir(root_uuid))
    root.initialize_storage()
    root.add_observable_by_spec(F_TEST, 'test_worker_gil_hang')
    root.save()
    root.schedule()

    engine = Engine(config=EngineConfiguration(pool_size_limit=1))
    engine.configuration_manager.enable_module('basic_test')
    engine_process = engine.start_nonblocking()
    engine.wait_for_start()
    wait_for_log_count('execute_worker_gil_hang', 1, 10)
    wait_for_log_count('detected death of', 1, 20)
    wait_for_log_count('started worker', 2, 10)
    wait_for_log_count('analysis module crash recorded', 1, 10)
    assert engine_process.pid
    os.kill(engine_process.pid, signal.SIGINT)
    wait_for_process(engine_process)

    reports = [read_crash_report(crash_id) for crash_id in set(_enum_crash_reports()) - existing]
    reports = [r for r in reports if r and r.get('root_uuid') == root_uuid]

    # the watchdog never got the GIL, so the manager's kill is the only report
    assert [r['crash_type'] for r in reports] == ['killed']

    crash_dir = find_crash_report_dir(reports[0]['crash_id'])
    with open(os.path.join(crash_dir, THREAD_STACKS_FILE)) as fp:
        stacks = fp.read()

    assert 'Thread 0x' in stacks
    assert 'execute_analysis_worker_gil_hang' in stacks

    # the dump was collected, and the replacement worker cleaned up its own file on exit
    hang_dir = get_hang_stacks_dir()
    leftovers = [
        name for name in (os.listdir(hang_dir) if os.path.isdir(hang_dir) else [])
        if os.path.getsize(os.path.join(hang_dir, name))
    ]
    assert leftovers == []

def _enable_fluent_metrics(monkeypatch):
    """Turns metrics logging on in the real engine config, sending to test_tag@localhost:24224."""
    metrics_logging = get_engine_config().metrics_logging
    monkeypatch.setattr(metrics_logging, "enabled", True)
    monkeypatch.setattr(metrics_logging, "fluent_bit_tag", "test_tag")
    monkeypatch.setattr(metrics_logging, "fluent_bit_hostname", "localhost")
    monkeypatch.setattr(metrics_logging, "fluent_bit_port", 24224)


@pytest.mark.unit
def test_record_execution_statistics_basic(tmpdir, monkeypatch):
    """test that record_execution_statistics returns early when metrics logging is disabled"""
    from saq.engine.execution_context import EngineExecutionContext
    from unittest.mock import patch

    # create a root analysis
    root = create_root_analysis()
    root.initialize_storage()

    # create an execution context
    context = EngineExecutionContext(root)

    # add some mock module execution times
    context.total_analysis_time["module_a"] = 2.5
    context.total_analysis_time["module_b"] = 1.5
    context.total_analysis_time["module_c"] = 3.0

    monkeypatch.setattr(get_engine_config().metrics_logging, "enabled", False)

    # mock the fluent sender
    with patch("saq.engine.execution_context.UTF8SafeFluentSender") as mock_sender_class:
        # record statistics
        elapsed_time = 10.0
        stats_dir = str(tmpdir)
        context.record_execution_statistics(elapsed_time, stats_dir)

        # verify fluent sender was never created when metrics logging is disabled
        mock_sender_class.assert_not_called()


def _record_metrics(context, elapsed_time, tmpdir):
    """Runs record_execution_statistics against a mocked fluent sender and returns
    (root event, {module name: module event}), checking there is exactly one root event."""
    with patch("saq.engine.execution_context.UTF8SafeFluentSender") as mock_sender_class:
        mock_sender = MagicMock()
        mock_sender_class.return_value = mock_sender
        context.record_execution_statistics(elapsed_time, str(tmpdir))

    mock_sender_class.assert_called_once_with("test_tag", host="localhost", port=24224)
    # first arg to emit() is the label (None means "now")
    assert all(call[0][0] is None for call in mock_sender.emit.call_args_list)
    events = [call[0][1] for call in mock_sender.emit.call_args_list]
    root_events = [e for e in events if e["event_type"] == "root"]
    assert len(root_events) == 1
    module_events = {e["module"]: e for e in events if e["event_type"] == "module"}
    assert len(root_events) + len(module_events) == len(events)
    return root_events[0], module_events


# the fields that describe the root, carried only by its root event
ROOT_ONLY_METRIC_FIELDS = [
    "outcome", "total_analysis_time_seconds", "total_time_seconds", "alert_type", "is_alert",
    "queue", "observable_count", "observable_type_counts",
]

CACHE_METRIC_FIELDS = [
    "cache_hit_count", "cache_miss_count",
    "cache_write_count_insert",
    "cache_lookup_ms_sum", "cache_lookup_ms_max",
    "cache_write_ms_sum", "cache_write_ms_max",
    "cache_write_bytes_uncompressed_sum",
    "cache_write_bytes_compressed_sum",
]


@pytest.mark.unit
def test_record_execution_statistics_with_fluent_bit(tmpdir, monkeypatch):
    """One root event for the work item, then one event per module that did anything."""
    root = create_root_analysis()
    root.initialize_storage()
    context = EngineExecutionContext(root)
    context.total_analysis_time["module_a"] = 2.5
    context.total_analysis_time["module_b"] = 1.5

    _enable_fluent_metrics(monkeypatch)
    root_event, module_events = _record_metrics(context, 10.0, tmpdir)

    assert root_event["root_uuid"] == root.uuid
    assert root_event["outcome"] == "completed"
    assert "timestamp" in root_event
    assert root_event["total_analysis_time_seconds"] == 4.0  # 2.5 + 1.5
    assert root_event["total_time_seconds"] == 10.0
    assert root_event["alert_type"] == root.alert_type
    # create_root_analysis() defaults analysis_mode to "test_groups" so is_alert is False here
    assert root_event["is_alert"] is False
    assert root_event["queue"] == root.queue
    assert "module" not in root_event

    assert set(module_events) == {"module_a", "module_b"}
    event_a = module_events["module_a"]
    assert event_a["root_uuid"] == root.uuid
    # the root event and its module events share a timestamp, so they can be joined
    assert event_a["timestamp"] == root_event["timestamp"]
    assert event_a["analysis_time_seconds"] == 2.5
    assert event_a["percentage"] == 25.0  # 2.5 / 10.0 * 100
    assert event_a["exec_count"] == 0  # nothing populated total_exec_count
    # No cache activity was recorded, so the cache_* fields are absent.
    for k in CACHE_METRIC_FIELDS:
        assert k not in event_a, f"unexpected cache field {k}"

    event_b = module_events["module_b"]
    assert event_b["analysis_time_seconds"] == 1.5
    assert event_b["percentage"] == 15.0  # 1.5 / 10.0 * 100
    assert event_b["exec_count"] == 0


@pytest.mark.unit
def test_module_metric_events_do_not_repeat_root_fields(tmpdir, monkeypatch):
    """What describes the root is only on the root event, not on every module event."""
    root = create_root_analysis(analysis_mode=ANALYSIS_MODE_CORRELATION)
    root.initialize_storage()
    root.add_observable_by_spec(F_IPV4, "1.2.3.4")
    context = EngineExecutionContext(root)
    context.total_analysis_time["module_a"] = 1.0
    context.cache_hit_count["module_b"] = 1

    _enable_fluent_metrics(monkeypatch)
    root_event, module_events = _record_metrics(context, 10.0, tmpdir)

    for k in ROOT_ONLY_METRIC_FIELDS:
        assert k in root_event
    assert set(module_events) == {"module_a", "module_b"}
    for event in module_events.values():
        for k in ROOT_ONLY_METRIC_FIELDS:
            assert k not in event, f"module event repeats root field {k}"


@pytest.mark.unit
def test_root_metric_event_emitted_when_no_module_ran(tmpdir, monkeypatch):
    """A work item where no module did anything still reports its root event."""
    root = create_root_analysis()
    root.initialize_storage()
    root.add_observable_by_spec(F_IPV4, "1.2.3.4")
    context = EngineExecutionContext(root)

    _enable_fluent_metrics(monkeypatch)
    root_event, module_events = _record_metrics(context, 3.0, tmpdir)

    assert module_events == {}
    assert root_event["root_uuid"] == root.uuid
    assert root_event["total_analysis_time_seconds"] == 0
    assert root_event["total_time_seconds"] == 3.0
    assert root_event["observable_count"] == 1
    assert root_event["observable_type_counts"] == {F_IPV4: 1}


def _engine_root_events(root: RootAnalysis) -> list[dict]:
    """Runs one single shot engine pass over root with basic_test enabled and returns the root
    metric events it emitted."""
    with patch("saq.engine.execution_context.UTF8SafeFluentSender") as mock_sender_class:
        mock_sender = MagicMock()
        mock_sender_class.return_value = mock_sender
        engine = Engine()
        engine.configuration_manager.enable_module('basic_test', 'test_groups')
        engine.start_single_threaded(execution_mode=EngineExecutionMode.SINGLE_SHOT)

    events = [call[0][1] for call in mock_sender.emit.call_args_list]
    return [e for e in events if e["event_type"] == "root" and e["root_uuid"] == root.uuid]


def _scheduled_root() -> RootAnalysis:
    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    root.add_observable_by_spec(F_TEST, 'test_1')
    root.add_observable_by_spec(F_IPV4, '1.2.3.4')
    root.save()
    root.schedule()
    return root


@pytest.mark.integration
def test_root_metric_event_outcome_completed(monkeypatch):
    _enable_fluent_metrics(monkeypatch)
    root = _scheduled_root()

    (root_event,) = _engine_root_events(root)

    assert root_event["outcome"] == "completed"


@pytest.mark.integration
def test_root_metric_event_emitted_when_analysis_times_out(monkeypatch):
    """The work items that hit the cumulative fail time are the ones on the biggest roots, so
    they report their observable counts too."""
    _enable_fluent_metrics(monkeypatch)
    monkeypatch.setattr(get_config().global_settings, "maximum_cumulative_analysis_fail_time", 0)
    root = _scheduled_root()

    (root_event,) = _engine_root_events(root)

    assert log_count('ACE took too long to analyze') > 0
    assert root_event["outcome"] == "timed_out"
    assert root_event["observable_count"] == 2
    assert root_event["observable_type_counts"] == {F_TEST: 1, F_IPV4: 1}


@pytest.mark.integration
def test_root_metric_event_emitted_when_analysis_fails(monkeypatch):
    _enable_fluent_metrics(monkeypatch)
    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    root.add_observable_by_spec(F_TEST, 'test_1')
    root.save()

    orchestrator = create_test_orchestrator()
    context = EngineExecutionContext(root)

    def _module_ran_then_raised(context):
        context.total_analysis_time["basic_test"] = 1.5
        raise RuntimeError("module blew up")

    with patch.object(orchestrator.analysis_executor, "execute", side_effect=_module_ran_then_raised), \
            patch("saq.engine.execution_context.UTF8SafeFluentSender") as mock_sender_class:
        mock_sender = MagicMock()
        mock_sender_class.return_value = mock_sender
        with pytest.raises(RuntimeError, match="module blew up"):
            orchestrator._execute_analysis(context)

    events = [call[0][1] for call in mock_sender.emit.call_args_list]
    (root_event,) = [e for e in events if e["event_type"] == "root"]
    assert root_event["outcome"] == "failed"
    assert root_event["root_uuid"] == root.uuid
    assert root_event["observable_count"] == 1

    # the module events show which modules used the time on a work item that did not finish
    (module_event,) = [e for e in events if e["event_type"] == "module"]
    assert module_event["module"] == "basic_test"
    assert module_event["analysis_time_seconds"] == 1.5
    assert module_event["root_uuid"] == root.uuid
    assert module_event["timestamp"] == root_event["timestamp"]


@pytest.mark.integration
def test_root_metric_event_outcome_cancelled(monkeypatch):
    """A cancelled work item (shutdown, lost lock, a disposition stop) returns normally from the
    executor, but its tree is unfinished, so it must not report as completed."""
    _enable_fluent_metrics(monkeypatch)
    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    root.add_observable_by_spec(F_TEST, 'test_1')
    root.save()

    orchestrator = create_test_orchestrator()
    context = EngineExecutionContext(root)
    # what the worker's shutdown watcher and lost-lock handler do
    context.cancel_analysis()

    with patch("saq.engine.execution_context.UTF8SafeFluentSender") as mock_sender_class:
        mock_sender = MagicMock()
        mock_sender_class.return_value = mock_sender
        orchestrator._execute_analysis(context)

    (root_event,) = [call[0][1] for call in mock_sender.emit.call_args_list if call[0][1]["event_type"] == "root"]
    assert root_event["outcome"] == "cancelled"
    assert root_event["root_uuid"] == root.uuid


@pytest.mark.unit
def test_record_execution_statistics_zero_elapsed_time(tmpdir, monkeypatch):
    """test that record_execution_statistics handles zero elapsed time"""
    root = create_root_analysis()
    root.initialize_storage()
    context = EngineExecutionContext(root)
    context.total_analysis_time["module_a"] = 1.0

    _enable_fluent_metrics(monkeypatch)
    root_event, module_events = _record_metrics(context, 0.0, tmpdir)

    assert root_event["total_time_seconds"] == 0
    assert module_events["module_a"]["percentage"] == 0.0  # should be 0 when elapsed_time is 0


@pytest.mark.unit
def test_record_execution_statistics_exception_handling(tmpdir, monkeypatch, caplog):
    """test that record_execution_statistics handles exceptions gracefully"""
    root = create_root_analysis()
    root.initialize_storage()
    context = EngineExecutionContext(root)
    context.total_analysis_time["module_a"] = 1.0

    _enable_fluent_metrics(monkeypatch)

    # mock the fluent sender to raise an exception
    with patch("saq.engine.execution_context.UTF8SafeFluentSender") as mock_sender_class:
        mock_sender_class.side_effect = Exception("connection failed")

        # record statistics - should not raise an exception
        context.record_execution_statistics(10.0, str(tmpdir))

    # the failure is reported, not raised
    assert [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR] == [
        "unable to record statistics: connection failed"]


@pytest.mark.unit
def test_per_root_emits_for_cache_only_modules(tmpdir, monkeypatch):
    """A module that only ever hit the cache (no live execution) must still
    produce a row in the per-root summary so the dashboard can count it.
    """
    root = create_root_analysis()
    root.initialize_storage()
    context = EngineExecutionContext(root)

    # Module X had ONLY cache hits — no live executions.
    context.cache_hit_count["module_x"] = 3
    context.cache_lookup_ms_sum["module_x"] = 12
    context.cache_lookup_ms_max["module_x"] = 5

    _enable_fluent_metrics(monkeypatch)
    _, module_events = _record_metrics(context, 10.0, tmpdir)

    assert set(module_events) == {"module_x"}
    payload = module_events["module_x"]
    assert payload["analysis_time_seconds"] == 0
    assert payload["exec_count"] == 0
    assert payload["cache_hit_count"] == 3
    assert payload["cache_miss_count"] == 0
    assert payload["cache_lookup_ms_sum"] == 12
    assert payload["cache_lookup_ms_max"] == 5
    # No writes happened, so write fields stay absent.
    assert "cache_write_ms_sum" not in payload
    assert "cache_write_bytes_uncompressed_sum" not in payload


@pytest.mark.unit
def test_per_root_carries_observable_counts(tmpdir, monkeypatch):
    """The root event carries the root's observable total and its count per
    observable type, including observables added below the root."""
    root = create_root_analysis()
    root.initialize_storage()
    root.add_observable_by_spec(F_IPV4, "1.2.3.4")
    root.add_observable_by_spec(F_IPV4, "5.6.7.8")
    fqdn = root.add_observable_by_spec(F_FQDN, "example.com")
    analysis = Analysis()
    fqdn.add_analysis(analysis)
    analysis.add_observable_by_spec(F_IPV4, "9.9.9.9")
    # the same observable added a second time is still one observable
    analysis.add_observable_by_spec(F_IPV4, "1.2.3.4")

    context = EngineExecutionContext(root)
    context.total_analysis_time["module_a"] = 1.0

    _enable_fluent_metrics(monkeypatch)
    root_event, _ = _record_metrics(context, 10.0, tmpdir)

    assert root_event["observable_count"] == 4
    assert root_event["observable_type_counts"] == {F_IPV4: 3, F_FQDN: 1}


@pytest.mark.unit
def test_per_root_omits_cache_fields_when_no_cache_activity(tmpdir, monkeypatch):
    """exec_count is always present; cache_* fields appear only when the
    module had cache activity in this (root, module)."""
    root = create_root_analysis()
    root.initialize_storage()
    context = EngineExecutionContext(root)
    context.total_analysis_time["module_a"] = 1.5
    context.total_exec_count["module_a"] = 3

    _enable_fluent_metrics(monkeypatch)
    _, module_events = _record_metrics(context, 10.0, tmpdir)

    payload = module_events["module_a"]
    assert payload["exec_count"] == 3
    # No cache fields when the module had no cache activity.
    for k in CACHE_METRIC_FIELDS:
        assert k not in payload


@pytest.mark.unit
def test_per_root_is_alert_true_when_correlation_mode(tmpdir, monkeypatch):
    """is_alert is True when analysis_mode is CORRELATION."""
    root = create_root_analysis(analysis_mode=ANALYSIS_MODE_CORRELATION)
    root.initialize_storage()
    root.alert_type = "splunk - ipv4 search"
    root.queue = "external"
    context = EngineExecutionContext(root)
    context.total_analysis_time["module_a"] = 1.0
    context.total_exec_count["module_a"] = 1

    _enable_fluent_metrics(monkeypatch)
    root_event, _ = _record_metrics(context, 2.0, tmpdir)

    assert root_event["alert_type"] == "splunk - ipv4 search"
    assert root_event["is_alert"] is True
    assert root_event["queue"] == "external"


@pytest.mark.unit
def test_per_root_is_alert_false_when_alert_type_set_but_not_promoted(tmpdir, monkeypatch):
    """is_alert is False when analysis_mode hasn't transitioned to CORRELATION yet.
    """
    root = create_root_analysis()
    root.initialize_storage()
    root.alert_type = "mailbox"
    context = EngineExecutionContext(root)
    context.total_analysis_time["module_a"] = 1.0
    context.total_exec_count["module_a"] = 1

    _enable_fluent_metrics(monkeypatch)
    root_event, _ = _record_metrics(context, 2.0, tmpdir)

    assert root_event["alert_type"] == "mailbox"
    assert root_event["is_alert"] is False


@pytest.mark.unit
def test_per_root_cache_write_byte_aggregation(tmpdir, monkeypatch):
    """Write byte sums flow through to the payload when cache writes occurred."""
    root = create_root_analysis()
    root.initialize_storage()
    context = EngineExecutionContext(root)
    context.total_analysis_time["module_a"] = 1.0
    context.total_exec_count["module_a"] = 2
    context.cache_miss_count["module_a"] = 2
    context.cache_lookup_ms_sum["module_a"] = 6
    context.cache_lookup_ms_max["module_a"] = 4
    context.cache_write_count_insert["module_a"] = 1
    context.cache_write_ms_sum["module_a"] = 15
    context.cache_write_ms_max["module_a"] = 10
    context.cache_write_bytes_uncompressed_sum["module_a"] = 4000
    context.cache_write_bytes_compressed_sum["module_a"] = 800

    _enable_fluent_metrics(monkeypatch)
    _, module_events = _record_metrics(context, 5.0, tmpdir)

    payload = module_events["module_a"]
    assert payload["cache_miss_count"] == 2
    assert payload["cache_write_count_insert"] == 1
    assert payload["cache_write_ms_sum"] == 15
    assert payload["cache_write_ms_max"] == 10
    assert payload["cache_write_bytes_uncompressed_sum"] == 4000
    assert payload["cache_write_bytes_compressed_sum"] == 800
    # Lookup latency is emitted for misses too — a miss's lookup time is
    # the cache's pure overhead and feeds the lookup-vs-live payoff query.
    assert payload["cache_lookup_ms_sum"] == 6
    assert payload["cache_lookup_ms_max"] == 4


@pytest.mark.integration
def test_exclusion():

    root = create_root_analysis()
    root.initialize_storage()
    observable = root.add_observable_by_spec(F_TEST, 'test_6')
    root.save()
    root.schedule()
    
    engine = Engine()
    engine.configuration_manager.enable_module('basic_test')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    observable = root.get_observable(observable.uuid)
    assert observable
    analysis = observable.get_and_load_analysis(BasicTestAnalysis)
    assert analysis
    # we should have two that were both excluded in different ways
    assert len(analysis.observables) == 2
    for new_observable in analysis.observables:
        # None, not False: the module never ran, so it did not record "no analysis" either
        assert new_observable.get_analysis(BasicTestAnalysis) is None

@pytest.mark.integration
def test_limited_analysis():
    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    observable = root.add_observable_by_spec(F_TEST, 'test_1')
    observable.limit_analysis('basic_test')
    root.save()
    root.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('basic_test')
    engine.configuration_manager.enable_module('test_delayed_analysis')
    engine.configuration_manager.enable_module('test_engine_locking')
    engine.configuration_manager.enable_module('test_final_analysis')
    engine.configuration_manager.enable_module('test_post_analysis')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    observable = root.get_observable(observable.uuid)
    assert observable

    # there should only be one analysis performed
    assert len(observable.all_analysis) == 1
    
    analysis = observable.get_and_load_analysis(BasicTestAnalysis)
    assert analysis

    assert len(search_log('analysis for test(test_1) limited to 1 modules (basic_test)')) > 0

@pytest.mark.integration
def test_limited_analysis_invalid():
    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    observable = root.add_observable_by_spec(F_TEST, 'test_1')
    observable.limit_analysis('basic_tast') # mispelled test
    root.save()
    root.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('basic_test')
    engine.configuration_manager.enable_module('test_delayed_analysis')
    engine.configuration_manager.enable_module('test_engine_locking')
    engine.configuration_manager.enable_module('test_final_analysis')
    engine.configuration_manager.enable_module('test_post_analysis')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    observable = root.get_observable(observable.uuid)
    assert observable

    # there should be no analysis
    assert len(observable.all_analysis) == 0
    
    analysis = observable.get_and_load_analysis(BasicTestAnalysis)
    assert analysis is None

    assert len(search_log('specified unknown limited analysis')) > 0

@pytest.mark.integration
def test_cleanup_alt_workdir():
    root_uuid = str(uuid.uuid4())
    root = create_root_analysis(uuid=root_uuid, analysis_mode='test_cleanup', storage_dir=get_storage_dir(root_uuid))
    root.initialize_storage()
    root.save()
    root.schedule()

    engine = Engine()
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    assert not os.path.isdir(workload_storage_dir(root.uuid))

@pytest.mark.integration
def test_no_cleanup():
    root = create_root_analysis(analysis_mode='test_empty')
    root.initialize_storage()
    root.save()
    root.schedule()

    engine = Engine()
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    assert os.path.isdir(root.storage_dir)

@pytest.mark.integration
def test_cleanup_with_delayed_analysis():
    # we are set to cleanup, however, we don't because we have delayed analysis
    get_config().get_analysis_mode_config("test_groups").cleanup = True
    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    observable = root.add_observable_by_spec(F_TEST, '5:00|10:00')
    root.save()
    root.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('test_delayed_analysis', "test_groups")
    engine.start_single_threaded(execution_mode=EngineExecutionMode.SINGLE_SHOT)
    assert os.path.isdir(root.storage_dir)
    assert make_delayed_analysis_due(root.uuid) == 1
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    assert not os.path.isdir(root.storage_dir)
    assert log_count('not cleaning up RootAnalysis({}) (found outstanding work)'.format(root.uuid)) == 1

@pytest.mark.integration
def test_local_analysis_mode_single():

    root_uuid = str(uuid.uuid4())
    root = create_root_analysis(uuid=root_uuid, storage_dir=get_storage_dir(root_uuid))
    root.initialize_storage()
    observable = root.add_observable_by_spec(F_TEST, 'test_1')
    root.save()
    root.schedule()

    engine = Engine(config=EngineConfiguration(local_analysis_modes=['test_groups']))
    engine.configuration_manager.enable_module('basic_test', "test_groups")
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    observable = root.get_observable(observable.uuid)
    assert observable
    analysis = observable.get_and_load_analysis(BasicTestAnalysis)
    assert analysis

@pytest.mark.integration
def test_excluded_analysis_mode():

    root_uuid = str(uuid.uuid4())
    root = create_root_analysis(uuid=root_uuid, storage_dir=get_storage_dir(root_uuid))
    root.initialize_storage()
    observable = root.add_observable_by_spec(F_TEST, 'test_1')
    root.save()
    root.schedule()

    engine = Engine(config=EngineConfiguration(local_analysis_modes=[], excluded_analysis_modes=['test_groups']))

    engine.configuration_manager.enable_module('basic_test')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.SINGLE_SHOT)

    root = load_root(get_storage_dir(root.uuid))
    observable = root.get_observable(observable.uuid)
    assert observable
    analysis = observable.get_and_load_analysis(BasicTestAnalysis)
    assert analysis is None

@pytest.mark.integration
def test_local_analysis_mode_missing_default():

    # when we specify a default analysis mode that is not in the locally supported modes of the engine
    # it should automatically get added to the list of locally supported modes

    # we specify test_single as the supported local analysis mode, but the default is test_empty
    root_uuid = str(uuid.uuid4())
    root = create_root_analysis(uuid=root_uuid, storage_dir=get_storage_dir(root_uuid))
    root.initialize_storage()
    observable = root.add_observable_by_spec(F_TEST, 'test_1')
    root.analysis_mode = 'test_single'
    root.save()
    root.schedule()

    engine = Engine(config=EngineConfiguration(local_analysis_modes=['test_empty'], default_analysis_mode="test_single"))
    engine.configuration_manager.enable_module('basic_test')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    observable = root.get_observable(observable.uuid)
    assert observable
    analysis = observable.get_and_load_analysis(BasicTestAnalysis)
    assert analysis

    # both test_empty and test_single should be in this list
    assert len(engine.config.local_analysis_modes) == 2
    assert 'test_single' in engine.config.local_analysis_modes
    assert 'test_empty' in engine.config.local_analysis_modes

@pytest.mark.integration
def test_local_analysis_mode_missing_pool():

    # test_empty is specified as the only supported mode
    # but we specify a pool for test_single
    # this is a configuration error
    engine = Engine(config=EngineConfiguration(local_analysis_modes=['test_empty'], default_analysis_mode="test_empty", analysis_pools={'test_single': 1}))

    assert log_count('attempted to add analysis pool for mode test_single which is not supported by this engine') ==  1

@pytest.mark.integration
def test_local_analysis_mode_not_local():

    root_uuid = str(uuid.uuid4())
    root = create_root_analysis(uuid=root_uuid, storage_dir=get_storage_dir(root_uuid))
    root.initialize_storage()
    observable = root.add_observable_by_spec(F_TEST, 'test_1')
    # but we target test_single for this analysis
    root.analysis_mode = 'test_single'
    root.save()
    root.schedule()

    # we say we only support test_empty analysis modes
    engine = Engine(config=EngineConfiguration(local_analysis_modes=['test_empty'], default_analysis_mode="test_empty"))
    engine.configuration_manager.enable_module('basic_test', 'test_empty')
    # SINGLE_SHOT asks for work once; UNTIL_COMPLETE would stop before asking, because the
    # queue count it checks first filters by mode too
    engine.start_single_threaded(execution_mode=EngineExecutionMode.SINGLE_SHOT)

    # this should exit out since the workload entry is for test_single analysis mode
    # but we don't support that with this engine so it shouldn't see it
    root = load_root(get_storage_dir(root.uuid))
    observable = root.get_observable(observable.uuid)
    assert isinstance(observable, Observable)
    # should not have any analysis
    assert not observable.analysis

@pytest.mark.integration
def test_target_nodes():

    # only pull work from the local node
    get_engine_config().target_nodes = ['LOCAL']

    # initialize this node
    engine = Engine()
    engine.configuration_manager.enable_module('basic_test')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    # schedule work on the current node
    root_uuid = str(uuid.uuid4())
    root = create_root_analysis(uuid=root_uuid, storage_dir=get_storage_dir(root_uuid))
    root.initialize_storage()
    observable = root.add_observable_by_spec(F_TEST, 'test_1')
    root.save()
    root.schedule()

    existing_node = get_global_runtime_settings().saq_node
    existing_node_id = get_global_runtime_settings().saq_node_id

    # now start another engine on a different "node"
    get_config().global_settings.node = 'second_host'
    reset_node('second_host')
    get_global_runtime_settings().saq_node_id = None

    assert not get_global_runtime_settings().saq_node == existing_node
    assert not get_global_runtime_settings().saq_node_id == existing_node_id

    engine = Engine()
    assert engine.node_manager.target_nodes == [get_global_runtime_settings().saq_node]
    engine.configuration_manager.enable_module('basic_test')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    # we should still have that workload in the database
    with get_db_connection() as db:
        cursor = db.cursor()
        cursor.execute("SELECT COUNT(*) FROM workload")
        assert cursor.fetchone()[0] == 1

    # change our node back
    get_config().global_settings.node = existing_node
    reset_node(existing_node)
    get_global_runtime_settings().saq_node_id = None

    # run again -- we should pick it up this time
    engine = Engine()
    assert engine.node_manager.target_nodes == [get_global_runtime_settings().saq_node]
    engine.configuration_manager.enable_module('basic_test')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    # workload should be clear
    with get_db_connection() as db:
        cursor = db.cursor()
        cursor.execute("SELECT COUNT(*) FROM workload")
        assert cursor.fetchone()[0] == 0

@pytest.mark.integration
def test_local_analysis_mode_remote_pickup_invalid_company_id(mock_api_call):

    # TestCase - we've got nothing to do locally but there is work
    # on a remote server, but that work is assigned to a different company
    # we do NOT grab that work

    # first we add a new company
    with get_db_connection() as db:
        cursor = db.cursor()
        cursor.execute("INSERT INTO company ( name ) VALUES ( 'unittest' )")
        db.commit()

        # get the new company_id
        cursor.execute("SELECT id FROM company WHERE name = 'unittest'")
        row = cursor.fetchone()
        assert row
        other_company_id = row[0]

    root_uuid = str(uuid.uuid4())
    root = create_root_analysis(uuid=root_uuid, storage_dir=get_storage_dir(root_uuid))
    root.initialize_storage()
    observable = root.add_observable_by_spec(F_TEST, 'test_1')
    # but we target test_single for this analysis
    root.analysis_mode = 'test_single'
    root.company_id = other_company_id
    root.save()
    root.schedule()

    # remember the old storage dir
    old_storage_dir = root.storage_dir

    # we say we only support test_empty analysis modes
    engine = Engine(config=EngineConfiguration(local_analysis_modes=['test_empty'], analysis_pools={'test_empty': 1}, default_analysis_mode="test_empty"))
    engine.configuration_manager.enable_module('basic_test')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    # make sure our stuff is still there
    assert os.path.exists(old_storage_dir)

    first_node_id = get_global_runtime_settings().saq_node_id

    # now start another engine on a different "node"
    get_config().global_settings.node = 'second_host'
    reset_node('second_host')
    get_global_runtime_settings().saq_node_id = None
    get_config().get_analysis_mode_config("test_single").cleanup = False

    # and this node handles the test_single mode. SINGLE_SHOT asks for work once, local and
    # then remote; UNTIL_COMPLETE would stop first, as this node's own queue is empty
    engine = Engine(config=EngineConfiguration(local_analysis_modes=['test_single'], analysis_pools={'test_single': 1}, default_analysis_mode="test_single"))
    assert get_global_runtime_settings().saq_node_id != first_node_id
    # only a running node pulls work from other nodes
    set_node_status(get_global_runtime_settings().saq_node_id, NODE_STATUS_RUNNING)
    engine.configuration_manager.enable_module('basic_test')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.SINGLE_SHOT)

    # the work was never pulled over: no transfer was attempted and it is still queued on the first node
    assert log_count(f"downloading work target {root.uuid}") == 0
    with get_db_connection() as db:
        cursor = db.cursor()
        cursor.execute("SELECT node_id FROM workload WHERE uuid = %s", (root.uuid,))
        assert [row[0] for row in cursor.fetchall()] == [first_node_id]

    # make sure our stuff is still there
    assert os.path.exists(old_storage_dir)

@pytest.mark.integration
def test_status_update():
    
    # start an empty engine and wait for the node update
    engine = Engine()
    engine.node_manager.update_node_status()

    assert log_count('updated node') == 1
    
    # do we have an entry in the nodes database table?
    with get_db_connection() as db:
        cursor = db.cursor()
        cursor.execute("SELECT name, location, company_id, last_update FROM nodes WHERE id = %s", (get_global_runtime_settings().saq_node_id,))
        row = cursor.fetchone()
        assert row
        assert row[0] == get_global_runtime_settings().saq_node
        assert row[1] == get_global_runtime_settings().api_prefix
        assert row[2] == get_global_runtime_settings().company_id

@pytest.mark.integration
def test_node_modes_update():

    # when an Engine starts up it updates the node_modes database with the list of analysis modes it locally supports
    # configure to support two modes
    engine = Engine(config=EngineConfiguration(local_analysis_modes=["test_empty", "test_single"], default_analysis_mode="test_empty"))

    # we should have two entries in the node_modes database for the current node_id
    assert set(get_node_included_analysis_modes()) == set(["test_empty", "test_single"])
    assert not node_supports_any_analysis_mode()

    # then we do the same check for an engine with analysis mode exclusion configured
    engine = Engine(config=EngineConfiguration(local_analysis_modes=[], excluded_analysis_modes=["test_empty"]))

    # we should have NO entries in the node_modes database for the current node_id
    assert not get_node_included_analysis_modes()
    assert node_supports_any_analysis_mode()
    assert get_node_excluded_analysis_modes() == ["test_empty"]

@pytest.mark.integration
def test_primary_node(monkeypatch):
    # test that a node configured as primary sets is_primary = 1 in the DB
    # and executes primary node routines
    monkeypatch.setenv("ACE_IS_PRIMARY_NODE", "1")
    engine = Engine()

    with get_db_connection() as db:
        cursor = db.cursor()
        cursor.execute("SELECT is_primary FROM nodes WHERE id = %s", (get_global_runtime_settings().saq_node_id,))
        row = cursor.fetchone()
        assert row is not None
        assert row[0] == 1

    assert log_count("node %s is configured as the primary node" % get_global_runtime_settings().saq_node) == 1

@pytest.mark.integration
def test_non_primary_node(monkeypatch):
    # test that a node configured as non-primary sets is_primary = 0 in the DB
    # and skips primary node routines
    monkeypatch.setenv("ACE_IS_PRIMARY_NODE", "0")
    engine = Engine()

    with get_db_connection() as db:
        cursor = db.cursor()
        cursor.execute("SELECT is_primary FROM nodes WHERE id = %s", (get_global_runtime_settings().saq_node_id,))
        row = cursor.fetchone()
        assert row is not None
        assert row[0] == 0

    engine.node_manager.execute_primary_node_routines()
    assert log_count("node %s is not primary - skipping primary node routines" % get_global_runtime_settings().saq_node) == 1

@pytest.mark.integration
def test_primary_node_clear_locks(monkeypatch):
    target = str(uuid.uuid4())
    lock_uuid = str(uuid.uuid4())
    assert acquire_lock(target, lock_uuid)
    monkeypatch.setattr(get_global_runtime_settings(), "lock_timeout_seconds", 0)
    monkeypatch.setenv("ACE_IS_PRIMARY_NODE", "1")
    # test that a primary node recovers lost work whose lock has expired (clearing the stale lock
    # so the still-queued item becomes claimable again)
    engine = Engine()
    engine.node_manager.execute_primary_node_routines()

    assert log_count("recovered lost work item") == 1

    # make sure the lock is gone
    with get_db_connection() as db:
        cursor = db.cursor()
        cursor.execute("SELECT uuid FROM locks WHERE uuid = %s", (target,))
        assert cursor.fetchone() is None

@pytest.mark.system
@pytest.mark.parametrize("value, maximum_analysis_time", [
    # the module kills its own worker
    ("test_worker_death", None),
    # the module hangs and the worker manager kills the worker at its deadline
    ("test_worker_timeout", 0),
])
def test_failed_analysis_module(value, maximum_analysis_time):

    # make sure that when an analysis module takes the worker down with it, ACE records
    # the module as failed and the replacement worker finishes the rest of the root
    if maximum_analysis_time is not None:
        get_analysis_module_config("basic_test").maximum_analysis_time = maximum_analysis_time

    root_uuid = str(uuid.uuid4())
    root = create_root_analysis(uuid=root_uuid, storage_dir=get_storage_dir(root_uuid))
    root.initialize_storage()
    observable = root.add_observable_by_spec(F_TEST, value)
    root.save()
    root.schedule()

    engine = Engine(config=EngineConfiguration(pool_size_limit=1))
    # basic test should run before low_priority does
    engine.configuration_manager.enable_module('basic_test')
    engine.configuration_manager.enable_module('low_priority')
    engine_process = engine.start_nonblocking()
    assert engine_process.pid
    engine.wait_for_start()
    # we should see it die
    wait_for_log_count('detected death of', 1, 5)
    # and the replacement finish the root: the dead worker never gets that far, and a worker that
    # has only started has not recorded the failure or run low_priority yet
    wait_for_log_count(f'completed analysis RootAnalysis({root_uuid})', 1, 5)
    os.kill(engine_process.pid, signal.SIGINT)
    wait_for_process(engine_process)

    root = RootAnalysis(storage_dir=get_storage_dir(root.uuid))
    root.load()
    observable = root.get_observable(observable.uuid)
    assert observable

    # we should have recorded a failed analysis
    assert observable.get_and_load_analysis(BasicTestAnalysis) is None
    assert root.is_analysis_failed(BasicTestAnalysis, observable)

    # the low priority analysis module should have still executed
    assert observable.get_and_load_analysis(LowPriorityAnalysis)

@pytest.mark.system
def test_timeout_root_flushed():

    # this test ensures that analysis is flushed as it goes along
    # so that if an analysis module causes the worker process to die
    # we don't lose the work we've already done so far

    get_analysis_module_config("generate_file").priority = 0
    get_analysis_module_config("basic_test").priority = 10
    get_analysis_module_config("basic_test").maximum_analysis_time = 0

    root_uuid = str(uuid.uuid4())
    root = create_root_analysis(uuid=root_uuid, storage_dir=get_storage_dir(root_uuid))
    root.initialize_storage()
    observable = root.add_observable_by_spec(F_TEST, 'test_generate_file')
    root.save()
    root.schedule()

    engine = Engine(config=EngineConfiguration(pool_size_limit=1))
    # basic test should run before low_priority does
    engine.configuration_manager.enable_module('generate_file')
    engine.configuration_manager.enable_module('basic_test')
    engine_process = engine.start_nonblocking()
    engine.wait_for_start()
    # we should see it die
    wait_for_log_count('detected death of', 1, 5)
    # and the replacement finish the root. stopping the engine before then would leave a second
    # run of generate_file uncounted, and the count below would pass whether or not the root was flushed
    wait_for_log_count(f'completed analysis RootAnalysis({root_uuid})', 1, 5)
    os.kill(engine_process.pid, signal.SIGINT)
    wait_for_process(engine_process)

    root = RootAnalysis(storage_dir=get_storage_dir(root.uuid))
    root.load()
    observable = root.get_observable(observable.uuid)
    assert observable

    # we should only see this message once
    assert log_count("analysis GenerateFileAnalysis is completed") == 1

@pytest.mark.integration
def test_local_mode():

    engine = Engine(config=EngineConfiguration(engine_type=EngineType.LOCAL))
    engine.configuration_manager.enable_module('basic_test')
    engine.initialize_single_threaded_worker(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root_uuid = str(uuid.uuid4())
    root = create_root_analysis(uuid=root_uuid, storage_dir=get_storage_dir(root_uuid))
    root.initialize_storage()
    observable = root.add_observable_by_spec(F_TEST, "test_1")
    root.save()

    assert engine.single_threaded_worker is not None
    engine.single_threaded_worker.workload_manager.add_workload(root)
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    observable = root.get_observable(observable.uuid)
    assert observable
    assert isinstance(observable.get_and_load_analysis(BasicTestAnalysis), BasicTestAnalysis)

@pytest.mark.integration
def test_clear_outstanding_locks():
    
    root_uuid = str(uuid.uuid4())
    root = create_root_analysis(uuid=root_uuid, storage_dir=get_storage_dir(root_uuid))
    root.initialize_storage()
    root.add_observable_by_spec(F_TEST, 'test_never_return')
    root.save()
    root.schedule()

    engine = Engine()

    # create an arbitrary lock
    assert acquire_lock(str(uuid.uuid4()), str(uuid.uuid4()), f'{get_global_runtime_settings().saq_node}-unittest-12345')
    # a lock using the actual worker lock_owner format (see Worker._create_lock_manager) -
    # this is the lock that was orphaned across restarts before the lock_owner was node-prefixed
    assert acquire_lock(str(uuid.uuid4()), str(uuid.uuid4()), f'{get_global_runtime_settings().saq_node}-worker-email-0')
    assert acquire_lock(str(uuid.uuid4()), str(uuid.uuid4()), 'some_other_node.local-unittest-12345')

    # should have three locks now
    with get_db_connection() as db:
        cursor = db.cursor()
        cursor.execute("SELECT COUNT(*) FROM locks")
        assert cursor.fetchone()[0] == 3
        db.commit()

    # initialize the engine again
    engine = Engine()

    # should see a logging message about both of this node's locks being deleted
    assert log_count('clearing 2 locks from previous execution') == 1

    with get_db_connection() as db:
        cursor = db.cursor()
        # we should have one lock left, belong to the "other node"
        cursor.execute("SELECT lock_owner FROM locks")
        assert cursor.fetchone()[0] == 'some_other_node.local-unittest-12345'

@pytest.mark.integration
def test_action_counters():
    
    root_uuid = str(uuid.uuid4())
    root = create_root_analysis(uuid=root_uuid, storage_dir=get_storage_dir(root_uuid))
    root.initialize_storage()
    t1 = root.add_observable_by_spec(F_TEST, 'test_action_counter_1')
    t2 = root.add_observable_by_spec(F_TEST, 'test_action_counter_2')
    t3 = root.add_observable_by_spec(F_TEST, 'test_action_counter_3')
    root.save()
    root.schedule()
    
    engine = Engine()
    engine.configuration_manager.enable_module('basic_test')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    # we have an action count limit of 2, so 2 of these should have analysis and 1 should not
    root = load_root(get_storage_dir(root.uuid))

    t1 = root.get_observable(t1.uuid)
    t2 = root.get_observable(t2.uuid)
    t3 = root.get_observable(t3.uuid)

    assert t1
    assert t2
    assert t3

    analysis_count = 0
    for _ in [ t1, t2, t3 ]:
        if _.get_and_load_analysis(BasicTestAnalysis):
            analysis_count += 1

    assert analysis_count == 2

@pytest.mark.integration
def test_module_priority():
    
    root_uuid = str(uuid.uuid4())
    root = create_root_analysis(uuid=root_uuid, storage_dir=get_storage_dir(root_uuid))
    root.initialize_storage()
    t1 = root.add_observable_by_spec(F_TEST, 'test')
    root.save()
    root.schedule()
    
    engine = Engine()
    engine.configuration_manager.enable_module('high_priority')
    engine.configuration_manager.enable_module('low_priority')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    # we should see the high priority execute before the low priority
    hp_log_entry = search_log('analyzing test(test) with AnalysisModuleAdapter(HighPriorityAnalyzer)')
    assert len(hp_log_entry) == 1
    hp_log_entry = hp_log_entry[0]

    lp_log_entry = search_log('analyzing test(test) with AnalysisModuleAdapter(LowPriorityAnalyzer)')
    assert len(lp_log_entry) == 1
    lp_log_entry = lp_log_entry[0]
    
    assert hp_log_entry.created < lp_log_entry.created

    # swap the priorities
    get_analysis_module_config("high_priority").priority = 1
    get_analysis_module_config("low_priority").priority = 0

    root_uuid = str(uuid.uuid4())
    root = create_root_analysis(uuid=root_uuid, storage_dir=get_storage_dir(root_uuid))
    root.initialize_storage()
    t1 = root.add_observable_by_spec(F_TEST, 'test')
    root.save()
    root.schedule()
    
    engine = Engine()
    engine.configuration_manager.enable_module('high_priority')
    engine.configuration_manager.enable_module('low_priority')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    # we should see the high priority execute before the low priority
    hp_log_entry = search_log('analyzing test(test) with AnalysisModuleAdapter(HighPriorityAnalyzer)')
    assert len(hp_log_entry) == 2
    hp_log_entry = hp_log_entry[1]

    lp_log_entry = search_log('analyzing test(test) with AnalysisModuleAdapter(LowPriorityAnalyzer)')
    assert len(lp_log_entry) == 2
    lp_log_entry = lp_log_entry[1]
    
    assert lp_log_entry.created < hp_log_entry.created

    # test a high priority analysis against an analysis without a priority
    get_analysis_module_config("high_priority").priority = 0
    get_analysis_module_config("low_priority").priority = 10 # default priority is 10

    root_uuid = str(uuid.uuid4())
    root = create_root_analysis(uuid=root_uuid, storage_dir=get_storage_dir(root_uuid))
    root.initialize_storage()
    t1 = root.add_observable_by_spec(F_TEST, 'test')
    root.save()
    root.schedule()

    get_analysis_module_config("high_priority").priority = -1
    get_analysis_module_config("low_priority").priority = 1
    
    engine = Engine()
    engine.configuration_manager.enable_module('high_priority')
    engine.configuration_manager.enable_module('low_priority')
    engine.configuration_manager.enable_module('no_priority')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    # we should see the high priority execute before the low priority
    hp_log_entry = search_log('analyzing test(test) with AnalysisModuleAdapter(HighPriorityAnalyzer)')
    assert len(hp_log_entry) == 3
    hp_log_entry = hp_log_entry[2]

    lp_log_entry = search_log('analyzing test(test) with AnalysisModuleAdapter(LowPriorityAnalyzer)')
    assert len(lp_log_entry) == 3
    lp_log_entry = lp_log_entry[2]

    np_log_entry = search_log('analyzing test(test) with AnalysisModuleAdapter(NoPriorityAnalyzer)')
    assert len(np_log_entry) == 1
    np_log_entry = np_log_entry[0]
    
    assert hp_log_entry.created < lp_log_entry.created
    assert lp_log_entry.created < np_log_entry.created

@pytest.mark.integration
def test_post_analysis_multi_mode():
    
    root_uuid = str(uuid.uuid4())
    root = create_root_analysis(uuid=root_uuid, analysis_mode='test_groups', storage_dir=get_storage_dir(root_uuid))
    root.initialize_storage()
    t1 = root.add_observable_by_spec(F_TEST, 'test')
    root.save()
    root.schedule()
    
    engine = Engine(config=EngineConfiguration(local_analysis_modes=['test_groups', 'test_single', 'test_empty']))
    engine.configuration_manager.enable_module('post_analysis_multi_mode', ['test_groups', 'test_single', 'test_empty'])
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    # at the end of analysis in test_groups mode post_analysis will execute and change the mode to test_single
    # it will happen again and change the mode to test_empty but will return True indicating post analysis has completed

    assert log_count('execute_post_analysis called') == 3
    assert log_count('executing post analysis routines for') == 3

@pytest.mark.integration
def test_post_analysis_runs_every_pass():
    # post analysis runs at the end of every pass, even for a module that returned COMPLETED
    # see docs/ENGINE_DESIGN_NOTES.md §19.17
    root_uuid = str(uuid.uuid4())
    root = create_root_analysis(uuid=root_uuid, analysis_mode='test_single', storage_dir=get_storage_dir(root_uuid))
    root.initialize_storage()
    root.add_observable_by_spec(F_TEST, 'test')
    root.save()
    root.schedule()

    engine = Engine(config=EngineConfiguration(local_analysis_modes=["test_single"]))
    engine.configuration_manager.enable_module('test_post_analysis', "test_single")
    engine.start_single_threaded(execution_mode=EngineExecutionMode.SINGLE_SHOT)

    assert log_count('execute_post_analysis called') == 1

    # the result comes back from disk as a string, not the enum
    root = load_root(get_storage_dir(root_uuid))
    assert root.state[STATE_POST_ANALYSIS_EXECUTED]['test_post_analysis'] == 'completed'
    root.schedule()

    engine = Engine(config=EngineConfiguration(local_analysis_modes=["test_single"]))
    engine.configuration_manager.enable_module('test_post_analysis', "test_single")
    engine.start_single_threaded(execution_mode=EngineExecutionMode.SINGLE_SHOT)

    assert log_count('execute_post_analysis called') == 2

@pytest.mark.integration
def test_post_analysis_delayed_analysis():

    root_uuid = str(uuid.uuid4())
    root = create_root_analysis(uuid=root_uuid, analysis_mode='test_single', storage_dir=get_storage_dir(root_uuid))
    root.initialize_storage()
    t1 = root.add_observable_by_spec(F_TEST, 'test_delayed')
    root.save()
    root.schedule()
    
    engine = Engine(config=EngineConfiguration(local_analysis_modes=["test_single"]))
    engine.configuration_manager.enable_module('test_post_analysis', "test_single")
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    assert log_count('execute_post_analysis called') == 1
    assert log_count('executing post analysis routines for') == 1

@pytest.mark.integration
def test_alt_workload_move():

    # when an analysis moves into alert (correlation) mode and we are using an alt workload dir
    # then that analysis should move into the saq.DATA_DIR directory
    
    root_uuid = str(uuid.uuid4())
    root = create_root_analysis(uuid=root_uuid, storage_dir=get_storage_dir(root_uuid))
    root.initialize_storage()
    t1 = root.add_observable_by_spec(F_TEST, 'test')
    root.save()
    root.schedule()
    
    engine = Engine()
    engine.configuration_manager.enable_module('forced_detection', 'test_groups')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    # root should have moved
    assert not os.path.exists(workload_storage_dir(root.uuid))
    root = load_root(get_storage_dir(root.uuid))
    assert root

@pytest.mark.integration
def test_analysis_reset():
    
    root = create_root_analysis()
    root.initialize_storage()
    o1 = root.add_observable_by_spec(F_TEST, 'test_add_file')
    o2 = root.add_observable_by_spec(F_TEST, 'test_action_counter')
    root.save()
    root.schedule()
    
    engine = Engine()
    engine.configuration_manager.enable_module('basic_test')  
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)
    
    root = load_root(get_storage_dir(root.uuid))
    o1 = root.get_observable(o1.uuid)
    assert o1
    analysis = o1.get_and_load_analysis(BasicTestAnalysis)
    assert analysis

    # this analysis should have two file observables
    file_observables = analysis.find_observables(lambda o: o.type == F_FILE)
    assert len(file_observables) == 2

    # make sure the files are actually there
    for _file in file_observables:
        assert _file.exists

    # we should also have a non-empty state
    assert bool(root.state)

    # and we should have some action counters
    assert bool(root.action_counters)

    # reset the analysis
    root.reset()

    # the original observable should still be there
    o1 = root.get_observable(o1.uuid)
    assert o1
    analysis = o1.get_and_load_analysis(BasicTestAnalysis)
    # but it should NOT have analysis
    assert analysis is None

    # and that should be the only observable
    assert len(root.all_observables) == 2

    # and those two files should not exist anymore
    for _file in file_observables:
        assert not _file.exists

@pytest.mark.unit
def test_analysis_reset_locked():

    from saq.database import acquire_lock, release_lock, LockedException

    root = create_root_analysis()
    root.initialize_storage()
    o1 = root.add_observable_by_spec(F_TEST, 'test_add_file')
    o2 = root.add_observable_by_spec(F_TEST, 'test_action_counter')
    root.save()
    root.schedule()

    # lock the analysis we created
    lock_uuid = str(uuid.uuid4())
    acquire_lock(root.uuid, lock_uuid)

    # now try to reset it
    with pytest.raises(LockedException):
        root = RootAnalysis(storage_dir=get_storage_dir(root.uuid))
        root.load()
        root.reset()

    # unlock the analysis we created
    release_lock(root.uuid, lock_uuid)

    # the reset should work this time
    root = RootAnalysis(storage_dir=get_storage_dir(root.uuid))
    root.load()
    root.reset()

@pytest.mark.integration
def test_watched_files():

    # make sure we check every time
    get_config().global_settings.check_watched_files_frequency = 0

    engine = Engine()
    engine.configuration_manager.enable_module('basic_test')  
    engine.configuration_manager.load_modules()

    # the module creates the file we're going to watch, so wait for that to appear
    watched_file_path = os.path.join(get_temp_dir(), 'watched_file')
    assert os.path.exists(watched_file_path)
    # and then wait for it to start watching it
    assert log_count(f"watching file {watched_file_path}") == 1
    assert log_count(f"detected change to {watched_file_path}") == 1

    # go ahead and modify it
    with open(watched_file_path, 'w') as fp:
        fp.write("data has changed")
    
    root = create_root_analysis()
    root.initialize_storage()
    o1 = root.add_observable_by_spec(F_TEST, 'test_watched_file')
    root.save()
    root.schedule()

    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    assert log_count(f"detected change to {watched_file_path}") == 2
    assert log_count(f"watched_file_modified: {watched_file_path}") == 2

@pytest.mark.integration
def test_archive():

    root = create_root_analysis(analysis_mode='test_single')
    root.initialize_storage()
    test_observable = root.add_observable_by_spec(F_TEST, 'test_detection')
    file_path = root.create_file_path("test")
    with open(file_path, "w") as fp:
        fp.write("text")

    root_file_observable = root.add_file_observable(file_path)
    test_file_observable = root.add_observable_by_spec(F_TEST, 'test_add_file')
    root.save()
    root.schedule()

    engine = Engine()
    engine.configuration_manager.config.alerting_enabled = True # XXX kind of a hack?
    engine.configuration_manager.enable_module('basic_test', 'test_single')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    alert = load_alert(root.uuid)
    assert isinstance(alert, Alert)

    test_observable = alert.root_analysis.get_observable(test_observable.uuid)
    assert test_observable
    basic_analysis = test_observable.get_and_load_analysis(BasicTestAnalysis)
    assert isinstance(basic_analysis, BasicTestAnalysis)
    assert basic_analysis.load_details()
    assert basic_analysis.details

    test_file_observable = alert.root_analysis.get_observable(test_file_observable.uuid)
    assert test_file_observable
    basic_analysis = test_file_observable.get_and_load_analysis(BasicTestAnalysis)
    assert isinstance(basic_analysis, BasicTestAnalysis)
    assert basic_analysis.load_details()
    assert basic_analysis.details
    additional_file_observable = basic_analysis.get_observable_by_type(F_FILE)
    assert additional_file_observable

    alert.archive()
    alert.sync()

    # need to clear the sqlalchemy identity cache
    get_db().close()

    alert = load_alert(str(alert.uuid))
    assert isinstance(alert, Alert)
    assert alert.archived is True
    
    test_observable = alert.root_analysis.get_observable(test_observable.uuid)
    assert test_observable
    basic_analysis = test_observable.get_and_load_analysis(BasicTestAnalysis)
    assert isinstance(basic_analysis, BasicTestAnalysis)
    # the analysis details should be empty
    assert basic_analysis.details == {}
    # but the summary should be OK
    assert bool(basic_analysis.summary)
    
    root_file_observable = alert.root_analysis.get_observable(root_file_observable.uuid)
    assert isinstance(root_file_observable, FileObservable)
    # the file that came with the alert should still be there
    assert root_file_observable.exists
    
    additional_file_observable = alert.root_analysis.get_observable(additional_file_observable.uuid)
    assert isinstance(additional_file_observable, FileObservable)
    # but the one that was added during analysis should NOT be there
    assert not additional_file_observable.exists

    # and its bytes are freed: the hardcopy it was linked to is gone too, while the root file's
    # hardcopy stays
    hardcopy_dir = os.path.join(alert.root_analysis.storage_dir, "hardcopies")
    assert not os.path.exists(os.path.join(hardcopy_dir, additional_file_observable.value))
    assert os.path.exists(os.path.join(hardcopy_dir, root_file_observable.value))

@pytest.mark.integration
def test_cleanup():
    
    fp_root = create_root_analysis(analysis_mode='test_single')
    fp_root.initialize_storage()
    test_observable = fp_root.add_observable_by_spec(F_TEST, 'test_detection')
    fp_root.save()
    fp_root.schedule()

    ignore_root = create_root_analysis(analysis_mode='test_single')
    ignore_root.initialize_storage()
    test_observable = ignore_root.add_observable_by_spec(F_TEST, 'test_detection')
    ignore_root.save()
    ignore_root.schedule()

    engine = Engine()
    engine.configuration_manager.config.alerting_enabled = True # XXX kind of a hack?
    engine.configuration_manager.enable_module('basic_test', 'test_single')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    alert = load_alert(fp_root.uuid)

    # we'll set the time of the disposition to one day past the configured limit
    alert.disposition = DISPOSITION_FALSE_POSITIVE
    alert.disposition_time = datetime.now() - timedelta(days=get_config().global_settings.fp_days + 1)
    alert.sync()

    get_db().remove()

    alert = load_alert(ignore_root.uuid)

    # we'll set the time of the disposition to one day past the configured limit
    alert.disposition = DISPOSITION_IGNORE
    alert.disposition_time = datetime.now() - timedelta(days=get_config().global_settings.ignore_days + 1)
    alert.sync()

    get_db().remove()

    # calling cleanup will cause the alert to get archived
    cleanup_alerts()

    get_db().remove()
    
    # now this alert should be archived
    alert = load_alert(fp_root.uuid)
    assert alert.archived

    # and this alert should be gone
    assert load_alert(ignore_root.uuid) is None
    assert not os.path.exists(ignore_root.storage_dir)

@pytest.mark.integration
def test_analysis_mode_dispositioned():

    root = create_root_analysis(analysis_mode='test_single')
    root.initialize_storage()
    observable = root.add_observable_by_spec(F_TEST, 'test_detection')
    root.save()
    root.schedule()

    engine = Engine(config=EngineConfiguration(local_analysis_modes=['test_single', ANALYSIS_MODE_CORRELATION]))
    engine.configuration_manager.config.alerting_enabled = True # XXX kind of a hack?
    engine.configuration_manager.enable_module('basic_test', 'test_single')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    # we should have a single alert
    assert load_alert(root.uuid) is not None
    # and an empty workload
    assert get_db().query(Workload.id).count() == 0

    # set the disposition of this alert
    set_dispositions([root.uuid],
                        DISPOSITION_FALSE_POSITIVE, 
                        person(get_db().query(User).first().id))

    # check the disposition
    get_db().close()
    alert = load_alert(root.uuid)
    assert isinstance(alert, Alert)
    assert alert.disposition == DISPOSITION_FALSE_POSITIVE

    # we should have an entry in the workload for this now
    assert get_db().query(Workload.id).count() == 1
    workload_entry = get_db().query(Workload).first()
    assert isinstance(workload_entry, Workload)
    assert workload_entry.uuid == root.uuid
    assert workload_entry.analysis_mode == ANALYSIS_MODE_DISPOSITIONED

    # start the engine back up with this mode enabled
    engine = Engine(config=EngineConfiguration(local_analysis_modes=[ANALYSIS_MODE_DISPOSITIONED]))
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    # workload should be clear again
    get_db().close()
    assert get_db().query(Workload.id).count() == 0

    # analysis mode should have changed
    alert = load_alert(root.uuid)
    assert isinstance(alert, Alert)
    assert alert.root_analysis.analysis_mode == ANALYSIS_MODE_DISPOSITIONED

    # add another observable and add it back to the workload under correlation mode
    observable_2 = alert.root_analysis.add_observable_by_spec(F_TEST, 'test_1')
    alert.root_analysis.analysis_mode = 'test_single'
    alert.sync()
    add_workload(alert.root_analysis) # why am I not calling schedule here?

    engine = Engine(config=EngineConfiguration(local_analysis_modes=['test_single', ANALYSIS_MODE_CORRELATION]))
    engine.configuration_manager.enable_module('basic_test', 'test_single')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    # make sure observable_2 got analyzed
    get_db().close()
    
    alert = load_alert(root.uuid)
    assert isinstance(alert, Alert)
    observable_2 = alert.root_analysis.get_observable(observable_2.uuid)
    assert observable_2
    analysis = observable_2.get_and_load_analysis(BasicTestAnalysis)
    assert analysis

@pytest.mark.integration
def test_analysis_mode_dispositioned_ignore():

    root = create_root_analysis(analysis_mode='test_single')
    root.initialize_storage()
    observable = root.add_observable_by_spec(F_TEST, 'test_detection')
    root.save()
    root.schedule()

    engine = Engine(config=EngineConfiguration(local_analysis_modes=['test_single', ANALYSIS_MODE_CORRELATION]))
    engine.configuration_manager.config.alerting_enabled = True # XXX kind of a hack?
    engine.configuration_manager.enable_module('basic_test', 'test_single')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    # we should have a single alert
    assert load_alert(root.uuid) is not None
    # and an empty workload
    assert get_db().query(Workload.id).count() == 0

    # set the disposition of this alert
    set_dispositions([root.uuid],
                        DISPOSITION_IGNORE, 
                        person(get_db().query(User).first().id))

    # check the disposition
    get_db().close()
    assert load_alert(root.uuid).disposition == DISPOSITION_IGNORE

    # we should NOT have an entry because IGNORED alerts are not analyzed
    assert get_db().query(Workload.id).count() == 0

@pytest.mark.integration
def test_a_stored_whitelisted_tag_mapping_is_only_a_tag():

    root = create_root_analysis(analysis_mode='test_single')
    root.initialize_storage()
    test_observable = root.add_observable_by_spec(F_TEST, 'test_1')
    assert test_observable
    add_observable_tag_mapping(test_observable, 'whitelisted')
    root.save()
    root.schedule()

    engine = Engine(config=EngineConfiguration(default_analysis_mode="test_single"))
    engine.configuration_manager.enable_module('basic_test', "test_single")
    engine.configuration_manager.enable_module('user_defined_tagging', "test_single")
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    # the mapping tags the observable, and the observable is still analyzed
    root = load_root(get_storage_dir(root.uuid))
    test_observable = root.get_observable(test_observable.uuid)
    assert test_observable
    assert test_observable.has_tag('whitelisted')
    assert test_observable.get_and_load_analysis(BasicTestAnalysis)

@pytest.mark.integration
def test_global_observable_exclusion():
    """An observable listed in the global observable_exclusions: config is never
    handed to any analysis module (docs/ENGINE.md §7.5)."""

    get_config().observable_exclusions = {"exclude_test_1": f"{F_TEST}:test_1"}

    root = create_root_analysis(analysis_mode='test_single')
    root.initialize_storage()
    test_observable = root.add_observable_by_spec(F_TEST, 'test_1')
    assert test_observable
    root.save()
    root.schedule()

    engine = Engine(config=EngineConfiguration(default_analysis_mode="test_single"))
    engine.configuration_manager.enable_module('basic_test', "test_single")
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    test_observable = root.get_observable(test_observable.uuid)
    assert test_observable
    assert not test_observable.get_and_load_analysis(BasicTestAnalysis)

    # the same observable without the exclusion is analyzed normally
    get_config().observable_exclusions = {}

    root = create_root_analysis(analysis_mode='test_single')
    root.initialize_storage()
    test_observable = root.add_observable_by_spec(F_TEST, 'test_1')
    assert test_observable
    root.save()
    root.schedule()

    engine = Engine(config=EngineConfiguration(default_analysis_mode="test_single"))
    engine.configuration_manager.enable_module('basic_test', "test_single")
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    test_observable = root.get_observable(test_observable.uuid)
    assert test_observable
    assert test_observable.get_and_load_analysis(BasicTestAnalysis)

@pytest.mark.integration
def test_a_stored_whitelisted_tag_mapping_on_a_file_is_only_a_tag():

    root = create_root_analysis(analysis_mode='test_single')
    root.initialize_storage()
    test_file = root.create_file_path("test")
    with open(test_file, "w") as fp:
        fp.write("Hello, world!")

    file_observable = root.add_file_observable(test_file)
    assert file_observable
    add_observable_tag_mapping(file_observable, 'whitelisted')
    root.save()
    root.schedule()

    engine = Engine(config=EngineConfiguration(default_analysis_mode="test_single"))
    engine.configuration_manager.enable_module('generic_test', 'test_single')
    engine.configuration_manager.enable_module('user_defined_tagging', "test_single")
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    # the mapping tags the file, and generic_test still analyzes it
    root = load_root(get_storage_dir(root.uuid))
    file_observable = root.get_observable(file_observable.uuid)
    assert file_observable
    assert file_observable.has_tag('whitelisted')
    assert len(file_observable.analysis) == 2

@pytest.mark.integration
def test_module_instance():
    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    test_observable = root.add_observable_by_spec(F_TEST, 'blah')
    root.save()
    root.schedule()

    engine = Engine(config=EngineConfiguration(local_analysis_modes=['test_groups', ANALYSIS_MODE_CORRELATION]))
    engine.configuration_manager.enable_module('instance_1', 'test_groups')
    engine.configuration_manager.enable_module('instance_2', 'test_groups')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    assert log_count('loading module ') == 2

    root = load_root(get_storage_dir(root.uuid))
    test_observable = root.get_observable(test_observable.uuid)
    assert isinstance(test_observable, Observable)
    
    analysis_instance_1 = test_observable.get_and_load_analysis(TestInstanceAnalysis, instance='instance1')
    assert isinstance(analysis_instance_1, Analysis)
    assert analysis_instance_1.load_details()
    assert analysis_instance_1.details == {'sql': 'SELECT * FROM whatever'}


    analysis_instance_2 = test_observable.get_and_load_analysis(TestInstanceAnalysis, instance='instance2')
    assert isinstance(analysis_instance_2, Analysis)
    assert analysis_instance_2.load_details()
    assert analysis_instance_2.details == {'sql': 'SELECT * FROM thatonething'}

@pytest.mark.integration
def test_delayed_analysis_is_continued_at_the_automation_limit(root_analysis):
    # the analysis being resumed is already on the root: continuing it adds nothing to the count
    get_analysis_module_config('test_delayed_analysis').automation_limit = 1

    observable = root_analysis.add_observable_by_spec(F_TEST, '0:00|0:10')
    root_analysis.analysis_mode = "test_groups"
    root_analysis.save()
    root_analysis.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('test_delayed_analysis')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root_analysis = load_root(get_storage_dir(root_analysis.uuid))
    analysis = root_analysis.get_observable(observable.uuid).get_and_load_analysis(DelayedAnalysisTestAnalysis)
    assert analysis.delayed_request
    assert analysis.request_count == 2
    assert analysis.completed
    assert log_count("was not continued") == 0

@pytest.mark.integration
def test_delayed_analysis_at_the_automation_limit_refuses_a_new_observable(root_analysis):
    get_analysis_module_config('test_delayed_analysis').automation_limit = 1

    root_analysis.add_observable_by_spec(F_TEST, '0:00|0:10')
    root_analysis.add_observable_by_spec(F_TEST, '0:00|0:20')
    root_analysis.analysis_mode = "test_groups"
    root_analysis.save()
    root_analysis.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('test_delayed_analysis')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root_analysis = load_root(get_storage_dir(root_analysis.uuid))
    (analysis,) = root_analysis.get_analysis_by_type(DelayedAnalysisTestAnalysis)
    analysis.load_details()
    assert analysis.request_count == 2
    assert analysis.completed

@pytest.mark.integration
def test_automation_limit():

    get_analysis_module_config('generic_test').automation_limit = 1

    root_uuid = str(uuid.uuid4())
    root = create_root_analysis(uuid=root_uuid, storage_dir=get_storage_dir(root_uuid))
    root.initialize_storage()
    observable_1 = root.add_observable_by_spec(F_TEST, 'test_1')
    observable_2 = root.add_observable_by_spec(F_TEST, 'test_2')
    root.analysis_mode = 'test_single'
    root.save()
    root.schedule()

    engine = Engine(config=EngineConfiguration(default_analysis_mode="test_single"))
    engine.configuration_manager.enable_module('generic_test', 'test_single')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    assert len(root.get_analysis_by_type(GenericTestAnalysis)) == 1

    # do the same as before but add the directives that tells to engine to ignore the limits

    root_uuid = str(uuid.uuid4())
    root = create_root_analysis(uuid=root_uuid, storage_dir=get_storage_dir(root_uuid))
    root.initialize_storage()
    observable_1 = root.add_observable_by_spec(F_TEST, 'test_1')
    observable_2 = root.add_observable_by_spec(F_TEST, 'test_2')
    observable_1.add_directive(DIRECTIVE_IGNORE_AUTOMATION_LIMITS)
    observable_2.add_directive(DIRECTIVE_IGNORE_AUTOMATION_LIMITS)
    root.analysis_mode = 'test_single'
    root.save()
    root.schedule()

    engine = Engine(config=EngineConfiguration(default_analysis_mode="test_single"))
    engine.configuration_manager.enable_module('generic_test', 'test_single')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    # in this case both of them should have been analyzed
    assert len(root.get_analysis_by_type(GenericTestAnalysis)) == 2

def _create_root_with_missing_analysis_module() -> tuple[RootAnalysis, str]:
    """Runs generic_test against an observable then rewrites the saved JSON so the analysis
    refers to an analysis class that does not exist.

    Returns a tuple of the (unloaded) RootAnalysis and the uuid of the analyzed observable."""
    root = create_root_analysis(analysis_mode='test_single')
    root.initialize_storage()
    test_observable = root.add_observable_by_spec(F_TEST, 'test')
    root.save()
    root.schedule()

    engine = Engine(config=EngineConfiguration(default_analysis_mode="test_single"))
    engine.configuration_manager.enable_module('generic_test', 'test_single')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    with open(root.json_path, 'r') as fp:
        analysis_json = json.load(fp)

    analysis_json['observable_store'][test_observable.uuid]['analysis']['saq.modules.test:DoesNotExist'] = \
        analysis_json['observable_store'][test_observable.uuid]['analysis']['saq.modules.test:GenericTestAnalysis'].copy()
    del analysis_json['observable_store'][test_observable.uuid]['analysis']['saq.modules.test:GenericTestAnalysis']
    with open(root.json_path, 'w') as fp:
        json.dump(analysis_json, fp)

    return root, test_observable.uuid

def _assert_unknown_analysis_loaded(root: RootAnalysis, observable_uuid: str):
    """Asserts the UnknownAnalysis fallback is in place and still usable."""
    test_observable = root.get_observable(observable_uuid)
    assert test_observable
    analysis = test_observable.get_and_load_analysis('saq.modules.test:DoesNotExist')
    assert isinstance(analysis, UnknownAnalysis)
    # analysis is still able to be loaded
    assert analysis.load_details()
    # the class that gets loaded is different
    # but the summary should still be the same
    assert analysis.summary == str(test_observable.value)

@pytest.mark.integration
def test_missing_analysis():
    # the idea here is a module was removed but it wasn't added to the deprecated analysis modules list
    root, observable_uuid = _create_root_with_missing_analysis_module()

    # now when we try to load it we should have a missing analysis module
    root = load_root(get_storage_dir(root.uuid))
    _assert_unknown_analysis_loaded(root, observable_uuid)

    # since the module was not marked deprecated this indicates something is wrong, so it is an error
    errors = search_log_condition(
        lambda r: r.levelno == logging.ERROR and 'saq.modules.test:DoesNotExist' in r.getMessage())
    assert errors

@pytest.mark.integration
def test_deprecated_analysis(monkeypatch):
    # same as test_missing_analysis except the module *was* added to the deprecated analysis modules list
    root, observable_uuid = _create_root_with_missing_analysis_module()

    monkeypatch.setattr(get_config(), 'deprecated_modules', ['saq.modules.test:DoesNotExist'])

    root = load_root(get_storage_dir(root.uuid))
    _assert_unknown_analysis_loaded(root, observable_uuid)

    # a deprecated module is expected to be missing so this is only logged at the debug level
    assert search_log_condition(
        lambda r: r.levelno == logging.DEBUG and 'saq.modules.test:DoesNotExist' in r.getMessage())
    assert not search_log_condition(
        lambda r: r.levelno > logging.DEBUG and 'saq.modules.test:DoesNotExist' in r.getMessage())

# XXX review this
@pytest.mark.integration
def test_cancel_analysis():
    # first we verify that we get 3 different analysis results for these 3 analysis modules like normal
    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    observable = root.add_observable_by_spec(F_TEST, 'test_1')
    root.save()
    root.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('basic_test')
    engine.configuration_manager.enable_module('test_final_analysis')
    engine.configuration_manager.enable_module('test_post_analysis')
    engine.configuration_manager.enable_module('low_priority')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    observable = root.get_observable(observable.uuid)
    assert observable

    # there should be 3 analysis
    assert len(observable.all_analysis) == 3
    assert log_count('execute_post_analysis called') == 1

    # now do the same thing but have the basic analysis module cancel the analysis
    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()
    observable = root.add_observable_by_spec(F_TEST, 'test_cancel')
    root.save()
    root.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('basic_test')
    engine.configuration_manager.enable_module('test_final_analysis')
    engine.configuration_manager.enable_module('test_post_analysis')
    engine.configuration_manager.enable_module('low_priority')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    observable = root.get_observable(observable.uuid)
    assert observable

    # there should be no analysis
    assert len(observable.all_analysis) == 0
    # and this should still be 1 since it didn't run again
    # XXX review this
    #assert log_count('execute_post_analysis called') == 1

@pytest.mark.integration
def test_file_size_limit():
    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()

    # create a file with one byte
    target_path = root.create_file_path("target.txt")
    with open(target_path, 'w') as fp:
        fp.write('a')

    observable = root.add_file_observable(target_path)
    root.save()
    root.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('test_file_size_limit')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    observable = root.get_observable(observable.uuid)
    assert observable
    analysis = observable.get_and_load_analysis(FileSizeLimitAnalysis)
    # this should have worked because the size of the file is within the limit
    assert isinstance(analysis, FileSizeLimitAnalysis)

    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()

    # exceed the limit
    target_path = root.create_file_path("target.txt")
    with open(target_path, 'w') as fp:
        fp.write('aaa')

    observable = root.add_file_observable(target_path)
    root.save()
    root.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('test_file_size_limit')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    observable = root.get_observable(observable.uuid)
    assert observable
    analysis = observable.get_and_load_analysis(FileSizeLimitAnalysis)
    # this should have not worked since the size of the file is too big
    assert analysis is None

    # file does not exist
    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()

    target_path = root.create_file_path("target.txt")
    with open(target_path, 'w') as fp:
        fp.write('aaa')

    observable = root.add_file_observable(target_path)
    root.save()
    root.schedule()

    os.remove(observable.full_path)

    engine = Engine()
    engine.configuration_manager.enable_module('test_file_size_limit')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    observable = root.get_observable(observable.uuid)
    assert observable
    analysis = observable.get_and_load_analysis(FileSizeLimitAnalysis)
    # file was missing
    # you'd think it would be None but the way it works today is that
    # we continue even if the file does not exist
    assert isinstance(analysis, FileSizeLimitAnalysis)

    root = create_root_analysis(analysis_mode='test_groups')
    root.initialize_storage()

    # delete the configuration option
    get_analysis_module_config('test_file_size_limit').file_size_limit = 0 # (default value)
    target_path = root.create_file_path("target.txt")
    with open(target_path, 'w') as fp:
        fp.write('aaa')

    observable = root.add_file_observable(target_path)
    root.save()
    root.schedule()

    engine = Engine()
    engine.configuration_manager.enable_module('test_file_size_limit')
    engine.start_single_threaded(execution_mode=EngineExecutionMode.UNTIL_COMPLETE)

    root = load_root(get_storage_dir(root.uuid))
    observable = root.get_observable(observable.uuid)
    assert observable
    analysis = observable.get_and_load_analysis(FileSizeLimitAnalysis)
    # the default is no limit
    assert isinstance(analysis, FileSizeLimitAnalysis)
