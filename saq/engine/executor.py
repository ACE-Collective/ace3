from datetime import datetime, UTC
import logging
from operator import attrgetter
import os
import threading
import time
from typing import Optional
from enum import Enum

from saq.analysis.analysis import Analysis, mark_analysis_failed
from saq.analysis.blob_store import get_blob_store
from saq.analysis.cache import (
    apply_delta,
    generate_cache_key,
    get_cached_delta,
    put_cached_delta,
)
from saq.analysis.errors import ExcessiveFileDataSizeError
from saq.analysis.module_execution_delta import (
    ModuleExecutionDelta,
    merge_module_execution_deltas,
)
from saq.analysis.module_path import MODULE_PATH
from saq.analysis.observable import Observable
from saq.analysis.root import RootAnalysis
from saq.analysis.snapshot import ModuleExecutionSnapshot
from saq.configuration.config import (
    get_config,
    get_engine_config,
)
from saq.constants import (
    ANALYSIS_MODE_CORRELATION,
    DIRECTIVE_EXCLUDE_ALL,
    DISPOSITION_OPEN,
    EVENT_ANALYSIS_ADDED,
    EVENT_ANALYSIS_MARKED_COMPLETED,
    EVENT_DETAILS_UPDATED,
    EVENT_DIRECTIVE_ADDED,
    EVENT_OBSERVABLE_ADDED,
    EVENT_RELATIONSHIP_ADDED,
    EVENT_TAG_ADDED,
    STATE_ANALYSIS_PASS_RUNNING,
    STATE_ANALYSIS_START_TIME,
    STATE_POST_ANALYSIS_EXECUTED,
    STATE_PRE_ANALYSIS_EXECUTED,
    STATE_TOTAL_ANALYSIS_TIME_SECONDS,
    AnalysisExecutionResult,
)
from saq.crash_report import (
    CRASH_TYPE_EXCEPTION,
    CRASH_TYPE_TIMEOUT,
    arm_hang_stack_dump,
    cancel_hang_stack_dump,
    record_module_crash,
)
from saq.database.model import Alert
from saq.database.pool import get_db
from saq.engine.configuration_manager import ConfigurationManager
from saq.engine.delayed_analysis import DelayedAnalysisRequest
from saq.engine.delayed_analysis_interface import DelayedAnalysisInterface
from saq.engine.execution_context import EngineExecutionContext
from saq.engine.errors import (
    AnalysisFailedException,
    AnalysisTimeoutError,
    WaitForAnalysisException,
)
from saq.engine.shutdown_interface import ShutdownInterface
from saq.engine.tracking import TrackingWriter
from saq.engine.work_stack import WorkStack, WorkTarget
from saq.engine.workload_manager.interface import WorkloadManagerInterface
from saq.filesystem.adapter import FileSystemAdapter
from saq.modules.context import AnalysisModuleContext
from saq.modules.interfaces import AnalysisModuleInterface
from saq.network_semaphore.client import NetworkSemaphore
from saq.svs.attribution import record_delta_sightings
from saq.util import local_time


# how often (in seconds) a pass looks for delayed analysis of its root that has come due. the
# delayed_until column holds whole seconds, so looking more often would find nothing sooner
DUE_ANALYSIS_CHECK_FREQUENCY = 1


class ObservableExclusionResult(Enum):
    EXCLUDED = "excluded"
    OK = "ok"


class AnalysisModuleMonitor:
    def __init__(
        self,
        root: RootAnalysis,
        analysis_module: AnalysisModuleInterface,
        work_item: WorkTarget,
        maximum_analysis_time: int,
    ):

        self.monitor_event = threading.Event()
        self.monitor_thread = threading.Thread(
            target=self.run,
            args=(
                root,
                self.monitor_event,
                analysis_module,
                work_item,
                maximum_analysis_time,
            ),
        )
        self.monitor_thread.daemon = True

    def start(self):
        self.monitor_thread.start()

    def stop(self):
        self.monitor_event.set()
        self.monitor_thread.join()

    def run(
        self,
        root: RootAnalysis,
        monitor_event: threading.Event,
        monitor_module: AnalysisModuleInterface,
        monitor_target: WorkTarget,
        maximum_analysis_time: int,
    ):
        logging.debug(f"starting monitor for {monitor_module} ({monitor_target})")
        monitor_start_time = datetime.now()
        timeout = min(maximum_analysis_time, monitor_module.maximum_analysis_time)
        monitor_event.wait(timeout=timeout)

        while not monitor_event.is_set():
            monitor_elapsed_time = (datetime.now() - monitor_start_time).total_seconds()
            if monitor_elapsed_time > maximum_analysis_time:
                logging.warning(
                    f"excessive time - analysis module {monitor_module} "
                    f"has been analyzing {monitor_target} "
                    f"for {monitor_elapsed_time} seconds"
                )

            # if the analysis module has specified a maximum analysis time then we kill the process
            # the worker manager will clean up the mess
            if monitor_elapsed_time > monitor_module.maximum_analysis_time:
                logging.error(
                    "analysis module {} has exceeded it's maximum analysis time of {} seconds".format(
                    monitor_module,
                    monitor_module.maximum_analysis_time,
                ))

                # we are about to os._exit(1) out of a process whose main thread is wedged, so
                # this is the *only* opportunity anything has to record where the module is
                # actually stuck. the report carries every thread's stack; nothing else in ACE
                # can produce that, because every other observer of this failure runs in a
                # different process and only ever sees the corpse.
                #
                # index=False / replicate=False: both are skipped deliberately. this thread must
                # reach os._exit(1), and an unwell database is a plausible reason for a module to
                # be stuck in the first place -- a blocking insert would turn the watchdog into a
                # second hung thing, and os._exit() annihilates the daemon thread replication runs
                # on, so starting one here would be a coin flip. Neither loses the report: it is
                # spooled for indexing (a local file create), and the replacement worker this exit
                # triggers indexes it on startup (drain_index_spool), so it shows up in the crash
                # listing within seconds; `ace crash sync` replicates it to shared storage afterwards.
                try:
                    record_module_crash(
                        crash_type=CRASH_TYPE_TIMEOUT,
                        module_path=MODULE_PATH(monitor_module),
                        module_name=monitor_module.name,
                        root=root,
                        observable=monitor_target.observable if monitor_target else None,
                        maximum_analysis_time=monitor_module.maximum_analysis_time,
                        elapsed_seconds=monitor_elapsed_time,
                        include_thread_stacks=True,
                        index=False,
                        replicate=False,
                    )
                except Exception as crash_error:
                    # record_module_crash does not raise, but this is the one call site where
                    # "does not raise" failing would hang a process instead of losing a report
                    logging.error("unable to record crash report before exit: %s", crash_error)

                os._exit(1)

            # repeat warning every 5 seconds until we bail
            if monitor_event.wait(timeout=5):
                break


class AnalysisExecutor:
    """Executes analysis modules on observables and manages the analysis workflow.

    This object is configuration only -- it holds no state for the run in
    progress. What the executor is currently working on lives on the
    EngineExecutionContext it is handed, which the Worker owns and publishes on
    ``Worker.current_execution_context``.
    """

    def __init__(
        self,
        configuration_manager: ConfigurationManager,
        delayed_analysis_interface: DelayedAnalysisInterface,
        tracking_message_manager: TrackingWriter,
        single_threaded_mode=False,
        shutdown_interface: Optional[ShutdownInterface] = None,
        workload_manager: Optional[WorkloadManagerInterface] = None,
    ):
        """
        Initialize the AnalysisExecutor.

        Args:


            delayed_analysis_interface: Interface for delayed analysis
            tracking_message_manager: Manager for tracking analysis module execution
            single_threaded_mode: Whether running in single-threaded mode
            shutdown_interface: The shutdown state modules see as self.shutdown /
                self.controlled_shutdown. None (the default) means "nothing is
                shutting down", which is what an executor built outside of a
                Worker wants.
            workload_manager: Where a pass finds the delayed analysis of its root that comes
                due while it runs. None (the default) leaves each to a pass of its own.
        """
        self.configuration_manager = configuration_manager
        self.config = configuration_manager.config
        self.delayed_analysis_interface = delayed_analysis_interface
        self.tracking_message_manager = tracking_message_manager
        self.single_threaded_mode = single_threaded_mode
        self.shutdown_interface = shutdown_interface
        self.workload_manager = workload_manager

    def execute(self, context: EngineExecutionContext) -> None:
        """
        Execute analysis on the work item the given context was created for.

        The executor holds no per-run state of its own. Everything lives on the
        context, which the Worker created when it claimed the work item and
        which the caller keeps -- that is what makes the cancel check below able
        to see a cancellation that arrived before we were called.

        Args:
            context: The EngineExecutionContext for this work item
        """
        assert isinstance(context, EngineExecutionContext)

        # each module gets a brand new context for this analysis
        from saq.modules.state_repository import StateRepositoryFactory

        assert isinstance(context.root, RootAnalysis)

        state_repository = StateRepositoryFactory.create_root_analysis_repository(
            context.root
        )

        for analysis_module in self.configuration_manager.analysis_modules:
            analysis_module.set_context(
                AnalysisModuleContext(
                    delayed_analysis_interface=self.delayed_analysis_interface,
                    root=context.root,  # XXX needs adapter!
                    configuration_manager=self.configuration_manager,
                    filesystem=FileSystemAdapter(),
                    state_repository=state_repository,
                    shutdown_interface=self.shutdown_interface,
                    # the flag rather than its value: the keepalive thread cancels while a module runs
                    engine_canceled=lambda: context.cancel_analysis_flag,
                )
            )

        # track module pre and post analysis execution
        if STATE_PRE_ANALYSIS_EXECUTED not in context.root.state:
            context.root.state[STATE_PRE_ANALYSIS_EXECUTED] = {}

        if STATE_POST_ANALYSIS_EXECUTED not in context.root.state:
            context.root.state[STATE_POST_ANALYSIS_EXECUTED] = {}

        # when something goes wrong it helps to have the logs specific to this analysis
        assert context.root.storage_dir is not None
        logging_handler = logging.FileHandler(
            os.path.join(context.root.storage_dir, "saq.log")
        )
        logging_handler.setLevel(logging.getLogger().level)
        logging_handler.setFormatter(logging.Formatter(
            "[%(asctime)s] [%(filename)s:%(lineno)d] [%(threadName)s] [%(process)d] [%(levelname)s] - %(message)s"
        ))
        logging.getLogger().addHandler(logging_handler)

        try:
            context.takes_over_unfinished_pass = context.root.state.pop(STATE_ANALYSIS_PASS_RUNNING, False)
            if context.takes_over_unfinished_pass:
                logging.info(
                    "the last pass on %s did not finish: analyzing every observable again", context.root,
                    extra={"root_uuid": context.root.uuid},
                )

            # we keep track of the total amount of time we've spent analyzing this root (in
            # seconds) -- this is the baseline the cumulative warning/fail timeouts measure
            # against. the budget covers one logical analysis run: a RootAnalysis work item
            # (a new submission, a mode transition, a disposition pass, analyst requested
            # analysis) starts a fresh budget, while a delayed analysis resumption continues
            # the budget the pass that requested the delay started. without the reset a
            # long lived alert would eventually accumulate past the fail time and every
            # later pass would abort at the first module. a resumption that takes over from an
            # unfinished pass has the whole tree to analyze, so it starts a fresh budget too: a
            # timeout would drop every analysis that is still delayed
            if context.is_delayed_analysis and not context.takes_over_unfinished_pass:
                # setdefault rather than a plain read: a root saved before this key existed
                # can still be resumed
                context.root.state.setdefault(STATE_TOTAL_ANALYSIS_TIME_SECONDS, 0)
                # and when we actually started to analyze this (nothing reads this today)
                context.root.state.setdefault(STATE_ANALYSIS_START_TIME, local_time())
            else:
                context.root.state[STATE_TOTAL_ANALYSIS_TIME_SECONDS] = 0
                context.root.state[STATE_ANALYSIS_START_TIME] = local_time()

            # the delayed analysis this pass resumes stays delayed until its module is called on it
            context.resuming_request = context.delayed_analysis_request

            try:
                # don't even start if we're already cancelled
                if not context.cancel_analysis_flag:
                    self._execute_recursive_analysis(context)
            finally:
                # a cancel or a timeout can end the pass before the module ran
                self._release_unanswered_resume(context, pass_ended=True)

            # do we NOT have any outstanding delayed analysis requests?
            if not context.root.delayed:
                self._execute_post_analysis(context)

            if context.cancel_analysis_flag:
                # what was left on the stack is lost with it. the rows of the requests this pass finished
                # stay, and bring the work item that takes over
                context.root.state[STATE_ANALYSIS_PASS_RUNNING] = True
            else:
                # before the orchestrator looks for outstanding work, which these rows would be
                for request in context.finished_requests.values():
                    self._delete_due_request(context.root, request)

            # logging.info("completed analysis {} successfully".format(analysis_target))

        except Exception as e:
            # this will happen from time to time so we just want to log this at warning level
            # if this configuration options is enabled
            # if isinstance(e, AnalysisTimeoutError):
            # logging.warning("analysis failed on {}: {}".format(context.root, e))
            # else:
            # logging.error("analysis failed on {}: {}".format(context.root, e))

            # XXX I think is is different than before
            # Make sure that execute_post_analysis still runs if the caught exception was an analysis timeout.
            if isinstance(e, AnalysisTimeoutError):
                try:
                    self._execute_post_analysis(context)
                except Exception as e:
                    logging.error(
                        f"unable to run _execute_post_analysis {context.root}: {e}"
                    )

            # Re-raise the exception for the caller to handle
            raise

        finally:
            # make sure we remove the logging handler that we added
            logging.getLogger().removeHandler(logging_handler)

    def get_analysis_modules_by_mode(
        self, analysis_mode
    ) -> list[AnalysisModuleInterface]:
        """Returns the list of analysis modules configured for the given mode."""
        if analysis_mode is None:
            result = self.configuration_manager.analysis_mode_mapping[self.config.default_analysis_mode]
        else:
            try:
                result = self.configuration_manager.analysis_mode_mapping[analysis_mode]
            except KeyError:
                logging.warning(
                    "invalid analysis mode {} - defaulting to {}".format(
                        analysis_mode, self.config.default_analysis_mode
                    )
                )
                logging.debug(f"analysis mode mapping: {self.configuration_manager.analysis_mode_mapping}")
                result = self.configuration_manager.analysis_mode_mapping[self.config.default_analysis_mode]

        return result

    def get_analysis_modules_for_work_item(
        self, work_item: WorkTarget, analysis_mode: str
    ) -> list[AnalysisModuleInterface]:
        """Returns the list of analysis modules that are applicable to the given work item."""

        # start with the list that is valid for the current analysis mode
        analysis_modules = self.get_analysis_modules_by_mode(analysis_mode)

        # an Observable can specify a limited set of analysis modules to run
        if (
            work_item.dependency is None
            and work_item.observable
            and work_item.observable.limited_analysis
        ):
            analysis_modules = []
            for target_module_name in work_item.observable.limited_analysis:
                if target_module_name not in self.configuration_manager.analysis_module_name_mapping:
                    logging.error(
                        "{} specified unknown limited analysis {}".format(
                            work_item, target_module_name
                        )
                    )
                else:
                    analysis_modules.append(
                        self.configuration_manager.analysis_module_name_mapping[target_module_name]
                    )

            logging.debug(
                "analysis for {} limited to {} modules ({})".format(
                    work_item.observable,
                    len(analysis_modules),
                    ",".join(work_item.observable.limited_analysis),
                )
            )

        # if the work_item includes a dependency then the analysis_module property will already be set
        elif work_item.analysis_module:
            logging.debug(
                "analysis for {} limited to {}".format(
                    work_item, work_item.analysis_module
                )
            )
            analysis_modules = [work_item.analysis_module]

        return analysis_modules

    def _get_analysis_module_by_generated_analysis(self, spec, instance=None):
        """Returns the analysis module that generates the given analysis type."""
        for analysis_module in self.configuration_manager.analysis_modules:
            if analysis_module.generated_analysis_type is None:
                continue

            assert isinstance(analysis_module, AnalysisModuleInterface)
            if isinstance(spec, str):
                if (
                    MODULE_PATH(
                        analysis_module.generated_analysis_type,
                        analysis_module.instance,
                    )
                    == spec
                ):
                    return analysis_module
            else:
                if analysis_module.generated_analysis_type == spec:
                    if instance is None or analysis_module.instance == instance:
                        return analysis_module

        logging.debug(
            f"cannot find analysis module that generates {spec} ({type(spec)}) (instance {instance})"
        )
        return None

    def notify_delayed_analysis_abandoned(self, context: EngineExecutionContext) -> None:
        """Tells the module of each delayed analysis pending on the context's root that the engine is
        dropping it. Never raises: it runs on the path that aborts the root's analysis."""
        root = context.root
        try:
            # an analysis this work item resumed may no longer be marked delayed, and its module is not
            # called again for it unless it completed before the abort
            for observable in root.all_observables:
                for analysis in observable.all_analysis:
                    if not (analysis.delayed or (context.is_resumed(analysis) and not analysis.completed)):
                        continue

                    try:
                        self._hand_over_abandoned_delay(root, observable, analysis)
                    finally:
                        # the delay is dropped whatever the module did, and a flag left set would hand
                        # it over again on every later abort of the root
                        analysis.delayed = False
        except Exception:
            logging.exception(
                "unable to tell modules about the abandoned delayed analysis of %s", root,
                extra={"root_uuid": root.uuid},
            )

    def _hand_over_abandoned_delay(self, root: RootAnalysis, observable: Observable, analysis: Analysis) -> None:
        """Calls delayed_analysis_abandoned on the module of analysis. Never raises."""
        analysis_module = self._get_analysis_module_by_generated_analysis(analysis.module_path)
        if analysis_module is None:
            # the module is no longer loaded, so nothing here can stop what it started
            return

        try:
            # details this pass never loaded are still on disk (a loaded or new one is modified)
            if not analysis.details_modified:
                analysis.load_details()

            analysis_module.delayed_analysis_abandoned(observable, analysis)
        except Exception:
            logging.exception(
                "%s failed to handle the abandoned delayed analysis of %s in %s",
                analysis_module, observable, root,
                extra={
                    "root_uuid": root.uuid,
                    "observable_uuid": observable.uuid,
                    "module_name": analysis_module.name,
                },
            )

    def _execute_post_analysis(self, context):
        """Execute post-analysis routines for all analysis modules."""
        logging.debug("executing post analysis routines for {}".format(context.root))

        state = context.root.state[STATE_POST_ANALYSIS_EXECUTED]
        for analysis_module in sorted(
            self.get_analysis_modules_by_mode(context.root.analysis_mode),
            key=attrgetter("priority"),
        ):
            # post analysis runs at the end of every pass that leaves nothing delayed; the
            # result is recorded for diagnostics only and never consulted
            try:
                # give the modules an opportunity to do something after all analysis has completed
                logging.debug(
                    f"executing post analysis for module {analysis_module.name} on {context.root}"
                )
                state[analysis_module.name] = (
                    analysis_module.execute_post_analysis()
                )
                logging.debug(
                    f"post analysis for module {analysis_module.name} on {context.root} returned {state[analysis_module.name]}"
                )
            except Exception as e:
                logging.exception(
                    "post analysis module {} failed: {}".format(analysis_module, e)
                )
                state[analysis_module.name] = True

    def _execute_pre_analysis(self, context) -> bool:
        """Execute pre-analysis routines for all analysis modules.

        Returns:
            True if pre-analysis routines were executed successfully, False otherwise.
        """

        # first we execute any pre-analysis routines that are loaded for the current analysis mode
        # this may end up introducing more observables so we do this before we initialize our work stack
        if (
            context.delayed_analysis_request
        ):  # don't need to bother if we're working on a delayed analysis req
            return False

        target_analysis_mode = context.root.analysis_mode
        if (
            target_analysis_mode is None
            or target_analysis_mode not in self.configuration_manager.analysis_mode_mapping
        ):
            target_analysis_mode = self.config.default_analysis_mode

        state = context.root.state[STATE_PRE_ANALYSIS_EXECUTED]
        for analysis_module in sorted(
            self.configuration_manager.analysis_mode_mapping[target_analysis_mode], key=attrgetter("priority")
        ):
            if analysis_module.name not in state:
                try:
                    state[analysis_module.name] = bool(
                        analysis_module.execute_pre_analysis()
                    )
                except Exception:
                    logging.exception(
                        "pre analysis module {} failed".format(analysis_module)
                    )
                    state[analysis_module.name] = False

            if context.cancel_analysis_flag:
                logging.debug(
                    "analysis for {} cancelled during pre-analysis".format(context.root)
                )
                return False

        return True

    def _initialize_work_stack(self, context):
        """Initialize the work stack for the analysis."""
        # our list of things to analyze (of type WorkTarget)
        context.work_stack = WorkStack()

        # temporary work stack buffer
        context.work_stack_buffer = []

        if context.delayed_analysis_request is not None:
            context.work_stack.append(
                WorkTarget(
                    observable=context.delayed_analysis_request.observable,
                    analysis_module=context.delayed_analysis_request.analysis_module,
                )
            )

            # we should have found 1 exactly
            if len(context.work_stack) != 1:
                raise RuntimeError(
                    "delayed analysis request {} references missing analysis module".format(
                        context.delayed_analysis_request
                    )
                )
        else:
            # otherwise we analyze every observable in the tree
            for observable in context.root.all_observables:
                context.work_stack.append(observable)

        def _workflow_callback(target, event, *args, **kwargs):
            logging.debug(
                "WORKFLOW: detected change to {} with event {}".format(
                    target, event
                )
            )
            context.work_stack_buffer.append(target)

        def _register_analysis_event_listeners(analysis):
            analysis.add_event_listener(
                EVENT_OBSERVABLE_ADDED, _observable_added_callback
            )
            analysis.add_event_listener(EVENT_OBSERVABLE_ADDED, _workflow_callback)
            analysis.add_event_listener(EVENT_TAG_ADDED, _workflow_callback)
            analysis.add_event_listener(EVENT_DETAILS_UPDATED, _workflow_callback)
            analysis.add_event_listener(
                EVENT_ANALYSIS_MARKED_COMPLETED, _workflow_callback
            )

        def _register_observable_event_listeners(observable):
            observable.add_event_listener(
                EVENT_ANALYSIS_ADDED, _analysis_added_callback
            )
            observable.add_event_listener(EVENT_ANALYSIS_ADDED, _workflow_callback)
            observable.add_event_listener(EVENT_TAG_ADDED, _workflow_callback)
            observable.add_event_listener(EVENT_DIRECTIVE_ADDED, _workflow_callback)
            observable.add_event_listener(EVENT_RELATIONSHIP_ADDED, _workflow_callback)

        # when we add new Observable and Analysis objects we need to track those as well
        def _observable_added_callback(analysis, event, observable):
            _register_observable_event_listeners(observable)
            context.work_stack_buffer.append(observable)

        def _analysis_added_callback(observable, event, analysis):
            _register_analysis_event_listeners(analysis)
            context.work_stack_buffer.append(analysis)

        # initialize event listeners for the objects we already have
        _register_analysis_event_listeners(context.root)

        for analysis in context.root.all_analysis:
            _register_analysis_event_listeners(analysis)

        for observable in context.root.all_observables:
            _register_observable_event_listeners(observable)

    def _get_delayed_analysis_work_item(self, context) -> Optional[WorkTarget]:
        if context.delayed_analysis_request and context.first_pass:
            logging.debug(
                "processing delayed analysis request {}".format(
                    context.delayed_analysis_request
                )
            )
            work_item = (
                context.work_stack.popleft()
            )  # should be the only thing on the stack
            assert len(context.work_stack) == 0
            context.first_pass = False

            # what the last pass still had to analyze is in the tree, but not on our stack
            if context.takes_over_unfinished_pass:
                for observable in context.root.all_observables:
                    context.work_stack.append(observable)
                    # a delayed request's work item does not retry what failed before it, and an answer that
                    # is a failure is one too: a retry would delete it with everything it added
                    context.retried_analysis.update(
                        (observable.uuid, analysis.module_path)
                        for analysis in observable.all_analysis if analysis.error is not None
                    )

            return work_item
        else:
            return None

    def _release_unanswered_resume(self, context: EngineExecutionContext, pass_ended: bool = False):
        """Unmarks the resumed analysis once the work item that resumed it has been processed, or
        the pass has ended (pass_ended: a cancel, a timeout, an error), without calling its module
        on it (the module no longer accepts the observable, the observable is excluded, the module
        waits on a declared dependency). Its delayed_analysis row is deleted by this pass, however
        the pass ends, so nothing else would."""
        request = context.resuming_request
        if request is None or (context.first_pass and context.is_delayed_analysis and not pass_ended):
            return

        context.resuming_request = None
        # False if the module ran again and produced nothing (DelayedAnalysisRequest.resolve)
        analysis = request.analysis
        if not analysis or not analysis.delayed:
            return

        analysis.delayed = False
        logging.info(
            f"resumed analysis {analysis} of {request.observable} was not continued by "
            f"{request.analysis_module}: it is no longer delayed",
            extra={
                "root_uuid": context.root.uuid,
                "observable_uuid": request.observable.uuid,
                "module_name": request.analysis_module.name,
            },
        )

    def _resume_due_analysis(
        self,
        context: EngineExecutionContext,
        start_time: datetime,
        total_analysis_time_seconds: float,
        stack_empty: bool = False,
    ) -> bool:
        """Resumes the delayed analyses of the root that have come due, between two module calls of
        the pass that already holds its lock, so that each waits for about one module call rather
        than for the rest of the pass and then a pass for each one due before it. Returns True if
        it resumed any.

        A module that delays by 0 seconds is always due, so an analysis this pass already resumed
        is resumed again only while there is other work on the stack (or the pass would never end),
        and only while such repeats have taken less than half of the pass (or the rest of the stack
        would starve). Otherwise its request is left for the next check, or for a pass of its own."""
        if self.workload_manager is None:
            return False

        # the request this work item was queued for goes first
        if context.resuming_request is not None:
            return False

        # this runs after every module call, so everything up to here has to be cheap
        now = time.monotonic()
        if now < context.next_due_analysis_check and not stack_empty:
            return False

        context.next_due_analysis_check = now + DUE_ANALYSIS_CHECK_FREQUENCY
        root = context.root
        if not root.delayed:
            return False

        try:
            due_requests = self.workload_manager.get_due_delayed_analysis_requests(root)
        except Exception:
            # the requests are still queued, so a later check or a pass of their own resumes them
            logging.exception(
                "unable to get the due delayed analysis of %s", root, extra={"root_uuid": root.uuid}
            )
            return False

        resumed = False
        saved = False
        for request in due_requests:
            if context.cancel_analysis_flag:
                break

            # the row of the request this work item was queued for is deleted with the work item, and
            # the row of one this pass finished when the pass ends
            pinned_request = context.delayed_analysis_request
            if pinned_request is not None and request.database_id == pinned_request.database_id:
                continue

            if request.database_id in context.finished_requests:
                continue

            # nothing can resume a request that does not resolve (resolve() logged why), here or in
            # a pass of its own, which drops it too
            if not request.resolve(root, self.configuration_manager):
                self._delete_due_request(root, request)
                continue

            # left by a worker that died: the module ran again since, and had no answer
            if not request.analysis:
                logging.info(
                    "dropping %s: its module produced no analysis when it ran again", request,
                    extra={
                        "root_uuid": root.uuid,
                        "observable_uuid": request.observable_uuid,
                        "module_name": request.analysis_module_str,
                    },
                )
                context.finished_requests[request.database_id] = request
                continue

            is_repeat = context.is_resumed(request.analysis)
            if is_repeat and (
                stack_empty
                or context.repeat_resume_seconds * 2 > (datetime.now() - start_time).total_seconds()
            ):
                continue

            resume_start = time.monotonic()
            # everything the pass did is on disk before each resume, as it was when a resume had a pass of
            # its own: if this one hangs, the worker is killed, and a module that took its result from
            # the remote side cannot always take it twice. the module also gets the details of its
            # analysis from disk
            if not saved:
                self._save_running_pass(context)
                saved = True

            if self._resume_in_pass(context, request, start_time, total_analysis_time_seconds):
                self._save_running_pass(context)
                if request.analysis.delayed:
                    # its module delayed it again, so a new row brings the next work item, and this one would
                    # bring it before that delay is over. only after the save: the other order would leave
                    # an older tree on disk without the row that resumes it
                    self._delete_due_request(root, request)
                else:
                    # the row stays while what the answer added is still to be analyzed: a cancelled pass
                    # needs a work item that takes over
                    context.finished_requests[request.database_id] = request

                resumed = True

            if is_repeat:
                context.repeat_resume_seconds += time.monotonic() - resume_start

        return resumed

    def _delete_due_request(self, root: RootAnalysis, request: DelayedAnalysisRequest):
        """Deletes the row of a request the running pass is done with."""
        try:
            self.workload_manager.delete_delayed_analysis_request(request)
        except Exception:
            # a request that stays queued is resumed once more: its module turns down an analysis it
            # has completed, and polls one it delayed again a second time
            logging.exception(
                "unable to delete the resumed delayed analysis request %s", request,
                extra={
                    "root_uuid": root.uuid,
                    "observable_uuid": request.observable_uuid,
                    "module_name": request.analysis_module_str,
                },
            )

    def _resume_in_pass(
        self,
        context: EngineExecutionContext,
        request: DelayedAnalysisRequest,
        start_time: datetime,
        total_analysis_time_seconds: float,
    ) -> bool:
        """Calls the module of request on the analysis it delayed. Returns False if the pass was
        cancelled before the module answered: the analysis is still delayed, and its request has to
        stay queued."""
        logging.info(
            f"resuming {request.analysis} of {request.observable} by {request.analysis_module} inside the running pass",
            extra={
                "root_uuid": context.root.uuid,
                "observable_uuid": request.observable.uuid,
                "module_name": request.analysis_module.name,
            },
        )

        # execute_final_analysis() cannot continue a delayed analysis, and final analysis starts
        # over anyway once nothing is delayed
        context.final_analysis_mode = False
        context.resuming_request = request
        context.resumed_in_pass.add(request.analysis.uuid)
        work_item = WorkTarget(observable=request.observable, analysis_module=request.analysis_module)
        if self._process_observable_exclusions(work_item) != ObservableExclusionResult.EXCLUDED:
            self._execute_module_analysis(
                context,
                context.root,
                work_item,
                context.work_stack,
                context.work_stack_buffer,
                request.analysis_module,
                start_time,
                total_analysis_time_seconds,
            )

        analysis = request.analysis
        delayed_again = context.resuming_request is None and analysis.delayed
        if context.cancel_analysis_flag and not analysis.completed and not delayed_again:
            # its module was not called, or stopped because of the cancel (AnalysisModule.should_stop)
            context.resuming_request = None
            analysis.delayed = True
            return False

        self._release_unanswered_resume(context)
        return True

    def _get_completed_dependency_work_item(self, context: EngineExecutionContext) -> Optional[WorkTarget]:
        assert isinstance(context.root, RootAnalysis)
        logging.debug(
            "%s active dependencies to process", len(context.root.active_dependencies)
        )
        # get the next dependency that is not waiting on an analysis module that is delayed
        for (
            dep
        ) in (
            context.root.active_dependencies
        ):  # these are returned in the correct order
            # do we need to execute the dependency anaylysis?
            if dep.ready:
                logging.debug(f"analyzing ready dependency {dep}")
                target_analysis_module = (
                    self._get_analysis_module_by_generated_analysis(
                        dep.target_analysis_type
                    )
                )
                # has this already been completed? a failed analysis the target module
                # retries has not answered yet: the retry runs through this edge
                existing_analysis = dep.target_observable.get_analysis(
                    dep.target_analysis_type
                )
                retrying = target_analysis_module is not None and self._will_retry(
                    context, dep.target_observable, target_analysis_module, existing_analysis
                )
                if existing_analysis is False or (existing_analysis is not None and not retrying):
                    logging.debug(f"already analyzed obs {dep.target_observable} target {dep.target_analysis_type}")
                    dep.increment_status()
                else:
                    if target_analysis_module is None:
                        raise RuntimeError(
                            "cannot find target analysis for {}".format(dep)
                        )

                    return WorkTarget(
                        observable=dep.target_observable,
                        analysis_module=target_analysis_module,
                        dependency=dep,
                    )

            logging.debug(f"detected completed active dependency {dep}")
            # re-analyze the original source observable that requested the dependency
            source_analysis_module = self._get_analysis_module_by_generated_analysis(
                dep.source_analysis_type
            )
            if source_analysis_module is None:
                raise RuntimeError(
                    "cannot find source analysis module for {}".format(dep)
                )

            return WorkTarget(
                observable=dep.source_observable,
                analysis_module=source_analysis_module,
                dependency=dep,
            )

    def _get_next_work_item(self, context) -> Optional[WorkTarget]:
        assert isinstance(context.work_stack, WorkStack)
        while len(context.work_stack) > 0:
            work_item = context.work_stack.popleft()

            # a retry's delete_analysis() removes the observables the failed analysis added,
            # but their work items are still queued: anything analyzed on them would be saved
            # with no way to reach it from the tree
            if work_item.observable and context.root.get_observable(work_item.observable.uuid) is not work_item.observable:
                logging.debug("skipping %s: its observable was removed from the tree", work_item)
                continue

            # is this work item waiting on a dependency?
            if work_item.observable:
                # get the list of all non-resolved deps
                if [
                    d
                    for d in work_item.observable.dependencies
                    if not d.resolved and not d.failed
                ]:
                    logging.debug(
                        "{} has outstanding dependencies: {}".format(
                            work_item,
                            ",".join(
                                map(
                                    str,
                                    [
                                        d
                                        for d in work_item.observable.dependencies
                                        if not d.resolved
                                    ],
                                )
                            ),
                        )
                    )
                    # if this work item is waiting on a dependency then we skip it
                    # it's OK to do so because get_completed_dependency_work_item() will handle it
                    continue

            return work_item

        return None

    def _process_observable_exclusions(
        self, work_item: WorkTarget
    ) -> ObservableExclusionResult:
        if not work_item.observable:
            return ObservableExclusionResult.OK

        # a stored value its type now rejects is kept when the root loads, but never analyzed
        # (ObservableRegistrySerializer.deserialize)
        if work_item.observable.invalid:
            logging.debug("ignoring observable {} with an invalid value".format(work_item.observable))
            if work_item.dependency:
                work_item.dependency.set_status_failed("invalid observable value")
                work_item.dependency.increment_status()

            return ObservableExclusionResult.EXCLUDED

        # is this observable globally excluded? matches() compares canonical forms
        # (Observable.normalize_value) and is CIDR-aware for ip/ipv4
        excluded = any(
            work_item.observable.matches(exclusion)
            for exclusion in self.config.observable_exclusions.get(
                work_item.observable.type, []
            )
        )

        if excluded:
            logging.debug(
                "ignoring globally excluded observable {}".format(work_item.observable)
            )
            if work_item.dependency:
                work_item.dependency.set_status_failed("globally excluded observable")
                work_item.dependency.increment_status()

            return ObservableExclusionResult.EXCLUDED

        # check for the DIRECTIVE_EXCLUDE_ALL directive
        if work_item.observable.has_directive(DIRECTIVE_EXCLUDE_ALL):
            logging.debug(
                "ignoring observable {} with directive {}".format(
                    work_item.observable, DIRECTIVE_EXCLUDE_ALL
                )
            )
            if work_item.dependency:
                work_item.dependency.set_status_failed(
                    "directive {}".format(DIRECTIVE_EXCLUDE_ALL)
                )
                work_item.dependency.increment_status()

            return ObservableExclusionResult.EXCLUDED

        return ObservableExclusionResult.OK

    def _check_for_alert_disposition(
        self, context, analysis_mode: str, alert_uuid: str
    ):
        """Checks to see if an analyst dispositioned the alert while we've been looking at it.

        This runs on every module invocation, so the actual query is throttled to
        one per ``alert_disposition_check_frequency`` seconds. Records the time of
        each query it makes in ``context.last_disposition_check``.
        """

        # has an analyst dispositioned this alert while we've been looking at it?
        if (
            datetime.now() - context.last_disposition_check
        ).total_seconds() > self.config.alert_disposition_check_frequency:
            if analysis_mode == ANALYSIS_MODE_CORRELATION:
                # remember when we checked so the throttle window closes again
                context.last_disposition_check = datetime.now()
                get_db().close()

                # Get the two different stop analysis setting values
                stop_analysis_on_any_alert_disposition = get_engine_config().stop_analysis_on_any_alert_disposition
                stop_analysis_on_dispositions = get_engine_config().stop_analysis_on_dispositions

                # Check to see if we need to stop analysis based on the settings
                disposition = (
                    get_db()
                    .query(Alert.disposition)
                    .filter(Alert.uuid == alert_uuid)
                    .scalar()
                )
                if (
                    disposition is not None
                    and stop_analysis_on_any_alert_disposition
                    and disposition != DISPOSITION_OPEN
                ):
                    logging.info(
                        f"stopping analysis on dispositioned alert {context.root}"
                    )
                    context.cancel_analysis()
                elif disposition in stop_analysis_on_dispositions:
                    logging.info(
                        f"stopping analysis on {disposition} dispositioned alert {context.root}"
                    )
                    context.cancel_analysis()
                elif disposition:
                    logging.debug(
                        f"alert {context.root} dispositioned as {disposition} but continuing analysis"
                    )

    def _get_maximum_cumulative_analysis_warning_time(self, analysis_mode: str) -> int:
        """Returns the maximum cumulative analysis warning time for the given analysis mode."""
        analysis_mode_config = get_config().get_analysis_mode_config(analysis_mode)
        if analysis_mode_config.maximum_cumulative_analysis_warning_time is not None:
            return analysis_mode_config.maximum_cumulative_analysis_warning_time
        else:
            return get_config().global_settings.maximum_cumulative_analysis_warning_time

    def _get_maximum_cumulative_analysis_fail_time(self, analysis_mode: str) -> int:
        """Returns the maximum cumulative analysis fail time for the given analysis mode."""
        analysis_mode_config = get_config().get_analysis_mode_config(analysis_mode)
        if analysis_mode_config.maximum_cumulative_analysis_fail_time is not None:
            return analysis_mode_config.maximum_cumulative_analysis_fail_time
        else:
            return get_config().global_settings.maximum_cumulative_analysis_fail_time

    def _get_maximum_analysis_time(self, analysis_mode: str) -> int:
        """Returns the maximum analysis time for the given analysis mode."""
        analysis_mode_config = get_config().get_analysis_mode_config(analysis_mode)
        if analysis_mode_config.maximum_analysis_time is not None:
            return analysis_mode_config.maximum_analysis_time
        else:
            return get_config().global_settings.maximum_analysis_time

    def _get_analysis_deadline(
        self, analysis_module: AnalysisModuleInterface, analysis_mode: str, current_total_time: float
    ) -> float:
        """Returns the time.monotonic() value past which a module call starting now is stopped:
        AnalysisModuleMonitor kills the worker past the module's maximum_analysis_time, and
        _check_for_analysis_timeout abandons the pass past the cumulative fail time."""
        seconds_left = float(analysis_module.maximum_analysis_time)
        if analysis_mode not in get_engine_config().analysis_modes_ignore_cumulative_timeout:
            seconds_left = min(
                seconds_left,
                self._get_maximum_cumulative_analysis_fail_time(analysis_mode) - current_total_time,
            )

        return time.monotonic() + seconds_left

    def _get_root_save_frequency(self, analysis_mode: str) -> Optional[int]:
        """Returns the mid-pass save policy for the given analysis mode.

        None means "never write mid-pass, only at the boundaries of the pass" (and before and
        after resuming delayed analysis inside it, see _resume_due_analysis). 0 means
        "write after every module invocation". N means "write at most once every N
        seconds".
        """
        analysis_mode_config = get_config().get_analysis_mode_config(analysis_mode)
        if analysis_mode_config.root_save_frequency is not None:
            return analysis_mode_config.root_save_frequency
        else:
            return get_config().global_settings.root_save_frequency

    def _save_root(self, context: EngineExecutionContext, root: RootAnalysis) -> bool:
        """Writes the in-flight analysis tree to disk according to the mode's policy.

        This only ever *defers* a write, never drops one: every exit from the pass saves
        unconditionally in AnalysisOrchestrator._execute_analysis, on success and on
        failure alike, while the root's lock is still held.

        Returns True if the tree was written.
        """
        frequency = self._get_root_save_frequency(root.analysis_mode)
        if frequency is None:
            return False

        if frequency and (datetime.now() - context.last_root_save).total_seconds() < frequency:
            return False

        self._save_running_pass(context)
        return True

    def _save_running_pass(self, context: EngineExecutionContext):
        """Writes the in-flight analysis tree to disk, marked as the tree of a pass that has not
        finished: the work stack is not in it, so a work item that takes over from a dead worker has to
        look at every observable again."""
        state = context.root.state
        state[STATE_ANALYSIS_PASS_RUNNING] = True
        try:
            context.root.save()
        finally:
            del state[STATE_ANALYSIS_PASS_RUNNING]

        context.last_root_save = datetime.now()

    def _check_for_analysis_timeout(
        self,
        context,
        root: RootAnalysis,
        current_total_time: float,
        work_item: WorkTarget,
        work_stack: WorkStack,
    ):
        """Checks to see if the analysis has taken too long."""

        maximum_cumulative_analysis_warning_time = (
            self._get_maximum_cumulative_analysis_warning_time(root.analysis_mode)
        )
        maximum_cumulative_analysis_fail_time = (
            self._get_maximum_cumulative_analysis_fail_time(root.analysis_mode)
        )
        # maximum_analysis_time = self._get_maximum_analysis_time(root.analysis_mode)

        if current_total_time >= maximum_cumulative_analysis_warning_time:
            if (
                context.last_analyze_time_warning is None
                or (datetime.now() - context.last_analyze_time_warning).total_seconds()
                > 10
            ):
                context.last_analyze_time_warning = datetime.now()
                logging.warning(
                    f"ACE has been analyzing {root} for {current_total_time} seconds ({work_item}) ({len(work_stack)})"
                )

        ignore_modes = get_engine_config().analysis_modes_ignore_cumulative_timeout
        if current_total_time >= maximum_cumulative_analysis_fail_time:
            if root.analysis_mode in ignore_modes:
                logging.debug(f"ACE is ignoring cumulative timeout on {root}")
            else:
                raise AnalysisTimeoutError(f"ACE took too long to analyze {root}")

    def _retry_used_up(self, context: EngineExecutionContext, observable: Observable, analysis: Analysis) -> bool:
        """Returns True if this work item does not retry analysis, a failed analysis on
        observable that its module would retry. A work item retries a failed analysis once:
        each retry adds an analysis, which queues the observable again, so a failure that
        persists would otherwise rerun the module on every pass until the cumulative
        analysis time ran out. The next work item on the root retries it again. Final
        analysis mode never retries: the module cannot run execute_analysis() there, so a
        retry would delete the failed analysis and leave no analysis in its place. Nor does
        a work item retry what failed when it resumed it: whether it could would depend on
        what happened to be left on its stack."""
        return (
            context.final_analysis_mode
            or context.is_resumed(analysis)
            or (observable.uuid, analysis.module_path) in context.retried_analysis
        )

    def _will_retry(
        self,
        context: EngineExecutionContext,
        observable: Observable,
        analysis_module: AnalysisModuleInterface,
        analysis: Analysis | bool | None,
    ) -> bool:
        """Returns True if this work item will retry analysis, the failed analysis of
        analysis_module on observable."""
        return (
            isinstance(analysis, Analysis)
            and analysis_module.will_retry(analysis)
            and not self._retry_used_up(context, observable, analysis)
        )

    def _check_module_acceptance(
        self,
        context: EngineExecutionContext,
        work_item: WorkTarget,
        analysis_module: AnalysisModuleInterface,
    ) -> bool:
        """Checks to see if the analysis module accepts the work item."""
        if work_item.observable:
            # does this module accept this observable type? a failed analysis the module
            # would retry, but which this work item does not retry, is final for now
            existing_analysis = work_item.observable.get_analysis(
                analysis_module.generated_analysis_type, instance=analysis_module.instance
            )
            retry_used_up = (
                isinstance(existing_analysis, Analysis)
                and analysis_module.will_retry(existing_analysis)
                and self._retry_used_up(context, work_item.observable, existing_analysis)
            )
            if retry_used_up:
                logging.debug("%s does not retry %s on %s in this work item", analysis_module, existing_analysis, work_item.observable)

            if retry_used_up or not analysis_module.accepts(work_item.observable):
                if work_item.dependency:
                    work_item.dependency.set_status_failed("unaccepted for analysis")
                    work_item.dependency.increment_status()
                return False

            # are we NOT working on a delayed analysis request?
            # have we delayed analysis here?
            if analysis_module.generated_analysis_type is not None:
                target_analysis = work_item.observable.get_analysis(
                    analysis_module.generated_analysis_type,
                    instance=analysis_module.instance,
                )
                if (
                    target_analysis
                    and target_analysis.delayed
                    and target_analysis is not context.resuming_analysis
                ):
                    logging.debug(
                        "analysis for {} by {} has been delayed".format(
                            work_item, analysis_module
                        )
                    )
                    return False

        return True

    def _process_generated_analysis(
        self,
        context: EngineExecutionContext,
        analysis_result: AnalysisExecutionResult,
        root: RootAnalysis,
        work_item: WorkTarget,
        work_stack: WorkStack,
        work_stack_buffer: list[WorkTarget],
        analysis_module: AnalysisModuleInterface,
    ):
        """Processes the generated analysis for the given work item.

        - Handles the case where the analysis module did not generate analysis
        - Handles the case where the analysis module generated analysis and was not delayed.
        - Handles analysis module dependencies.
        """

        assert isinstance(work_item, WorkTarget)
        assert isinstance(work_item.observable, Observable)
        assert isinstance(work_stack, WorkStack)
        assert isinstance(work_stack_buffer, list)
        assert isinstance(analysis_module, AnalysisModuleInterface)

        # analysis that was added (if it was) to the observable is considered complete
        output_analysis = work_item.observable.get_analysis(
            analysis_module.generated_analysis_type, instance=analysis_module.instance
        )

        # did we not generate analysis?
        if (
            not output_analysis
            and analysis_result != AnalysisExecutionResult.INCOMPLETE
        ):
            logging.debug(
                f"analysis module {analysis_module} did not generate analysis for {work_item}"
            )
            work_item.observable.add_no_analysis(
                analysis_module.generated_analysis_type,
                instance=analysis_module.instance,
            )

        if output_analysis and analysis_result == AnalysisExecutionResult.COMPLETED:
            # if it hasn't been delayed
            if not output_analysis.delayed:
                logging.debug("analysis {} is completed".format(output_analysis))
                output_analysis.completed = True

        # did we just analyze a dependency?
        if work_item.dependency:
            # did we analyze the target analysis of a dependency?
            if work_item.dependency.ready:
                # a target cancelled mid-run (shutdown, lost lock) has not answered yet: the
                # dependency stays ready and is serialized that way, so the requeued pass runs
                # the target again instead of handing the source a permanent "nothing". the
                # cancel flag is what guarantees the loop stops rather than retrying it here
                if (
                    not output_analysis
                    and analysis_result == AnalysisExecutionResult.INCOMPLETE
                    and context.cancel_analysis_flag
                ):
                    logging.info(
                        "analysis cancelled before %s answered dependency %s - leaving it unresolved",
                        analysis_module, work_item.dependency,
                        extra={
                            "root_uuid": root.uuid,
                            "module_name": analysis_module.name,
                            "observable_uuid": work_item.observable.uuid,
                        },
                    )

                # if we did not generate any analysis then the dependency has failed
                elif not output_analysis:
                    logging.debug(
                        "analysis module {} did not generate analysis to resolve dep {}".format(
                            analysis_module, work_item.dependency
                        )
                    )

                    work_item.dependency.set_status_failed("analysis not generated")
                    work_item.dependency.increment_status()
                    work_stack.appendleft(
                        WorkTarget(
                            observable=root.get_observable(
                                work_item.dependency.source_observable_id
                            ),
                            analysis_module=self._get_analysis_module_by_generated_analysis(
                                work_item.dependency.source_analysis_type
                            ),
                        )
                    )

                # if we do have output analysis and it's not delayed then we move on to analyze
                # the source target again
                elif not output_analysis.delayed:
                    work_item.dependency.increment_status()
                    logging.debug(
                        "dependency status updated {}".format(work_item.dependency)
                    )
                    work_stack.appendleft(
                        WorkTarget(
                            observable=root.get_observable(
                                work_item.dependency.source_observable_id
                            ),
                            analysis_module=self._get_analysis_module_by_generated_analysis(
                                work_item.dependency.source_analysis_type
                            ),
                        )
                    )

                # otherwise (if it's delayed) then we need to wait
                else:
                    logging.debug(
                        "{} {} waiting on delayed analysis".format(
                            analysis_module, work_item.observable
                        )
                    )

            # if we completed the source analysis of a dependency then we are done
            elif work_item.dependency.completed:
                work_item.dependency.increment_status()

    def _apply_cached_delta(
        self,
        context: "EngineExecutionContext",
        root: RootAnalysis,
        observable: Observable,
        module: AnalysisModuleInterface,
        lookup_result,
    ) -> None:
        """Replay a cached delta and record cache-hit attribution + metrics.

        Calls ``apply_delta`` to mutate the tree, then appends a
        ``from_cache_hit=True`` copy of the delta to
        ``root._module_executions`` for audit. Always records — the
        ``is_empty`` filter that Phase 1 uses for live captures does NOT
        apply here, because cache consultation is itself information
        worth keeping.

        ``lookup_result`` is the ``CacheLookupResult`` from
        ``get_cached_delta``; ``lookup_result.lookup_ms`` is the wall time the
        caller spent there (DB SELECT + zstd decompress + deserialize + any
        blob fetch). Combined with ``replay_ms`` it gives the total cost of a
        hit — for cheap modules like whois the lookup is the larger half, so
        ``replay_ms`` alone would understate it.

        Bumps ``context.cache_hit_count`` and the lookup latency
        accumulators so the per-(root, module) metrics emitted at root
        completion reflect this hit. Replaces the prior ``"analysis cache
        hit"`` plain log — that data is now aggregated into the per-root
        summary event.

        ``monitor`` and ``track_current_analysis_module`` are skipped on
        purpose: both are bounded by live module wall time, and replay
        completes in milliseconds.
        """
        delta = lookup_result.delta
        replay_start_ns = time.monotonic_ns()
        apply_delta(root, observable, delta, blob_store=get_blob_store())
        replay_ms = (time.monotonic_ns() - replay_start_ns) // 1_000_000

        # a replayed module's output carries the same markers its live run did
        self._record_svs_sightings(root, observable, delta, module.config.name)

        attribution_delta = delta.with_cache_hit_metadata(
            executed_at=datetime.now(UTC),
            execution_time_ms=lookup_result.lookup_ms + replay_ms,
            root_uuid=root.uuid,
            observable_uuid=observable.uuid,
        ).without_analysis_details()
        root.record_module_execution(attribution_delta)

        module_name = module.config.name
        context.cache_hit_count[module_name] = (
            context.cache_hit_count.get(module_name, 0) + 1
        )
        context.record_cache_lookup(module_name, lookup_result)

        # Best-effort hit-time hook: lets a module emit telemetry from the
        # replayed analysis (e.g. phishkit's saved bytes). Must never break
        # replay, so failures are swallowed.
        try:
            module.on_cache_hit(root, observable)
        except Exception:
            logging.warning(
                "on_cache_hit failed module_name=%s observable_uuid=%s",
                module_name, observable.uuid, exc_info=True,
            )

    def _record_svs_sightings(
        self,
        root: RootAnalysis,
        observable: Observable,
        delta,
        module_name: str,
    ) -> None:
        """Saves the SVS test run markers in a module's new analysis details on
        the root (docs/SVS_RUNS.md, *Attribution*). Never breaks analysis."""
        try:
            record_delta_sightings(root, observable, delta, module_name)
        except Exception:
            logging.warning(
                "failed to look for svs markers module_name=%s observable_uuid=%s",
                module_name, observable.uuid, exc_info=True,
            )

    def _maybe_write_cache_delta(
        self,
        context: "EngineExecutionContext",
        root: RootAnalysis,
        observable: Observable,
        analysis_module: AnalysisModuleInterface,
        delta: ModuleExecutionDelta,
        analysis_result: AnalysisExecutionResult,
        prior_deltas: list[ModuleExecutionDelta],
    ) -> None:
        """Phase 2 cache write, best-effort — a failure here must never
        prevent ``root.save()``.

        Gates:

        - module opted in (``cache_ttl``) and the cache globally enabled;
        - ``analysis_result`` is COMPLETED. A delayed-analysis module
          returns INCOMPLETE for every mid-delay cycle; without this gate
          a non-empty intermediate delta whose ``analysis`` dict is None
          (the slot already existed, no delayed→completed transition)
          slips past ``put_cached_delta``'s still-delayed check — which
          inspects the analysis dict — and a partial result gets cached.
        - the analysis has no error (``Analysis.error``): a failure is not an
          answer, and caching it would replay the failure into every root
          analyzing the same observable for the TTL. That includes a
          delayed-analysis deadline expiry, which returns COMPLETED with an
          empty result the module never received.

        ``prior_deltas`` are the earlier delayed-cycle deltas recorded for
        this (module_path, observable); their tree mutations are merged
        into the cached delta so a replay reproduces the pre-delay
        contribution too. Removal refusal is evaluated by
        ``put_cached_delta`` on the *merged* delta — a cycle-1 removal
        refuses the whole write.
        """
        if analysis_module.cache_ttl is None:
            return
        if analysis_result != AnalysisExecutionResult.COMPLETED:
            return
        if not get_config().analysis_cache.enabled:
            return

        # a failed analysis is not an answer: the next root to see this observable runs the module
        # again. Tool-side partial timeouts the module reports without an error stay cacheable
        target_analysis = None
        if analysis_module.generated_analysis_type is not None:
            target_analysis = observable.get_analysis(
                analysis_module.generated_analysis_type, instance=analysis_module.instance
            )
        if isinstance(target_analysis, Analysis) and target_analysis.error is not None:
            logging.info(
                "skipping cache write",
                extra={
                    "module_name": analysis_module.name,
                    "observable_type": observable.type,
                    "skip_reason": "analysis_error",
                },
            )
            return

        try:
            cache_delta = delta
            if prior_deltas:
                cache_delta = merge_module_execution_deltas(prior_deltas, delta)
            # root is required for Phase 4 file-observable deltas — the
            # produced files' bytes are read from this root's file dir into
            # the blob store.
            write_result = put_cached_delta(
                cache_delta, analysis_module, get_blob_store(), root=root,
            )
            if write_result is not None:
                module_name = analysis_module.name
                context.cache_write_count_insert[module_name] = (
                    context.cache_write_count_insert.get(module_name, 0) + 1
                )
                context.cache_write_ms_sum[module_name] = (
                    context.cache_write_ms_sum.get(module_name, 0)
                    + write_result.write_ms
                )
                context.cache_write_ms_max[module_name] = max(
                    context.cache_write_ms_max.get(module_name, 0),
                    write_result.write_ms,
                )
                context.cache_write_bytes_uncompressed_sum[module_name] = (
                    context.cache_write_bytes_uncompressed_sum.get(module_name, 0)
                    + write_result.uncompressed_bytes
                )
                context.cache_write_bytes_compressed_sum[module_name] = (
                    context.cache_write_bytes_compressed_sum.get(module_name, 0)
                    + write_result.compressed_bytes
                )
        except Exception:
            logging.warning(
                "failed to write analysis cache",
                exc_info=True,
                extra={
                    "module_name": analysis_module.config.name,
                    "observable_uuid": observable.uuid,
                },
            )

    def _seed_declared_dependencies(
        self,
        context: EngineExecutionContext,
        work_item: WorkTarget,
        analysis_module: AnalysisModuleInterface,
    ) -> bool:
        """Ensure this module's declared dependencies are satisfied before it runs.

        For each declared dependency module that is not yet satisfied on this
        observable, seed the same dependency edge the WaitForAnalysisException
        handler would create (observable.add_dependency), so the existing
        dependency-resolution loop runs the dependency first and re-queues this
        module. Returns True if any dependency was unmet and this module should be
        deferred to a later pass; False if all declared dependencies are satisfied
        and the module may run now.

        A dependency is treated as satisfied when the
        dependency module does not accept the observable, an existing dependency edge
        is completed/resolved/failed, or the target analysis is already present as a
        completed Analysis or the "no analysis" (False) sentinel. A present-but-not-
        completed (delayed) target analysis is NOT satisfied -- we keep waiting -- and
        neither is a failed one the dependency module will retry, until the edge the
        retry runs through is terminal. wait_for_analysis differs here: it only has the
        analysis type, not the module, so it returns such a failed analysis.
        """
        dependency_modules = self.configuration_manager.get_declared_dependencies(
            analysis_module.config.name
        )
        if not dependency_modules:
            return False

        observable = work_item.observable
        unmet = False
        for dependency_module in dependency_modules:
            # a dependency that would never analyze this observable is vacuously satisfied
            if not dependency_module.accepts(observable):
                continue

            dep = observable.get_dependency(
                MODULE_PATH(
                    dependency_module.generated_analysis_type,
                    instance=dependency_module.instance,
                )
            )
            # an existing edge already driven to a terminal state satisfies the dependency
            if dep and (dep.completed or dep.resolved or dep.failed):
                continue

            existing_analysis = observable.get_analysis(
                dependency_module.generated_analysis_type,
                instance=dependency_module.instance,
            )
            # satisfied if we have a completed Analysis the dependency module will not
            # retry, or the False no-analysis sentinel
            if existing_analysis is not None and not (
                isinstance(existing_analysis, Analysis)
                and (
                    not existing_analysis.completed
                    or self._will_retry(context, observable, dependency_module, existing_analysis)
                )
            ):
                continue

            # unmet -- seed the dependency edge (idempotent; add_dependency dedups)
            observable.add_dependency(
                analysis_module.generated_analysis_type,
                analysis_module.instance,
                observable,
                dependency_module.generated_analysis_type,
                dependency_module.instance,
            )
            unmet = True

        if unmet:
            # if we are re-running the source of a completed dependency but still have
            # another unmet dependency, consume that completed dependency so it is not
            # re-selected
            if work_item.dependency and work_item.dependency.completed:
                work_item.dependency.increment_status()
            return True

        return False

    def _execute_module_analysis(
        self,
        context: EngineExecutionContext,
        root: RootAnalysis,
        work_item: WorkTarget,
        work_stack: WorkStack,
        work_stack_buffer: list[WorkTarget],
        analysis_module: AnalysisModuleInterface,
        start_time: datetime,
        total_analysis_time_seconds: float,
    ):

        assert isinstance(root, RootAnalysis)
        assert root.analysis_mode is not None

        module_start_time = None

        self._check_for_alert_disposition(context, root.analysis_mode, root.uuid)
        if context.cancel_analysis_flag:
            return

        # how long have we been analyzing?
        elapsed_time = (datetime.now() - start_time).total_seconds()
        current_total_time = elapsed_time + total_analysis_time_seconds

        # keep the persisted budget current as we go. whatever the mode's root_save_frequency
        # last wrote is what survives if the worker dies mid-module (the monitor's os._exit,
        # or the manager's SIGKILL), so on a mode that only saves at pass boundaries this
        # rewinds with the rest of the tree. the pass is squared up exactly in the finally
        # of _execute_recursive_analysis -- both writes are absolute values derived from the
        # same per-pass baseline, so they cannot double count
        context.root.state[STATE_TOTAL_ANALYSIS_TIME_SECONDS] = current_total_time

        # get the limits for the current analysis mode
        maximum_analysis_time = self._get_maximum_analysis_time(root.analysis_mode)

        self._check_for_analysis_timeout(
            context=context,
            root=root,
            current_total_time=current_total_time,
            work_item=work_item,
            work_stack=work_stack,
        )

        # if this module does not generate analysis then we skip this part
        if analysis_module.generated_analysis_type is None:
            return

        # does this module accept the work item?
        if not self._check_module_acceptance(context, work_item, analysis_module):
            return

        # ensure declared dependencies are satisfied before running this module;
        # if any are unmet, the dependency edges are seeded and we defer this module
        if self._seed_declared_dependencies(context, work_item, analysis_module):
            return

        try:
            # custom_requirement is the final gate before the module runs. it is
            # evaluated here (rather than in accepts()) so that it runs only after
            # this module's declared dependencies are satisfied -- letting it inspect
            # dependency results and, by raising WaitForAnalysisException (directly or
            # via wait_for_analysis), wait on a cross-observable analysis. a raised
            # WaitForAnalysisException is intentionally not caught here; it propagates
            # to the handler below which seeds the dependency edge.
            try:
                if not analysis_module.custom_requirement(work_item.observable):
                    logging.debug(
                        "%s does not pass custom requirements for %s",
                        work_item.observable, analysis_module,
                    )
                    # skip WITHOUT recording a no-analysis sentinel so this module is
                    # re-considered on a later pass (e.g. once a directive lands). when
                    # this work item is resolving a dependency edge we still resolve it
                    # here (no analysis was produced) exactly as _process_generated_analysis
                    # would -- failing the edge and re-queuing the waiting source so it is
                    # re-analyzed in the normal (not final-analysis) phase.
                    if work_item.dependency:
                        if work_item.dependency.ready:
                            work_item.dependency.set_status_failed("custom requirement not met")
                            work_item.dependency.increment_status()
                            work_stack.appendleft(
                                WorkTarget(
                                    observable=root.get_observable(
                                        work_item.dependency.source_observable_id
                                    ),
                                    analysis_module=self._get_analysis_module_by_generated_analysis(
                                        work_item.dependency.source_analysis_type
                                    ),
                                )
                            )
                        elif work_item.dependency.completed:
                            work_item.dependency.increment_status()
                    return
            except NotImplementedError:
                # module does not override custom_requirement -- no custom gate
                pass

            # have we already tried this and it didn't work?
            if root.is_analysis_failed(analysis_module, work_item.observable):
                logging.debug(
                    f"observable type {work_item.observable.type} value {work_item.observable.value}"
                    f" failed for analysis module {analysis_module} in {root} - skipping"
                )

                # let the exception handler deal with this so it can resolve depedencies
                raise AnalysisFailedException(
                    "analysis module failed in previous execution"
                )

            # a failed analysis the module retries is replaced now that the module is about
            # to run, with everything it added (observables, detection points, details file)
            existing_analysis = work_item.observable.get_analysis(
                analysis_module.generated_analysis_type, instance=analysis_module.instance
            )
            if self._will_retry(context, work_item.observable, analysis_module, existing_analysis):
                context.retried_analysis.add((work_item.observable.uuid, existing_analysis.module_path))
                logging.info(
                    "retrying %s on %s: deleting its failed analysis (%s)",
                    analysis_module, work_item.observable, existing_analysis.error,
                    extra={
                        "root_uuid": root.uuid,
                        "observable_uuid": work_item.observable.uuid,
                        "module_name": analysis_module.config.name,
                    },
                )
                work_item.observable.delete_analysis(existing_analysis)

            # delayed_analysis=True must only be passed to the module that is actually
            # being resumed from its prior delay_analysis() call -- not to every module
            # invoked during a DelayedAnalysisRequest resumption. context.is_delayed_analysis
            # is context-wide and would otherwise route unrelated modules with persisted
            # incomplete analyses (e.g. two-phase modules like ObservableModifierAnalyzer)
            # into continue_analysis(), which they do not implement.
            is_resuming_delayed_module = (
                work_item.analysis_module is not None
                and isinstance(existing_analysis, Analysis)
                and context.is_resumed(existing_analysis)
            )

            # Phase 3: cache-hit short-circuit. Skipped when resuming a
            # delayed module: the observable then already holds this module's
            # in-flight analysis (accepts() passed because it is not yet
            # completed), so replay would collide with that slot -- marking it
            # complete without its own result and abandoning the work the
            # module has in flight. Outside a resume, accepts() returning True
            # means the observable has no analysis at this module_path (a failed
            # one being retried was deleted just above), so replay does not
            # conflict. The inner try/except deliberately does
            # NOT re-raise — replay failure must fall through to the live path
            # so the outer except Exception below doesn't treat it as a module
            # failure (which would write a crash report spuriously).
            if (
                not is_resuming_delayed_module
                and analysis_module.cache_ttl is not None
                and get_config().analysis_cache.enabled
            ):
                try:
                    lookup_result = get_cached_delta(
                        work_item.observable, analysis_module, get_blob_store()
                    )
                    if lookup_result.delta is not None:
                        self._apply_cached_delta(
                            context, root, work_item.observable, analysis_module,
                            lookup_result,
                        )
                        self._process_generated_analysis(
                            context, AnalysisExecutionResult.COMPLETED, root, work_item,
                            work_stack, work_stack_buffer, analysis_module,
                        )
                        self._save_root(context, root)
                        return
                    elif lookup_result.miss_reason is not None:
                        # Real cache miss (DB lookup happened, no usable row).
                        # Falls through to live execution below; bump the
                        # per-(root, module) miss counter for end-of-root metrics.
                        # Lookup latency is accumulated on misses too — a miss's
                        # lookup time is pure overhead on top of the live run,
                        # and it's exactly what the lookup-cost-vs-live-cost
                        # payoff comparison needs. cache_lookup_ms_* therefore
                        # covers ALL lookups (hits + misses), not hits only.
                        module_name = analysis_module.name
                        context.cache_miss_count[module_name] = (
                            context.cache_miss_count.get(module_name, 0) + 1
                        )
                        context.record_cache_lookup(module_name, lookup_result)
                except Exception:
                    logging.warning(
                        "cache replay failed — falling through to live run",
                        exc_info=True,
                        extra={
                            "module_name": analysis_module.config.name,
                            "observable_uuid": work_item.observable.uuid,
                            "observable_type": work_item.observable.type,
                        },
                    )
                    # Intentional: do not return, do not re-raise.

            logging.debug(
                "analyzing {} with {} (final analysis={}) (delayed analysis={})".format(
                    work_item.observable, analysis_module, context.final_analysis_mode, is_resuming_delayed_module
                )
            )

            # the module answers for the analysis this work item resumes now (AnalysisModule.analyze)
            if existing_analysis is not None and existing_analysis is context.resuming_analysis:
                context.resuming_request = None

            # track the analysis module that is currently analyzing this work item
            self.tracking_message_manager.track_current_analysis_module(analysis_module, work_item.observable)

            # tell the module how long it has (AnalysisModule.time_left()). set before the monitor
            # starts its clock so the module's deadline is never later than the kill
            analysis_module.set_analysis_deadline(
                self._get_analysis_deadline(
                    analysis_module,
                    root.analysis_mode,
                    total_analysis_time_seconds + (datetime.now() - start_time).total_seconds(),
                )
            )

            # start a monitor thread that will kill the process if the analysis module takes too long
            monitor = AnalysisModuleMonitor(
                root, analysis_module, work_item, maximum_analysis_time
            )
            monitor.start()

            # and a pre-kill thread dump, for the hang the monitor cannot see: a module holding
            # the GIL starves the monitor thread, but this timer runs in C and fires anyway. the
            # replacement worker attaches the dump to the killed report (see saq/crash_report.py)
            arm_hang_stack_dump(analysis_module.maximum_analysis_time)

            # we default to completed if the analysis module does not return a valid result
            analysis_result: AnalysisExecutionResult = AnalysisExecutionResult.COMPLETED

            try:
                module_start_time = datetime.now()

                # snapshot before module execution for delta tracking
                snapshot_before = None
                try:
                    wide_diff = getattr(analysis_module.config, 'wide_diff', False)
                    if wide_diff:
                        snapshot_before = ModuleExecutionSnapshot.wide(root, work_item.observable, analysis_module)
                    else:
                        snapshot_before = ModuleExecutionSnapshot.narrow(root, work_item.observable, analysis_module)
                except Exception:
                    logging.warning(
                        "failed to capture pre-execution snapshot",
                        exc_info=True,
                        extra={
                            "module_name": analysis_module.config.name,
                            "observable_uuid": work_item.observable.uuid,
                        },
                    )
                delta_start_ns = time.monotonic_ns()

                # if the analysis module has specified a semaphore name in the configuration
                # then we need to acquire the semaphore before analyzing
                if analysis_module.semaphore_name is not None:
                    with NetworkSemaphore(analysis_module.semaphore_name):
                        analysis_result = analysis_module.analyze(
                            work_item.observable, context.final_analysis_mode, is_resuming_delayed_module
                        )
                else:
                    analysis_result = analysis_module.analyze(
                        work_item.observable, context.final_analysis_mode, is_resuming_delayed_module
                    )

                # snapshot after and compute delta — wrapped in try/except so
                # delta recording failures never prevent root.save()
                if snapshot_before is not None:
                    try:
                        if wide_diff:
                            snapshot_after = ModuleExecutionSnapshot.wide(root, work_item.observable, analysis_module)
                        else:
                            snapshot_after = ModuleExecutionSnapshot.narrow(root, work_item.observable, analysis_module)
                        delta = ModuleExecutionSnapshot.diff(snapshot_before, snapshot_after, analysis_module, work_item.observable)
                        delta.execution_time_ms = (time.monotonic_ns() - delta_start_ns) // 1_000_000

                        # Compute the cache key before recording: the recorded
                        # entry is a details-stripped *copy* of this delta, so
                        # anything assigned to the original afterwards would be
                        # missing from root.json. Key-generation failure
                        # (extended_version probing can stat files) must not
                        # block recording.
                        if (
                            analysis_module.cache_ttl is not None
                            and get_config().analysis_cache.enabled
                        ):
                            try:
                                delta.cache_key = generate_cache_key(work_item.observable, analysis_module)
                            except Exception:
                                logging.warning(
                                    "failed to generate cache key",
                                    exc_info=True,
                                    extra={
                                        "module_name": analysis_module.config.name,
                                        "observable_uuid": work_item.observable.uuid,
                                    },
                                )

                        # Prior delayed-cycle deltas for this (module_path,
                        # observable): their tree mutations are missing from
                        # this final cycle's diff but must be part of the
                        # cached delta (merged in _maybe_write_cache_delta).
                        # Collected BEFORE recording so the just-recorded
                        # copy of this delta can't match the filter. The
                        # analysis-is-None-or-delayed condition excludes a
                        # previous *completed* run's delta surviving analyst
                        # re-analysis (root._reset() keeps _module_executions).
                        prior_deltas = []
                        if is_resuming_delayed_module:
                            prior_deltas = [
                                d for d in root.module_executions
                                if d.module_path == delta.module_path
                                and d.observable_uuid == delta.observable_uuid
                                and not d.from_cache_hit
                                and (d.analysis is None or d.analysis.get("delayed"))
                            ]

                        # SVS markers in the module's output: its details
                        # are dropped from the record below and stored
                        # outside the tree, so this is where they are seen
                        self._record_svs_sightings(
                            root, work_item.observable, delta, analysis_module.config.name,
                        )

                        if not delta.is_empty:
                            # The attribution log doesn't need the bulk
                            # analysis.details payload — the analysis tree
                            # persists details once already. The cache write
                            # below uses the original delta, which keeps them.
                            root.record_module_execution(delta.without_analysis_details())

                        if delta.has_removals:
                            logging.info(
                                "module produced removals in delta",
                                extra={
                                    "module_name": analysis_module.config.name,
                                    "observable_uuid": work_item.observable.uuid,
                                    "observable_type": work_item.observable.type,
                                },
                            )

                        self._maybe_write_cache_delta(
                            context, root, work_item.observable, analysis_module,
                            delta, analysis_result, prior_deltas,
                        )
                    except Exception:
                        logging.warning(
                            "failed to record module execution delta",
                            exc_info=True,
                            extra={
                                "module_name": analysis_module.config.name,
                                "observable_uuid": work_item.observable.uuid,
                            },
                        )

                logging.debug(
                    f"analysis module {analysis_module} returned {analysis_result} for {work_item}"
                )
                self._save_root(context, root)

            finally:
                # make sure we stop the monitor thread
                monitor.stop()
                cancel_hang_stack_dump()
                analysis_module.set_analysis_deadline(None)

                # clear the tracking message for the analysis module
                self.tracking_message_manager.clear_module_tracking()

            # did the module cancel the analysis? is_canceled_analysis() also reports a cancel from
            # the engine, which is already on the context
            if analysis_module.is_canceled_analysis() and not context.cancel_analysis_flag:
                logging.info(
                    f"analysis module {analysis_module} cancelled analysis for {root} when analyzing {work_item}"
                )
                context.cancel_analysis()

            self._process_generated_analysis(
                context,
                analysis_result,
                root,
                work_item,
                work_stack,
                work_stack_buffer,
                analysis_module,
            )

        except WaitForAnalysisException as wait_exception:
            # first off, if we completed the source analysis of a dependency then we are done with that
            if work_item.dependency and work_item.dependency.completed:
                work_item.dependency.increment_status()

            # this analysis depends on the analysis of this other thing first
            logging.debug(
                "analysis of {} by {} depends on obs {} analyzed by {}".format(
                    work_item,
                    analysis_module,
                    wait_exception.observable,
                    wait_exception.analysis,
                )
            )

            # make sure the requested analysis module is available
            if not self._get_analysis_module_by_generated_analysis(
                wait_exception.analysis, instance=wait_exception.instance
            ):
                raise RuntimeError(
                    "{} requested to wait for disabled (or missing) module {}".format(
                        analysis_module, wait_exception.analysis
                    )
                )

            # create the dependency between the two analysis modules
            work_item.observable.add_dependency(
                analysis_module.generated_analysis_type,
                analysis_module.instance,
                wait_exception.observable,
                wait_exception.analysis,
                wait_exception.instance,
            )

        except ExcessiveFileDataSizeError:
            raise

        except AnalysisFailedException as e:
            # Expected when work is retried after a previous execution was killed - skip
            # error report since this is not an unexpected failure
            logging.warning(
                "skipping observable that failed in previous execution: module %s on %s for %s: %s",
                analysis_module, work_item, root, e,
            )
            if work_item.dependency:
                work_item.dependency.set_status_failed("error: {}".format(e))
                work_item.dependency.increment_status()

        except Exception as e:
            # this is techinically an error but it is going to happen so we log it as a warning.
            # exc_info puts the traceback on this line so it is in saq.log, not only in the
            # crash report. at WARNING it writes no error report: the crash report below is
            # the richer record of the same failure
            logging.warning(
                "analysis module {} failed on {} for {} reason {}".format(
                    analysis_module, work_item, root, e
                ),
                exc_info=True,
            )

            # the analyst-facing record: one directory, named by a crash id that is logged,
            # carrying the traceback, the tree and the file the module died on. see
            # docs/CRASH_REPORTS.md
            crash_id = record_module_crash(
                crash_type=CRASH_TYPE_EXCEPTION,
                module_path=MODULE_PATH(analysis_module),
                module_name=analysis_module.name,
                root=root,
                observable=work_item.observable,
                exception=e,
                maximum_analysis_time=analysis_module.maximum_analysis_time,
            )

            # and the analyst-facing mark on the analysis itself, so the alert shows the module
            # failed instead of the analysis silently missing. the crash id leads to the report
            self._record_module_exception(root, work_item.observable, analysis_module, e, crash_id)

            if work_item.dependency:
                work_item.dependency.set_status_failed("error: {}".format(e))
                work_item.dependency.increment_status()

        if module_start_time:
            module_end_time = datetime.now()

            # keep track of some module execution time metrics
            if analysis_module.name not in context.total_analysis_time:
                context.total_analysis_time[analysis_module.name] = 0

            context.total_analysis_time[analysis_module.name] += (
                module_end_time - module_start_time
            ).total_seconds()
            # Count every invocation including delayed-analysis retries
            # (each retry is a real call with real wall time).
            context.total_exec_count[analysis_module.name] = (
                context.total_exec_count.get(analysis_module.name, 0) + 1
            )

        # when analyze() executes it populates the work_stack_buffer with things that need to be analyzed
        self._drain_work_stack_buffer(
            context, root, work_stack, work_stack_buffer
        )

    def _record_module_exception(
        self,
        root: RootAnalysis,
        observable: Optional[Observable],
        analysis_module: AnalysisModuleInterface,
        exception: Exception,
        crash_id: Optional[str],
    ) -> None:
        """Records that a module raised, where the analyst sees it: on its analysis of the observable,
        or, if it raised before creating one, in the root's analysis failures. Either way the module
        does not run on that observable again in this root. Never raises: it runs on the crash path."""
        if observable is None or analysis_module.generated_analysis_type is None:
            return

        try:
            module_path = MODULE_PATH(analysis_module)
            analysis = observable.get_analysis(module_path)
            # a module that recorded why it failed before it raised knows better than the exception
            if isinstance(analysis, Analysis) and analysis.error is not None:
                message = analysis.error
            else:
                message = f"{type(exception).__name__}: {exception}"

            if crash_id:
                message = f"{message} (crash_id {crash_id})"

            if not mark_analysis_failed(observable, module_path, message):
                root.set_analysis_failed(module_path, observable.type, observable.value, error_message=message)
        except Exception:
            logging.exception(
                "unable to mark analysis failed",
                extra={
                    "module_name": analysis_module.name,
                    "root_uuid": root.uuid,
                    "observable_uuid": observable.uuid,
                    "crash_id": crash_id,
                },
            )

    def _drain_work_stack_buffer(
        self,
        context: EngineExecutionContext,
        root: RootAnalysis,
        work_stack: WorkStack,
        work_stack_buffer: list,
    ):
        """Moves everything the last module call changed out of the buffer.

        The buffer is deliberately mixed. Event listeners push both Analysis and
        Observable objects into it: the Analysis entries are there so their
        details can be flushed to disk, the Observable entries so they can be
        analyzed again. Only observables go on the work stack.

        A non-empty buffer of any kind means the tree changed, so final analysis
        mode reopens even if nothing was queued.
        """
        if not work_stack_buffer:
            return

        # an Analysis in the buffer is not something to analyze -- it is something to flush
        flushed = set()
        for item in work_stack_buffer:
            if isinstance(item, Analysis):
                if item in flushed:
                    continue

                logging.debug("flushing {}".format(item))
                root.analysis_tree_manager.flush_analysis_details(item)
                flushed.add(item)

        for buffer_item in work_stack_buffer:
            if isinstance(buffer_item, Analysis):
                continue

            work_stack.append(buffer_item)

        work_stack_buffer.clear()

        # if we were in final analysis mode and we added something to the work stack
        # then we exit final analysis mode so that everything can get a chance to execute again
        context.final_analysis_mode = False

    def _execute_recursive_analysis(self, context: EngineExecutionContext):
        """Implements the recursive analysis logic of ACE."""

        self._execute_pre_analysis(context)
        self._initialize_work_stack(context)

        assert isinstance(context.root, RootAnalysis)
        assert isinstance(context.work_stack, WorkStack)

        # we use this when we're dealing with delayed analysis
        context.first_pass = True

        # we use this when we're executing in final analysis mode
        context.final_analysis_mode = False

        # when we started analyzing (this time)
        start_time = datetime.now()
        total_analysis_time_seconds = context.root.state[STATE_TOTAL_ANALYSIS_TIME_SECONDS]

        # the last time we logged a warning about analysis taking too long
        context.last_analyze_time_warning = None

        # MAIN LOOP
        # keep going until there is nothing to analyze
        logging.info(
            f"starting analysis on {context.root} with a workload of {len(context.work_stack)}"
        )
        try:
            while not context.cancel_analysis_flag:
                # the current WorkTarget
                work_item = None

                self._release_unanswered_resume(context)

                # are we done?
                if (
                    len(context.work_stack) == 0
                    and len(context.root.active_dependencies) == 0
                ):
                    # are we in final analysis mode?
                    if context.final_analysis_mode:
                        # then we are truly done
                        break

                    # should we enter into final analysis mode?
                    # we only do this if A) all analysis is complete and B) there is no outstanding delayed analysis
                    if not context.root.delayed:
                        logging.info("entering final analysis for {}".format(context.root))
                        context.final_analysis_mode = True
                        # place everything back on the stack
                        for observable in context.root.all_observables:
                            context.work_stack.append(observable)

                        continue

                    # the pass is about to end: what is due by now need not wait for one of its own
                    elif self._resume_due_analysis(
                        context, start_time, total_analysis_time_seconds, stack_empty=True
                    ):
                        continue

                    else:
                        logging.info(
                            "not entering final analysis mode for {} (delayed analysis waiting)".format(
                                context.root
                            )
                        )
                        break

                # get the next thing to analyze
                # if we have delayed analysis then that is the thing to analyze at this moment
                work_item = self._get_delayed_analysis_work_item(context)

                # otherwise check to see if we have any dependencies waiting
                if not work_item:
                    work_item = self._get_completed_dependency_work_item(context)

                # otherwise just get the next item off the stack
                if not work_item:
                    work_item = self._get_next_work_item(context)

                # otherwise we're done
                if not work_item:
                    logging.debug("no work item available")
                    continue

                # if there's no observable to analyze then we're done with this work item
                if not work_item.observable:
                    logging.debug(f"work item {work_item} has no observable")
                    continue

                # check for observable exclusions
                if (
                    self._process_observable_exclusions(work_item)
                    == ObservableExclusionResult.EXCLUDED
                ):
                    continue

                # select the analysis modules we want to use
                analysis_modules = self.get_analysis_modules_for_work_item(
                    work_item, context.root.analysis_mode
                )

                logging.debug(f"analyzing {work_item} with {len(analysis_modules)} modules")

                # analyze this thing with the analysis modules we've selected sorted by priority
                for analysis_module in sorted(analysis_modules, key=attrgetter("priority")):
                    if context.cancel_analysis_flag:
                        logging.info(f"analysis cancelled for {context.root}")
                        break

                    self._execute_module_analysis(
                        context,
                        context.root,
                        work_item,
                        context.work_stack,
                        context.work_stack_buffer,
                        analysis_module,
                        start_time,
                        total_analysis_time_seconds,
                    )
                    self._resume_due_analysis(context, start_time, total_analysis_time_seconds)
        finally:
            # square up the budget for this pass. the finally is load bearing: an
            # AnalysisTimeoutError and a cancelled analysis both leave the loop this way,
            # and the orchestrator saves the root on both paths
            context.root.state[STATE_TOTAL_ANALYSIS_TIME_SECONDS] = (
                total_analysis_time_seconds + (datetime.now() - start_time).total_seconds()
            )
