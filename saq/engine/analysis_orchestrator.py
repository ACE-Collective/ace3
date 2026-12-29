import logging
import os
import shutil
import time

from saq.alert_routing import RouteStage, route_alert
from saq.auth import ApiAuthResult
from saq.analysis.root import RootAnalysis
from saq.configuration.config import (
    get_config,
    get_engine_config,
)
from saq.constants import (
    ANALYSIS_MODE_CORRELATION,
    ANALYSIS_MODE_DISPOSITIONED,
    DISPOSITION_OPEN,
    STATE_ANALYST_REQUESTED_ANALYSIS,
)
from saq.database.model import Alert
from saq.database.pool import get_db, get_db_connection
from saq.database.retry import execute_with_retry
from saq.database.util.alert import ALERT, move_alert_to_queue
from saq.engine.configuration_manager import ConfigurationManager
from saq.engine.delayed_analysis import DelayedAnalysisRequest
from saq.engine.errors import AnalysisTimeoutError
from saq.engine.execution_context import EngineExecutionContext
from saq.engine.executor import AnalysisExecutor
from saq.environment import get_global_runtime_settings
from saq.util import storage_dir_from_uuid


class AnalysisOrchestrator:
    """
    Orchestrates the complete analysis lifecycle for work items.
    
    This class is responsible for:
    - Processing work items and managing their lifecycle
    - Checking alert disposition and handling correlation mode
    - Detecting when analysis completes and managing mode transitions
    - Creating alerts when detections are found
    - Managing storage directory relocation for alerts
    - Cleaning up completed analysis
    - Syncing alerts to the database
    """

    def __init__(
        self,
        configuration_manager: ConfigurationManager,
        analysis_executor: AnalysisExecutor,
        workload_manager,
        lock_manager
    ):
        """
        Initialize the AnalysisOrchestrator.

        Args:
            analysis_executor: The AnalysisExecutor to use for core analysis
            workload_manager: Manager for workload operations
            lock_manager: Manager for lock operations
            non_detectable_modes: List of analysis modes that don't generate alerts
        """
        self.configuration_manager = configuration_manager
        self.config = configuration_manager.config
        self.analysis_executor = analysis_executor
        self.workload_manager = workload_manager
        self.lock_manager = lock_manager

    def orchestrate_analysis(self, execution_context: EngineExecutionContext) -> bool:
        """
        Orchestrate the complete analysis lifecycle for a work item.
        
        Args:
            execution_context: The execution context containing analysis state
            
        Returns:
            True if analysis was successful, False if there was an error
        """
        # tracks whether the work item was actually loaded and set up for analysis
        work_item_processed = False

        try:
            # process the work item and set up the root analysis
            if not self._process_work_item(execution_context):
                return False

            if execution_context.root is None:
                logging.warning(f"unable to process work item {execution_context.work_item} (root was None)")
                return False

            work_item_processed = True

            logging.debug(f"analyzing {execution_context.root} in analysis_mode {execution_context.root.analysis_mode}")

            # Check for alert disposition before analysis
            if self._check_disposition(execution_context):
                return True

            # Perform the actual analysis
            self._execute_analysis(execution_context)

            return True

        except AnalysisTimeoutError as e:
            logging.warning(f"analysis timeout for {execution_context.work_item}: {e}")
            return False
        except Exception as e:
            logging.exception(f"error orchestrating analysis for {execution_context.work_item}: {e}")
            return False
        finally:
            if work_item_processed:
                try:
                    self._handle_post_analysis_logic(execution_context)
                except Exception as e:
                    logging.exception(f"error handling post-analysis logic for {execution_context.work_item}: {e}")

    def _process_work_item(self, execution_context: EngineExecutionContext) -> bool:
        """Process the work item and set up the root analysis."""
        work_item = execution_context.work_item

        # FUTURE: here is where we would likely request the root analysis to
        # sync to the local system

        # both RootAnalysis and DelayedAnalysisRequest define storage_dir
        if not work_item.storage_dir or not os.path.isdir(work_item.storage_dir):
            logging.warning(
                f"storage directory {work_item.storage_dir} missing - already processed?"
            )
            return False

        if isinstance(work_item, DelayedAnalysisRequest):
            if not work_item.load(self.configuration_manager):
                logging.error(f"unable to load delayed analysis request {work_item}")
                return False

        elif isinstance(work_item, RootAnalysis):
            # the analysis mode set in the workload may not match what is currently saved with this analysis
            # for example, when an analyst sets the disposition of the alert, it gets added back into the
            # workload in DISPOSITIONED mode even though the analysis_mode saved with the alert is CORRELATION
            current_analysis_mode = execution_context.root.analysis_mode
            execution_context.root.load()
            # a work item transferred from another node carries its workload mode too (transfer_work_target),
            # so None only means the caller queued the root without one
            if (
                current_analysis_mode is not None
                and execution_context.root.analysis_mode != current_analysis_mode
            ):
                logging.debug(
                    f"changing analysis mode for {execution_context.root} from {execution_context.root.analysis_mode} "
                    f"to workload value of {current_analysis_mode}"
                )
                execution_context.root.override_analysis_mode(current_analysis_mode)

        logging.info(
            f"processing {execution_context.root.description} mode {execution_context.root.analysis_mode} ({execution_context.root.uuid})"
        )

        return True

    def _check_disposition(self, execution_context: EngineExecutionContext) -> bool:
        """
        Check if analysis should be skipped due to alert disposition.
        
        Returns:
            True if analysis should be skipped, False otherwise
        """
        # if we're not in alert mode then it doesn't matter
        if execution_context.root.analysis_mode != ANALYSIS_MODE_CORRELATION:
            return False

        # an analyst explicitly requested analysis from the GUI (sandbox upload, crawl, render, etc)
        # honor it even though the alert is dispositioned, otherwise the action silently does nothing
        # this is consume-once: clear the flag so the next disposition-triggered pass behaves normally
        if execution_context.root.state.pop(STATE_ANALYST_REQUESTED_ANALYSIS, False):
            logging.info(
                f"continuing analysis on dispositioned alert {execution_context.root} "
                "due to analyst-requested analysis"
            )
            return False

        try:
            # XXX why is this needed?
            get_db().close()

            # Get the two different stop analysis setting values
            stop_analysis_on_any_alert_disposition = get_engine_config().stop_analysis_on_any_alert_disposition
            stop_analysis_on_dispositions = get_engine_config().stop_analysis_on_dispositions

            # Check to see if we need to stop analysis based on the settings
            row = (
                get_db()
                .query(Alert.disposition, Alert.queue)
                .filter(Alert.uuid == execution_context.root.uuid)
                .first()
            )
            disposition = row.disposition if row is not None else None

            # the alerts row owns the queue once the alert exists (a router or an analyst can move
            # it); copy it into the tree before analysis, so modules that check the queue see it
            if row is not None and row.queue and row.queue != execution_context.root.queue:
                logging.info(
                    f"alert {execution_context.root} moved from queue {execution_context.root.queue} to {row.queue}",
                    extra={"alert_uuid": execution_context.root.uuid, "queue": row.queue})
                execution_context.root.queue = row.queue
            
            if (
                disposition is not None
                and stop_analysis_on_any_alert_disposition
                and disposition != DISPOSITION_OPEN
            ):
                logging.info(
                    f"skipping analysis on dispositioned alert {execution_context.root} disposition {disposition}"
                )
                execution_context.analysis_skipped = True
                return True
            elif disposition in stop_analysis_on_dispositions:
                logging.info(
                    f"skipping analysis on {disposition} dispositioned alert {execution_context.root}"
                )
                execution_context.analysis_skipped = True
                return True
            elif disposition:
                logging.debug(
                    f"alert {execution_context.root} dispositioned as {disposition} but continuing analysis"
                )

        except Exception as e:
            logging.exception(f"unable to check for disposition of {execution_context.work_item}: {e}")

        return False

    def _execute_analysis(self, execution_context: EngineExecutionContext):
        """Execute the actual analysis using the AnalysisExecutor."""
        start_time = time.time()

        try:
            # use the AnalysisExecutor to perform the core analysis. it runs against
            # the context we already have rather than building one of its own, so a
            # cancellation that arrived before now is still visible to it
            self.analysis_executor.execute(execution_context)

            elapsed_time = time.time() - start_time

            logging.info(f"completed analysis {execution_context.work_item} in {elapsed_time:.2f} seconds")

            # save all the changes we've made
            execution_context.root.save()

            # record the execution statistics (a no-op unless metrics_logging is enabled). a
            # cancelled analysis (shutdown, lost lock, a disposition stop) returns normally, but
            # its tree is unfinished
            execution_context.record_execution_statistics(
                elapsed_time,
                get_global_runtime_settings().module_stats_dir,
                outcome="cancelled" if execution_context.cancel_analysis_flag else "completed",
            )

        except Exception as e:
            elapsed_time = time.time() - start_time

            # log timeouts as warnings if configured
            if isinstance(e, AnalysisTimeoutError):
                logging.warning(f"analysis failed on {execution_context.root}: {e}")
            #else:
                #logging.error(f"analysis failed on {execution_context.root}: {e}")

            # the delayed requests are cleared below, so no module is called again for them. before
            # the save, so that what a module records about it is kept
            self.analysis_executor.notify_delayed_analysis_abandoned(execution_context)

            try:
                # just try to save what we've got thus far
                execution_context.root.save()
            except Exception as save_error:
                logging.error(f"unable to save failed analysis {execution_context.root}: {save_error}")

            # the roots that time out are the biggest ones, so they must not be missing from the
            # metrics. record_execution_statistics never raises, so the re-raise below still runs
            execution_context.record_execution_statistics(
                elapsed_time,
                get_global_runtime_settings().module_stats_dir,
                outcome="timed_out" if isinstance(e, AnalysisTimeoutError) else "failed",
            )

            # analysis was aborted: the outstanding delayed-analysis requests are being
            # abandoned below, so the in-memory root.delayed flag is now stale and there
            # will be no follow-up pass to rebuild the observable index. Mark the context
            # so the final sync forces a build_index (see _sync_alert_to_database).
            execution_context.analysis_aborted = True

            # clear any outstanding delayed analysis requests
            try:
                self.workload_manager.clear_delayed_analysis_requests(execution_context.root)
            except Exception as clear_error:
                logging.error(f"unable to clear delayed analysis requests for {execution_context.root}: {clear_error}")

            # Re-raise the exception for the caller to handle
            raise

    def _handle_post_analysis_logic(self, execution_context: EngineExecutionContext):
        """Handle post-analysis logic including detection handling, mode changes, and cleanup."""

        # "is anything else still working on this root?" gates detection handling, cleanup and
        # search indexing alike, and we hold the lock for the duration of this pass, so it
        # is evaluated once. 
        # letting cleanup delete a root whose detections were skipped
        # because the first answer said something else was still working on it.
        has_outstanding_work = self._query_outstanding_work(execution_context)

        # handle detection points
        self._handle_detections_if_no_outstanding_work(execution_context, has_outstanding_work)

        # handle analysis mode changes: a mode change re-queues the root under the new mode,
        # which is itself outstanding work
        if self._handle_analysis_mode_changes(execution_context):
            has_outstanding_work = True

        # handle cleanup if analysis mode supports it
        self._handle_cleanup(execution_context, has_outstanding_work)

        # request search indexing when analysis is fully complete (the worker submits the task
        # after the lock is released)
        self._request_search_index_if_complete(execution_context, has_outstanding_work)

    def _query_outstanding_work(self, execution_context: EngineExecutionContext) -> bool:
        """Evaluate _check_for_outstanding_work once for the entire post-analysis pass.

        Returns:
            True if there is outstanding work, or if the check could not be made at all --
            without an answer we neither process detections, nor delete the storage
            directory, nor request search indexing of the alert.
        """

        try:
            with get_db_connection() as db:
                cursor = db.cursor()

                if self.lock_manager.lock_uuid is None:
                    logging.warning(f"missing lock_uuid when processing {execution_context.work_item}")

                return self._check_for_outstanding_work(cursor, execution_context)

        except Exception as e:
            logging.exception(f"trouble checking finished status of {execution_context.root}: {e}")
            return True

    def _handle_detections_if_no_outstanding_work(
        self, execution_context: EngineExecutionContext, has_outstanding_work: bool
    ):
        """Handle detection points if no work remains."""

        if not has_outstanding_work:
            self._handle_detection_points(execution_context)

    def _check_for_outstanding_work(self, cursor, execution_context: EngineExecutionContext) -> bool:
        """
        Check if there is any outstanding work for this analysis.
        
        Returns:
            True if there is outstanding work, False otherwise
        """
        # a root work item's own workload row is still there. a delayed analysis request has none, so for it
        # any row is other work, in its own mode too: a first pass whose worker died is run again
        # after the delays it left behind that are due
        own_row = " AND analysis_mode != %s"
        own_row_params = (execution_context.root.original_analysis_mode,)
        if isinstance(execution_context.work_item, DelayedAnalysisRequest):
            own_row, own_row_params = "", ()

        # first check workload and locks
        cursor.execute(
            f"""SELECT uuid FROM workload WHERE uuid = %s{own_row}
                     UNION SELECT uuid FROM locks WHERE uuid = %s AND lock_uuid != %s
                     LIMIT 1
                     """,
            (
                execution_context.root.uuid,
                *own_row_params,
                execution_context.root.uuid,
                self.lock_manager.lock_uuid,
            ),
        )

        row = cursor.fetchone()
        if row is not None:
            return True

        # check delayed analysis requests
        query = "SELECT uuid FROM delayed_analysis WHERE uuid = %s"
        params = [execution_context.root.uuid]
        
        if isinstance(execution_context.work_item, DelayedAnalysisRequest):
            query += " AND id != %s"
            params.append(execution_context.work_item.database_id)

        cursor.execute(query, tuple(params))
        row = cursor.fetchone()
        
        return row is not None

    def _handle_detection_points(self, execution_context: EngineExecutionContext):
        """Handle detection points when no outstanding work remains."""
        
        # is this work item in a non-detectable analysis mode?
        if execution_context.root.analysis_mode in self.config.non_detectable_modes:
            return

        if (execution_context.root.has_detections() or get_global_runtime_settings().forced_alerts) and self.config.alerting_enabled:
            reason = f"{len(execution_context.root.all_detection_points)} detection points" if execution_context.root.has_detections() else "forced alerts enabled"
            logging.info(
                f"{execution_context.root} has {reason} - changing mode to {ANALYSIS_MODE_CORRELATION}"
            )
            # the alert's queue is decided when ALERT() creates it (RouteStage.PRE_INSERT): the
            # detection queue router there sees the full set of pre-alert detections
            execution_context.root.analysis_mode = ANALYSIS_MODE_CORRELATION

    def _handle_analysis_mode_changes(self, execution_context: EngineExecutionContext) -> bool:
        """Handle analysis mode changes and their consequences.

        Returns:
            True if the analysis mode changed, in which case the root was re-scheduled under
            the new mode (and so has outstanding work). This is returned even if the
            scheduling failed: a root we could not re-queue must not be cleaned up either.
        """
        
        # did the analysis mode change?
        if execution_context.root.analysis_mode != execution_context.root.original_analysis_mode:
            logging.info(
                f"analysis mode for {execution_context.root} changed from {execution_context.root.original_analysis_mode} to {execution_context.root.analysis_mode}"
            )

            # did this analysis become an alert?
            if execution_context.root.analysis_mode == ANALYSIS_MODE_CORRELATION:
                self._convert_to_alert(execution_context)
            
            # Schedule the analysis for the new mode
            try:
                logging.info(f"scheduling analysis of {execution_context.root} for {execution_context.root.analysis_mode}")
                execution_context.root.schedule()
            except Exception as e:
                logging.exception(f"unable to add {execution_context.root} to workload: {e}")

            return True

        elif execution_context.root.analysis_mode == ANALYSIS_MODE_CORRELATION:
            # if we are analyzing an alert, sync it to the database
            self._sync_alert_to_database(execution_context)

        return False

    def _convert_to_alert(self, execution_context: EngineExecutionContext):
        """Convert the analysis to an alert."""
        
        # save the change to the analysis mode
        execution_context.root.save()

        # is the current storage directory in a different directory than the alerts?
        target_dir = storage_dir_from_uuid(execution_context.root.uuid)
        if execution_context.root.storage_dir != target_dir:
            self._relocate_storage_directory(target_dir, execution_context)

        # Create the alert
        try:
            ALERT(execution_context.root)
        except Exception as e:
            logging.exception(f"unable to create alert for {execution_context.root}: {e}")

    def _relocate_storage_directory(self, target_dir: str, execution_context: EngineExecutionContext):
        """Relocate the storage directory for alerts."""
        
        if os.path.exists(target_dir):
            logging.error(f"target directory {target_dir} already exists")
        else:
            logging.info(f"moving {execution_context.root.storage_dir} to {target_dir}")
            try:
                execution_context.root.move(target_dir)
            except Exception as e:
                logging.exception(f"unable to move {execution_context.root.storage_dir} to {target_dir}: {e}")

        # Update database entries to point to the new storage_dir
        try:
            with get_db_connection() as db:
                cursor = db.cursor()
                sql = []
                params = []
                sql.append("UPDATE workload SET storage_dir = %s WHERE uuid = %s")
                params.append((execution_context.root.storage_dir, execution_context.root.uuid))
                sql.append("UPDATE delayed_analysis SET storage_dir = %s WHERE uuid = %s")
                params.append((execution_context.root.storage_dir, execution_context.root.uuid))
                execute_with_retry(db, cursor, sql, params, commit=True)
        except Exception as e:
            logging.exception(
                f"unable to update workload/delayed_analysis tables with new storage_dir for {execution_context.root}: {e}"
            )

    def _sync_alert_to_database(self, execution_context: EngineExecutionContext):
        """Sync the alert to the database."""

        # _check_disposition bailed before any module ran, so the tree is byte-for-byte
        # what is already on disk and in the index. Syncing would re-serialize the entire
        # RootAnalysis and re-read the index for nothing.
        if execution_context.analysis_skipped and not execution_context.analysis_aborted:
            logging.debug(f"skipping alert sync for {execution_context.root} (no analysis ran)")
            return

        session = None
        try:
            session = get_db()
            alert = session.query(Alert).filter(Alert.uuid == execution_context.root.uuid).first()
            if alert:
                # hand the alert the tree we just analyzed rather than making sync() read a
                # second copy of it off disk and serialize that back out. only safe when both
                # point at the same storage directory -- otherwise fall back to loading.
                if alert.storage_dir == execution_context.root.storage_dir:
                    alert.attach_root_analysis(execution_context.root)
                else:
                    logging.debug(
                        "alert %s storage_dir %s does not match root storage_dir %s - loading from disk",
                        execution_context.root.uuid, alert.storage_dir, execution_context.root.storage_dir,
                    )
                    alert.load()
                # the alert's last pass: nothing delayed is outstanding, or analysis was aborted
                # (timeout / exception), which abandoned the delayed requests and left
                # root.delayed stale. Only the last pass rebuilds the index, or the observables
                # never make it into observable_mapping (and the alert becomes unsearchable by
                # them); routers are told too (AlertRouter.route).
                final = (not execution_context.root.delayed) or execution_context.analysis_aborted
                self._route_post_analysis(execution_context, alert, final)
                alert.sync(build_index=final)
            else:
                # every path that puts a root in correlation mode inserts its alerts row
                # (ALERT()); a root here without one is an alert no analyst will ever see
                logging.error(
                    "correlation mode root has no alerts row", extra={"alert_uuid": execution_context.root.uuid})
        except Exception as e:
            logging.exception(f"unable to sync alert {execution_context.root}: {e}")
        finally:
            if session:
                session.close()

    def _route_post_analysis(self, execution_context: EngineExecutionContext, alert: Alert, final: bool):
        """Let the alert routers move an existing alert after an analysis pass
        (RouteStage.POST_ANALYSIS): for an alert inserted before analysis (a hunt, an API
        submission) whose routing evidence only appears once it is analyzed.

        Only an OPEN alert that nobody has taken is moved. Moving an alert out from under an
        analyst working it is worse than leaving it; the automation user counts as nobody,
        because setting a disposition as automation also makes it the owner."""
        root = execution_context.root
        decision = route_alert(root, RouteStage.POST_ANALYSIS, final=final)
        if decision is None or decision.queue == alert.queue:
            return

        owned = alert.owner_id is not None and alert.owner_id != get_config().global_settings.automation_user_id
        if alert.disposition != DISPOSITION_OPEN or owned:
            logging.info(
                f"not moving alert {root} to queue {decision.queue}: it is "
                f"{'owned' if owned else 'dispositioned'}",
                extra={"alert_uuid": root.uuid, "queue": decision.queue, "router": decision.router})
            return

        # checked again as the row is written: an analyst may take the alert while it is analyzed
        if not move_alert_to_queue(alert, decision.queue, decision.reason, ApiAuthResult.system(decision.router),
                                   router=decision.router, root=root,
                                   open_unless_owned_by_others={get_config().global_settings.automation_user_id}):
            logging.info(f"not moving alert {root} to queue {decision.queue}: it was taken or dispositioned meanwhile",
                         extra={"alert_uuid": root.uuid, "queue": decision.queue, "router": decision.router})

    def _handle_cleanup(self, execution_context: EngineExecutionContext, has_outstanding_work: bool):
        """Handle cleanup if the analysis mode supports it."""

        # is this analysis_mode one that we want to clean up?
        if (
            execution_context.root.analysis_mode is not None
            and get_config().get_analysis_mode_config(execution_context.root.analysis_mode).cleanup
        ):
            self._cleanup_if_no_outstanding_work(execution_context, has_outstanding_work)

    def _cleanup_if_no_outstanding_work(self, execution_context: EngineExecutionContext, has_outstanding_work: bool):
        """Clean up the analysis if there is no outstanding work."""

        if has_outstanding_work:
            logging.debug(f"not cleaning up {execution_context.root} (found outstanding work)")
            return

        # OK then it's time to clean this one up
        logging.debug(f"clearing {execution_context.root.storage_dir}")
        try:
            shutil.rmtree(execution_context.root.storage_dir)
        except Exception as e:
            logging.error(f"unable to clear {execution_context.root.storage_dir}: {e}")

    def _request_search_index_if_complete(self, execution_context: EngineExecutionContext, has_outstanding_work: bool):
        """Flags the alert for search indexing when its analysis is fully complete (no outstanding work).

        Only alerts are indexed (correlation mode, and the post-disposition pass that may add
        analysis). The task itself is submitted by Worker.execute() once the lock is released."""
        if execution_context.root.analysis_mode not in (ANALYSIS_MODE_CORRELATION, ANALYSIS_MODE_DISPOSITIONED):
            return

        if has_outstanding_work:
            return

        execution_context.search_index_requested = True