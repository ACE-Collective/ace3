import copy
import hashlib
from contextlib import contextmanager
import ctypes
from datetime import datetime, timedelta
import json
import logging
from multiprocessing import Pipe, Process, RLock
from multiprocessing.managers import SyncManager
import multiprocessing.util
import os
import socket
import ssl
import subprocess
import sys
import threading

import time
from typing import Union
import uuid
from uuid import uuid4


from aceapi_v2.auth.utils import API_AUTH_TYPE_USER, API_CREDENTIAL_USER_KEY
from saq.analysis.io_tracking import _disable_io_tracker, _enable_io_tracker
from saq.analysis.root import RootAnalysis, Submission
from saq.auth import ApiAuthResult
from saq.configuration import config as config_module
from saq.configuration.config import get_config
from saq.configuration.loader import load_configuration
from saq.configuration.schema import ACEConfig
from saq.constants import (
    ANALYSIS_MODE_ANALYSIS,
    DISPOSITION_SIMULATED,
    F_EMAIL_DELIVERY,
    F_FQDN,
)
from saq.database.database_observable import upsert_observable
from saq.database.model import (
    Alert,
    DelayedAnalysis,
    ExternalRemediationCheck,
    Observable,
    ObservableMapping,
    ObservableRemediationMapping,
    Remediation,
    Workload,
    load_alert,
)
from saq.database.pool import get_db
from saq.database.util.alert import ALERT, set_dispositions
from saq.engine.analysis_orchestrator import AnalysisOrchestrator
from saq.engine.configuration_manager import ConfigurationManager
from saq.engine.engine_configuration import EngineConfiguration
from saq.engine.node_manager.node_manager_factory import create_node_manager
from saq.engine.worker import Worker
from saq.environment import ACE_MP_CONTEXT, get_base_dir, get_global_runtime_settings
from saq.modules.email.constants import DELIVERY_TAGS
from saq.observables.generator import create_observable
from saq.sandbox.launcher import set_child_subreaper
from tests import unittest_session
from saq.util.uuid import get_storage_dir, workload_storage_dir

import certifi
import msgpack
import psutil
import pymysql
import pymysql.cursors
import pytest
import requests
from sqlalchemy import event, select
from sqlalchemy.engine import Engine

# expected values
EV_TEST_DATE = datetime(2017, 11, 11, hour=7, minute=36, second=1, microsecond=1)

EV_ROOT_ANALYSIS_TOOL = 'test_tool'
EV_ROOT_ANALYSIS_TOOL_INSTANCE = 'test_tool_instance'
EV_ROOT_ANALYSIS_ALERT_TYPE = 'test_alert'
EV_ROOT_ANALYSIS_DESCRIPTION = 'This is only a test.'
EV_ROOT_ANALYSIS_EVENT_TIME = EV_TEST_DATE
EV_ROOT_ANALYSIS_NAME = 'test'

IntegrationConfigurationSnapshot = tuple[dict, dict, bool]

def snapshot_integration_configurations() -> IntegrationConfigurationSnapshot:
    """Snapshots the process-global integration configuration registries.

    INTEGRATION_CONFIGURATIONS holds *mutable pydantic instances* handed out by
    get_config(<name>), so a test that writes a field on one of them (rather than replacing the
    entry) changes what every later test in the process sees. A dict() copy restores membership
    but not that field, so the values are deep copied here.
    """
    return (
        dict(config_module.REGISTERED_INTEGRATION_CONFIGURATIONS),
        {name: value.model_copy(deep=True)
         for name, value in config_module.INTEGRATION_CONFIGURATIONS.items()},
        config_module.CONFIG_RESOLVED,
    )

def restore_integration_configurations(snapshot: IntegrationConfigurationSnapshot):
    """Restores the registries captured by snapshot_integration_configurations()."""
    registered, resolved, resolved_flag = snapshot

    config_module.CONFIG_RESOLVED = resolved_flag

    # mutate in place: other modules hold references to these dict objects
    config_module.REGISTERED_INTEGRATION_CONFIGURATIONS.clear()
    config_module.REGISTERED_INTEGRATION_CONFIGURATIONS.update(registered)
    config_module.INTEGRATION_CONFIGURATIONS.clear()
    config_module.INTEGRATION_CONFIGURATIONS.update(resolved)

def create_root_analysis(tool=None, tool_instance=None, alert_type=None, desc=None, event_time=None,
                         action_counts=None, details=None, name=None, remediation=None, state=None,
                         uuid=None, location=None, storage_dir=None, company_name=None, company_id=None,
                         analysis_mode=None, queue=None, instructions=None):
    """Returns a default RootAnalysis object with expected values for testing.

    Each root gets a fresh uuid, and so a storage directory of its own, unless one is given: unit
    tests do not wipe the data directory between tests."""
    if not uuid:
        uuid = str(uuid4())

    return RootAnalysis(tool=tool if tool else EV_ROOT_ANALYSIS_TOOL,
                        tool_instance=tool_instance if tool_instance else EV_ROOT_ANALYSIS_TOOL_INSTANCE,
                        alert_type=alert_type if alert_type else EV_ROOT_ANALYSIS_ALERT_TYPE,
                        desc=desc if desc else EV_ROOT_ANALYSIS_DESCRIPTION,
                        event_time=event_time if event_time else EV_TEST_DATE,
                        action_counters=action_counts if action_counts else None,
                        details=details if details else None, 
                        name=name if name else EV_ROOT_ANALYSIS_NAME,
                        remediation=remediation if remediation else None,
                        state=state if state else None,
                        uuid=uuid,
                        location=location if location else None,
                        storage_dir=storage_dir if storage_dir else os.path.relpath(
                            workload_storage_dir(uuid), start=get_base_dir()),
                        company_name=company_name if company_name else None,
                        company_id=company_id if company_id else None,
                        analysis_mode=analysis_mode if analysis_mode else 'test_groups',
                        queue=queue if queue else None,
                        instructions=instructions if instructions else None)

def validate_tree_integrity(root: RootAnalysis) -> list[str]:
    """Returns the list of structural problems in the analysis tree of root (empty list == healthy)."""
    issues: list[str] = []

    # every analysis on an observable points back at that observable
    for observable in root.all_observables:
        for analysis in observable.all_analysis:
            if analysis.observable is not observable:
                issues.append(f"Analysis {analysis} in observable {observable.uuid} has incorrect observable reference")

    # every observable referenced by an analysis is in the registry
    registry = root.analysis_tree_manager.observable_registry.store
    for analysis in root.all_analysis:
        for observable in analysis.observables:
            if observable.uuid not in registry:
                issues.append(f"Observable {observable.uuid} in analysis {analysis} not found in registry")

    return issues

def track_io(target_function):
    def wrapper(*args, **kwargs):
        try:
            _enable_io_tracker()
            return target_function(*args, **kwargs)
        finally:
            _disable_io_tracker()
    return wrapper

class WaitTimedOutError(Exception):
    pass

def run_python(code: str, timeout: int = 120) -> subprocess.CompletedProcess:
    """Runs code in a fresh interpreter from the base dir and fails the test if it fails. Import tests run
    this way because the test process has imported nearly everything before a test starts, which hides an
    import cycle or a heavy import."""
    result = subprocess.run([sys.executable, "-c", code], cwd=get_base_dir(), capture_output=True, text=True,
                            timeout=timeout)
    assert result.returncode == 0, result.stderr[-4000:]
    return result


# every ACE process imports an integration's package; only the API and the GUI load these
_LOADED_ONLY_BY_THE_APPS = ["flask", "werkzeug", "fastapi", "app", "aceapi_v2", "saq.gui",
                            "saq.analysis.presenter.observable_presenter"]


def load_integration_hooks(integration_dir: str, block: str) -> dict:
    """Does in a fresh interpreter what ACE does with the integration in integration_dir: imports the python_module
    of its integration_<block>: block, as every process does, then loads its api_router, as the API does, and calls
    its gui_blueprint with a Flask app, as the GUI does. Returns what that loaded, for the caller to assert on:
    name, loaded_by_package (the modules of _LOADED_ONLY_BY_THE_APPS the package import loaded), api_router (the
    type name of what api_router names, or None), blueprints and view_functions of the Flask app, and the class
    names of the observable actions (by observable type) and the alert actions registered."""
    src = os.path.join(integration_dir, "src")
    config_path = os.path.join(integration_dir, "etc", "saq.integration.yaml")
    result = run_python(
        "import importlib, json, sys, yaml\n"
        f"sys.path.insert(0, {src!r})\n"
        "from saq.configuration.schema import IntegrationConfig\n"
        f"with open({config_path!r}) as fp:\n"
        f"    config = IntegrationConfig.model_validate(yaml.safe_load(fp)['integration_{block}'])\n"
        "importlib.import_module(config.python_module)\n"
        f"loaded_by_package = [name for name in {_LOADED_ONLY_BY_THE_APPS!r} if name in sys.modules]\n"
        "def load(target):\n"
        "    module_name, attribute = target.split(':')\n"
        "    return getattr(importlib.import_module(module_name), attribute)\n"
        "api_router = type(load(config.api_router)).__name__ if config.api_router else None\n"
        "from flask import Flask\n"
        "flask_app = Flask('test')\n"
        "if config.gui_blueprint:\n"
        "    load(config.gui_blueprint)(flask_app)\n"
        "from saq.analysis.presenter.observable_presenter import _OBSERVABLE_ACTION_REGISTRY\n"
        "from saq.gui.alert_actions import _ALERT_ACTION_REGISTRY\n"
        "print(json.dumps({\n"
        "    'name': config.name,\n"
        "    'loaded_by_package': loaded_by_package,\n"
        "    'api_router': api_router,\n"
        "    'blueprints': sorted(flask_app.blueprints),\n"
        "    'view_functions': sorted(flask_app.view_functions),\n"
        "    'observable_actions': {observable_type: [action.__name__ for action in actions]\n"
        "                           for observable_type, actions in _OBSERVABLE_ACTION_REGISTRY.items()},\n"
        "    'alert_actions': [action.__name__ for action in _ALERT_ACTION_REGISTRY],\n"
        "}))\n")
    # the last line: what the integration's modules log goes to stderr
    return json.loads(result.stdout.splitlines()[-1])

def process_is_gone(pid: int) -> bool:
    """True once pid has exited: a zombie has, and only waits for whoever reaps it."""
    try:
        return psutil.Process(pid).status() == psutil.STATUS_ZOMBIE
    except psutil.NoSuchProcess:
        return True


_PR_GET_CHILD_SUBREAPER = 37


def is_child_subreaper() -> bool:
    """True while this process adopts the orphans of its descendants (PR_SET_CHILD_SUBREAPER)."""
    value = ctypes.c_int()
    assert ctypes.CDLL(None, use_errno=True).prctl(_PR_GET_CHILD_SUBREAPER, ctypes.byref(value), 0, 0, 0) == 0
    return value.value == 1


def stop_adopting(test_name: str):
    """Stop this process being the child subreaper a finished test left it, and reap what it adopted and has
    exited. WorkerManager.start_workers() makes its caller one and only supervise_shutdown() stops it, and a
    test that never shuts its manager down would leave every later orphan in the session a zombie of this
    process: alive to psutil.pid_exists(). By pid, and not multiprocessing's children, whose exit codes it
    reads itself."""
    if not is_child_subreaper():
        return

    logging.info("test %s left this process a child subreaper - stopping it", test_name)
    set_child_subreaper(False)
    multiprocessing_children = {process.pid for process in multiprocessing.active_children()}
    for child in psutil.Process().children():
        if child.pid in multiprocessing_children:
            continue

        try:
            if child.status() == psutil.STATUS_ZOMBIE:
                os.waitpid(child.pid, os.WNOHANG)
        except (psutil.NoSuchProcess, ChildProcessError):
            pass  # reaped since the listing


def inject_deadlock(monkeypatch: pytest.MonkeyPatch, sql_fragment: str, skip: int = 0) -> list[str]:
    """Fails one raw cursor statement containing sql_fragment, after letting the first skip of them
    run, the way InnoDB fails a deadlock victim: the whole transaction is rolled back and 1213 is
    raised. Returns the list the failed statement is appended to."""
    failed = []
    seen = 0
    execute = pymysql.cursors.Cursor.execute

    def deadlocking_execute(cursor, query, args=None):
        nonlocal seen
        if sql_fragment in query and not failed:
            seen += 1
            if seen > skip:
                failed.append(query)
                cursor.connection.rollback()
                raise pymysql.err.OperationalError(1213, "Deadlock found when trying to get lock; try restarting transaction")

        return execute(cursor, query, args)

    monkeypatch.setattr(pymysql.cursors.Cursor, "execute", deadlocking_execute)
    return failed

def wait_for_condition(condition, timeout=5, delay=0.1):
    """Waits for condition to return True. 
        condition is checked every delay seconds until it return True or timeout seconds have elapsed."""
    time_limit = datetime.now() + timedelta(seconds=timeout)
    while True:
        if condition():
            return True

        if datetime.now() > time_limit:
            raise WaitTimedOutError()

        time.sleep(delay)

def log_count(text):
    """Returns the number of times the given text is seen in the logs."""
    with test_log_sync:
        return len([x for x in test_log_messages if text in x.getMessage()])

def wait_for_log_count(text, count, timeout=5):
    """Waits for text to occur count times in the logs before timeout seconds elapse."""
    def condition(e):
        return text in e.getMessage()

    return memory_log_handler.wait_for_log_entry(condition, timeout, count)

def search_log(text):
    return memory_log_handler.search(lambda log_record: text in log_record.getMessage())

def search_log_regex(regex):
    return memory_log_handler.search(lambda log_record: regex.search(log_record.getMessage()))

def search_log_condition(func):
    return memory_log_handler.search(func)

def start_api_server(remote_host=None, ssl_verification=None, listen_address=None, listen_port=None, ssl_cert=None, ssl_key=None) -> Process:
    """Starts the API server as a separate process."""
    api_server_process = ACE_MP_CONTEXT.Process(target=execute_api_server, args=(listen_address, listen_port, ssl_cert, ssl_key))
    api_server_process.start()

    if remote_host is None:
        remote_host = get_global_runtime_settings().api_prefix
    if ssl_verification is None:
        ssl_verification = get_config().SSL.ca_chain_path

    import ace_api

    result = None
    errors = []
    for x in range(5):
        try:
            result = ace_api.ping(remote_host=remote_host, ssl_verification=ssl_verification)
            break
        except Exception as e:
            errors.append(str(e))
            time.sleep(1)

    if result is None:
        for error in errors:
            logging.error(error)

        raise RuntimeError("unable to start api server")

    return api_server_process

def execute_api_server(listen_address=None, listen_port=None, ssl_cert=None, ssl_key=None):
    # Serve the v2 app at /api/v2, where nginx puts it on a node: `ace_api` builds every URL
    # as https://host/api/v2/...

    # local: this runs in the API server's own process, and most tests import this module without needing the API
    from aceapi_v2.serving import serve_under
    import aceapi_v2.application
    import uvicorn

    root = serve_under('/api/v2', aceapi_v2.application.create_app())

    if listen_address is None:
        listen_address = get_config().api.listen_address
    if listen_port is None:
        listen_port = get_config().api.listen_port
    ssl_certfile = get_config().api.ssl_cert if ssl_cert is None else ssl_cert
    ssl_keyfile = get_config().api.ssl_key if ssl_key is None else ssl_key

    logging.info(f"starting api server on {listen_address} port {listen_port}")
    uvicorn.run(
        root,
        host=listen_address,
        port=int(listen_port),
        ssl_certfile=ssl_certfile,
        ssl_keyfile=ssl_keyfile,
        log_level="warning",
    )

def stop_api_server(api_server_process: Process):
    """Stops the API server if it's running."""
    if api_server_process is None:
        logging.warning("api_server_process is None")
        return

    if not api_server_process.is_alive:
        logging.warning("api_server_process is not alive")
        return

    import signal
    logging.info("stopping API server on pid %s", api_server_process.pid)
    try:
        os.kill(api_server_process.pid, signal.SIGKILL)

        api_server_process.join()
    except Exception as e:
        logging.info("unable to stop api server: %s", e)

test_log_manager = None
test_log_sync = None
test_log_messages = None
memory_log_handler = None

# validating that certain things happened using logging is kind of janky
# so eventually this class goes away

class MemoryLogHandler(logging.Handler):
    def __init__(self):
        super().__init__()
        # the pid in which the test_log_messages proxy is safe to use: this process, and a
        # forked child once multiprocessing's after-fork hooks have given it a connection of
        # its own. In between -- inside os.fork(), where os.register_at_fork child handlers run
        # (huggingface_hub closes its httpx client there, and httpcore logs the close) -- the
        # proxy still holds the parent's connection, and a child writing to it takes the
        # parent's reply: both processes then wait forever.
        self.proxy_pid = os.getpid()
        multiprocessing.util.register_after_fork(self, MemoryLogHandler._after_fork)

    def _after_fork(self):
        self.proxy_pid = os.getpid()

    def emit(self, record):
        # a record from inside the fork window cannot be delivered safely; dropping it is the
        # only option, and only fork-handler chatter is ever emitted there
        if os.getpid() != self.proxy_pid:
            return

        try:
            test_log_messages.append(self._picklable(record))
        except Exception as e:
            # next to this slot's unittest log rather than in the repository root
            with open(os.path.join(unittest_session.LOG_DIR, unittest_session.get_log_file_name("logging_issues")), "a") as fp:
                fp.write(f"*** ERROR: unable to append record {record}: {e}\n")

    @staticmethod
    def _picklable(record: logging.LogRecord) -> logging.LogRecord:
        """A copy of record the manager process can unpickle. The traceback in exc_info cannot
        be pickled, so it travels as text in exc_text instead; a test that needs exc_info
        itself uses caplog."""
        if not record.exc_info:
            return record

        record = copy.copy(record)
        if not record.exc_text:
            record.exc_text = logging.Formatter().formatException(record.exc_info)
        record.exc_info = None
        return record

    def clear(self):
        with test_log_sync:
            del test_log_messages[:]

    def search(self, condition):
        """Searches and returns all log records for which condition(record) was True. Returns the list of LogRecord that matched."""

        result = []
        with test_log_sync:
            for message in test_log_messages:
                if condition(message):
                    result.append(message)

        return result

    def wait_for_log_entry(self, callback, timeout=5, count=1):
        """Waits for callback to return True count times before timeout seconds expire.
           callback takes a single LogRecord object as the parameter and returns a boolean."""
        
        # XXX this is a hack but on slower machines the tests are timing out because the system is slow
        if timeout < 15:
            timeout = 15 

        time_limit = datetime.now() + timedelta(seconds=timeout)

        current_index = 0
        current_count = 0

        while True:
            with test_log_sync:
                while current_index < len(test_log_messages):
                    if callback(test_log_messages[current_index]):
                        current_count += 1

                        if current_count == count:
                            return True

                    current_index += 1

            if datetime.now() >= time_limit:
                raise WaitTimedOutError()

            time.sleep(0.1)

def search_log(text):
    return memory_log_handler.search(lambda log_record: text in log_record.getMessage())

def search_log_regex(regex):
    return memory_log_handler.search(lambda log_record: regex.search(log_record.getMessage()))

def search_log_condition(func):
    return memory_log_handler.search(func)

def initialize_unittest_logging():
    # ACE is multi-process multi-threaded
    # so we use this special logging mechanism to keep a central repository of the log events generated
    # that the original process can access

    global test_log_manager
    global test_log_sync
    global test_log_messages
    global memory_log_handler

    test_log_sync = RLock()
    test_log_manager = SyncManager()
    test_log_manager.start(unittest_session.exit_with, (os.getpid(),))
    test_log_messages = test_log_manager.list()

    log_format = logging.Formatter(datefmt='%(asctime)s')

    memory_log_handler = MemoryLogHandler()
    memory_log_handler.setLevel(logging.DEBUG)
    memory_log_handler.setFormatter(log_format)
    logging.getLogger().addHandler(memory_log_handler)

def reset_unittest_logging():
    global test_log_manager
    global test_log_sync
    global test_log_messages
    global memory_log_handler

    memory_log_handler.clear()

@contextmanager
def unconfigured_logging():
    """The root logger as a process starts with it: no handlers and level WARNING. The handlers
    list is emptied and refilled in place, because pytest removes the capture handler it added
    from that list at the end of the test phase."""
    root_logger = logging.getLogger()
    handlers, level = root_logger.handlers[:], root_logger.level
    root_logger.handlers.clear()
    root_logger.setLevel(logging.WARNING)
    try:
        yield root_logger
    finally:
        root_logger.handlers[:] = handlers
        root_logger.setLevel(level)

@contextmanager
def fluent_receiver():
    """A local socket standing in for fluent-bit. Yields ``(port, receive)``; ``receive()`` returns
    the data dict of the next record a fluent sender delivered to the port. A sender connects on
    its first send, which the listen backlog accepts before ``receive()`` does."""
    server = socket.create_server(("127.0.0.1", 0))
    server.settimeout(5)
    connections = []
    unpacker = msgpack.Unpacker(raw=False)

    def receive() -> dict:
        if not connections:
            connection, _ = server.accept()
            connection.settimeout(5)
            connections.append(connection)
        while True:
            for _tag, _time, data in unpacker:
                return data
            chunk = connections[0].recv(65536)
            assert chunk, "the fluent sender closed the connection without sending a record"
            unpacker.feed(chunk)

    try:
        yield server.getsockname()[1], receive
    finally:
        for connection in connections:
            connection.close()
        server.close()

# test comms pipe is used to communicate between test process and child processes
test_comms_p = None
test_comms_pid = None
test_comms_c = None

def open_test_comms():
    global test_comms_p
    global test_comms_pid
    global test_comms_c

    test_comms_p, test_comms_c = Pipe()
    test_comms_pid = os.getpid()
    
def close_test_comms():
    test_comms_p.close()
    test_comms_c.close()

def get_test_comm_pipe():
    # if we are the original process then we use the "parent" pipe
    # otherwise we use the "child" pipe
    if os.getpid() == test_comms_pid:
        return test_comms_p

    return test_comms_c

def send_test_message(message):
    get_test_comm_pipe().send(message)

def recv_test_message():
    return get_test_comm_pipe().recv()

def create_submission(**kwargs) -> Submission:
    root_uuid = str(uuid.uuid4())
    root = RootAnalysis(
        uuid=root_uuid,
        storage_dir=get_storage_dir(root_uuid),
        desc="test",
        analysis_mode=ANALYSIS_MODE_ANALYSIS,
        tool="test_tool",
        tool_instance="test_tool_instance",
        alert_type="test_type"
    )
    root.initialize_storage()
    return Submission(root, **kwargs)

def insert_alert():
    root = create_root_analysis()
    root.initialize_storage()
    root.save()

    ALERT(root)

    alert = load_alert(root.uuid)
    assert alert.id is not None
    return alert

def attach_observable(alert: Alert, observable_type: str, value: str, sha256: bytes | None = None) -> None:
    """Maps an observable to an alert, reusing the catalog row if it already exists.

    `observables` is an append-only catalog with a unique key on (type, sha256): the same
    observable on two alerts is one row and two observable_mapping rows.
    """
    db = get_db()
    digest = sha256 or hashlib.sha256(value.encode()).digest()
    observable = db.query(Observable).filter(
        Observable.type == observable_type, Observable.sha256 == digest).one_or_none()
    if observable is None:
        observable = Observable(type=observable_type, value=value.encode(), sha256=digest)
        db.add(observable)
        db.flush()

    db.add(ObservableMapping(observable_id=observable.id, alert_id=alert.id))
    db.commit()

def person(user_id: int | None, name: str = "unittest", key_id: int | None = None) -> ApiAuthResult:
    """A user calling the API with one of their keys, as the routes pass the caller to a write."""
    return ApiAuthResult(auth_type=API_AUTH_TYPE_USER, auth_name=name, auth_user_id=user_id, key_id=key_id,
                         key_name=f"key-{key_id}" if key_id is not None else None, credential=API_CREDENTIAL_USER_KEY)

def make_simulated(alert: Alert) -> None:
    """Gives the alert the disposition SVS sets on a test-run alert (SIMULATED), through the
    system path, and drops the workload entry that queued, so a test sees only what the code
    under test schedules."""
    set_dispositions([alert.uuid], DISPOSITION_SIMULATED, ApiAuthResult.system("svs"), system=True)
    db = get_db()
    db.query(Workload).filter(Workload.uuid == alert.uuid).delete()
    db.commit()
    db.expire_all()


def alert_row(alert_uuid: str) -> Alert:
    """The alert's row as the database has it now, not as this session last saw it."""
    db = get_db()
    db.expire_all()
    return db.execute(select(Alert).where(Alert.uuid == alert_uuid)).unique().scalar_one()


def workload_count(alert_uuid: str) -> int:
    """How many workload entries queue the alert for analysis."""
    db = get_db()
    db.expire_all()
    return db.query(Workload).filter(Workload.uuid == alert_uuid).count()


def make_delayed_analysis_due(root_uuid: str) -> int:
    """Makes every delayed analysis of the root due, in the order they would have come due, and returns how
    many there are. A delay long enough not to be due inside the pass that asked for it, and then this, is
    how a test gets a resume in a pass of its own."""
    db = get_db()
    db.expire_all()
    requests = db.query(DelayedAnalysis).filter(DelayedAnalysis.uuid == root_uuid).all()
    for request in requests:
        request.delayed_until -= timedelta(days=1)

    db.commit()
    return len(requests)


def insert_alert_with_detections(detections: list[dict], disposition: Union[str, None] = None):
    """Creates and syncs an alert carrying the given detections, then sets its disposition.

    Each detection is a dict with "description" and "signature_uuid", and optionally "fqdn": the
    value of the fqdn observable it sits on (the root when absent). Returns the loaded Alert."""
    root = create_root_analysis()
    root.initialize_storage()
    for detection in detections:
        node = root
        if detection.get("fqdn"):
            node = root.add_observable_by_spec(F_FQDN, detection["fqdn"])
        node.add_detection_point(detection["description"], signature_uuid=detection["signature_uuid"])
    root.save()
    ALERT(root)

    alert = load_alert(root.uuid)
    if disposition is not None:
        write_alert_disposition(alert, disposition)
        get_db().expire_all()
        alert = load_alert(root.uuid)

    return alert


def write_alert_disposition(alert: Alert, disposition: str) -> None:
    """Writes the alert row's disposition and nothing else: none of what set_dispositions() does
    (ownership, workload, audit), for a test that only needs the disposition to have changed."""
    db = get_db()
    db.execute(Alert.__table__.update().where(Alert.id == alert.id).values(disposition=disposition))
    db.commit()

def insert_alert_with_email_targets(targets=(), *, ace=None, checks=None, undelivered=None) -> Alert:
    """Creates and syncs an alert with the given email_delivery targets and the remediation rows
    behind its Remediation column, in the shapes assemble_coverage() reads:

    - ace: target value -> its remediation rows, oldest first, each with status, result, action and
      name (the remediator's)
    - checks: this alert's external remediation checks, each with observable_value, status,
      result, probe_name, result_message and events_json
    - undelivered: target value -> the journal reason (a DELIVERY_* value) for its delivery tag

    ACE rows belong to the observable, not the alert, so they show on every alert that maps it."""
    undelivered = undelivered or {}
    root = create_root_analysis()
    root.initialize_storage()
    for value in targets:
        observable = root.add_observable_by_spec(F_EMAIL_DELIVERY, value)
        if value in undelivered:
            observable.add_tag(DELIVERY_TAGS[undelivered[value]])
    root.save()
    alert = ALERT(root)

    db = get_db()
    for value, rows in (ace or {}).items():
        observable_id = upsert_observable(create_observable(F_EMAIL_DELIVERY, value))
        for row in rows:
            remediation = Remediation(type=F_EMAIL_DELIVERY, name=row.name, key=value, action=row.action,
                                      status=row.status, result=row.result,
                                      user_id=get_config().global_settings.automation_user_id)
            db.add(remediation)
            db.flush()
            db.add(ObservableRemediationMapping(observable_id=observable_id, remediation_id=remediation.id))

    for check in checks or []:
        db.add(ExternalRemediationCheck(
            probe_name=check.probe_name,
            observable_type=F_EMAIL_DELIVERY,
            observable_value=check.observable_value,
            alert_uuid=alert.uuid,
            status=check.status,
            result=check.result,
            result_message=check.result_message,
            events_json=check.events_json,
            max_retries=3,
            deadline=datetime.now() + timedelta(hours=1),
        ))

    db.commit()
    return alert

def wait_for_process(process: Process):
    process.join(10)
    if process.is_alive():
        # kill it before complaining. multiprocessing joins every non-daemon child at
        # interpreter exit with no timeout, so a process left running here turns this
        # failure into a hang that never reports it.
        process.kill()
        process.join(5)
        raise RuntimeError("engine did not stop")

def create_submission_file_manager(base_dir) -> "SubmissionFileManager":
    """Returns a SubmissionFileManager rooted at base_dir with all four directories created.

    Used by collector tests that need the staging directory (the durable submission queue) but
    do not want a full CollectorService.
    """
    from saq.collectors.submission_file_manager import SubmissionFileManager

    base_dir = str(base_dir)
    file_manager = SubmissionFileManager(
        incoming_dir=os.path.join(base_dir, "incoming"),
        persistence_dir=os.path.join(base_dir, "persistence"),
        staging_dir=os.path.join(base_dir, "staging"),
        staging_tmp_dir=os.path.join(base_dir, "staging.tmp"),
        error_dir=os.path.join(base_dir, "error"))
    file_manager.initialize_directories()
    return file_manager


def create_staged_submission(file_manager, key=None, group_value=None, group_assignments=None) -> str:
    """Builds a submission in the staging scratch directory and publishes it.

    Returns the root uuid.
    """
    root_uuid = str(uuid.uuid4())
    root = RootAnalysis(
        uuid=root_uuid,
        storage_dir=file_manager.get_staging_tmp_path(root_uuid),
        desc="test staged submission",
        analysis_mode=ANALYSIS_MODE_ANALYSIS,
        tool="test_tool",
        tool_instance="test_tool_instance",
        alert_type="test_type")
    root.initialize_storage()

    submission = Submission(root)
    if key is not None:
        submission.key = key
    if group_value is not None:
        submission.group_value = group_value
    if group_assignments is not None:
        submission.group_assignments = group_assignments

    submission.queued_time = time.time()
    file_manager.stage_submission(submission)
    return root_uuid

@contextmanager
def count_queries():
    """Collects every SQL statement executed inside the block, on any engine in this process.

    Use it to pin a view to a query count that does not grow with the number of rows it
    renders: run the view over two different sized data sets and compare the lengths."""
    statements: list[str] = []

    def _record(conn, cursor, statement, parameters, context, executemany):
        statements.append(statement)

    event.listen(Engine, "before_cursor_execute", _record)
    try:
        yield statements
    finally:
        event.remove(Engine, "before_cursor_execute", _record)


def create_test_worker(name: str = "test") -> Worker:
    """A real Worker, built the way a single threaded engine builds it."""
    configuration_manager = ConfigurationManager(EngineConfiguration(single_threaded_mode=True))
    return Worker(name, configuration_manager, create_node_manager(configuration_manager))


def create_test_orchestrator() -> AnalysisOrchestrator:
    """A real AnalysisOrchestrator, built the way a single threaded engine worker builds it."""
    return create_test_worker().analysis_orchestrator


def fail_commit_of(monkeypatch: pytest.MonkeyPatch, alert_uuid: str) -> None:
    """Makes Alert.sync() of that alert fail in its real session.commit(), on a foreign key the
    database refuses, so the session is left needing a rollback the way a failed commit leaves it."""
    real_sync = Alert.sync

    def sync(self, *args, **kwargs):
        if self.uuid == alert_uuid:
            self.company_id = 987654321  # no such company
        return real_sync(self, *args, **kwargs)

    monkeypatch.setattr(Alert, "sync", sync)


def audit_records(caplog: pytest.LogCaptureFixture, prefix: str = "") -> list[logging.LogRecord]:
    """Every AUDIT record whose message starts with "AUDIT: <prefix>", in order."""
    return [r for r in caplog.records if r.getMessage().startswith(f"AUDIT: {prefix}")]


def audit_record(caplog: pytest.LogCaptureFixture, prefix: str) -> logging.LogRecord:
    """The one AUDIT record whose message starts with "AUDIT: <prefix>"."""
    (record,) = audit_records(caplog, prefix)
    return record


def audit_actor_of(record: logging.LogRecord) -> tuple:
    """(actor, actor_user_id, actor_key_id, auth_type) of a saq.logging.log_audit() record."""
    return record.actor, record.actor_user_id, record.actor_key_id, record.auth_type


def audit_actors(caplog: pytest.LogCaptureFixture, prefix: str) -> list[tuple]:
    """audit_actor_of() every AUDIT record whose message starts with "AUDIT: <prefix>", in order."""
    return [audit_actor_of(r) for r in audit_records(caplog, prefix)]


def logged_with(caplog: pytest.LogCaptureFixture, level: int, **fields) -> list[logging.LogRecord]:
    """The records caplog captured at level whose extra={} fields include fields."""
    return [r for r in caplog.records
            if r.levelno == level and all(getattr(r, key, None) == value for key, value in fields.items())]


def the_error_with_traceback(caplog: pytest.LogCaptureFixture, **fields) -> logging.LogRecord:
    """The one ERROR record with fields in its extra={}, which carries a traceback, as an error report needs."""
    (record,) = logged_with(caplog, logging.ERROR, **fields)
    assert record.exc_info is not None and record.exc_info[0] is not None
    return record


def _requests_error_from_local_server(handle) -> requests.exceptions.RequestException:
    """The exception requests raises over HTTPS to a one-connection local server that runs handle(conn)."""
    with socket.create_server(("127.0.0.1", 0)) as server:
        # bounds accept(): the request below connects at once or not at all
        server.settimeout(10)

        def _serve():
            try:
                conn, _ = server.accept()
            except OSError:
                return  # nothing connected, and the request below says why
            with conn:
                conn.settimeout(10)
                try:
                    handle(conn)
                except OSError:
                    pass  # the client gave up on the handshake, which is the failure the caller wants

        thread = threading.Thread(target=_serve, daemon=True)
        thread.start()
        try:
            requests.get(f"https://localhost:{server.getsockname()[1]}/", verify=certifi.where(), timeout=10)
        except requests.exceptions.RequestException as e:
            return e
        finally:
            thread.join(10)

    raise AssertionError("an HTTPS request to the local server succeeded")


def certificate_verification_failure() -> requests.exceptions.RequestException:
    """requests' exception for a server whose certificate does not verify: ACE's test certificate,
    checked against certifi's bundle, which lacks the CA that signed it."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(os.path.join(get_base_dir(), get_config().api.ssl_cert),
                            os.path.join(get_base_dir(), get_config().api.ssl_key))
    return _requests_error_from_local_server(lambda conn: context.wrap_socket(conn, server_side=True))


def tls_handshake_failure() -> requests.exceptions.RequestException:
    """requests' exception for a TLS handshake that fails before any certificate is checked: the
    server answers the ClientHello with plain HTTP."""
    def _answer_in_plain_http(conn):
        conn.recv(4096)
        conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")

    return _requests_error_from_local_server(_answer_in_plain_http)


def configure_integrations(monkeypatch):
    """Loads the configuration with the integration files now in integration_config_paths, as
    initialize_configuration() does, and makes it the one the integration code reads. Returns it."""
    raw = load_configuration(config_paths=[])
    config = ACEConfig.model_validate(raw._data)
    config.raw = raw
    for target in ("saq.integration.integration_manager.get_config", "saq.integration.integration_loader.get_config"):
        monkeypatch.setattr(target, lambda: config)

    return config
