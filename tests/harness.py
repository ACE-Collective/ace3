
import copy
from dataclasses import dataclass
import logging
import multiprocessing
import os
import os.path
from pathlib import Path
import shutil
import socket
import sys
import tempfile
from types import SimpleNamespace
from typing import Optional
import uuid

import bcrypt
import requests

from saq.analysis.root import RootAnalysis
from saq.configuration.config import get_config, set_config
from saq.configuration.schema import IntegrationConfig
from saq.constants import ANALYSIS_MODE_ANALYSIS, INSTANCE_TYPE_UNITTEST, SERVICE_ENGINE
from saq.crypto import set_encryption_password
from saq.database.admin import superuser_connection
from saq.database.pool import get_db_connection, remove_all_sessions
from saq.database.util.user_management import add_user
from saq.engine.tracking import clear_all_tracking
from saq.cas import reset_cas
from saq.rate_limit import reset_connection as reset_rate_limit_connection
from saq.signatures.yara_inventory import reset_yara_inventory
from saq.shutdown import reset_shutdown_coordinator
from saq.storage.factory import reset_storage_system
from saq.svs import attribution as svs_attribution, windows as svs_windows
from saq.environment import get_data_dir, get_global_runtime_settings, get_temp_dir, initialize_base_dir, initialize_environment, set_global_runtime_settings, set_node, initialize_data_dir


import pytest
from saq.integration.integration_loader import load_integration_component_src
from saq.integration.integration_util import get_integration_base_dir, get_valid_integration_dirs
from saq.error.reporting import ErrorReportHandler
from saq.modules import base_module
from saq.sandbox import runner as sandbox_runner
from saq.modules.context import AnalysisModuleContext
from saq.monitor import reset_emitter
from saq.permissions.user import add_user_permission
from saq.remediation.target import reset_observable_remediation_interface_registry
from saq.alert_automation.rules import reset_alert_automation_registry
from saq.clicker_detection import timeline as clicker_timeline
import saq
import saq.observables.generator as observable_generator
from saq.util.uuid import storage_dir_from_uuid
from tests.saq.helpers import (
    initialize_unittest_logging,
    reset_unittest_logging,
    restore_integration_configurations,
    snapshot_integration_configurations,
    start_api_server,
    stop_adopting,
    stop_api_server,
)
from tests.saq.test_util import create_test_context
from tests import session_lock, unittest_database, unittest_session

# The suite creates and logs in users thousands of times, and bcrypt's default cost (12 rounds,
# about 180 ms per hash and again per check) is the point in production and only overhead here.
# 4 rounds is bcrypt's minimum; the hash keeps its $2b$ format, and checkpw reads the cost from it.
_bcrypt_gensalt = bcrypt.gensalt
bcrypt.gensalt = lambda rounds=4, prefix=b"2b": _bcrypt_gensalt(rounds, prefix)

def needs_full_reset(request: pytest.FixtureRequest) -> bool:
    """Returns True if the given test request is an integration or system test, False otherwise."""
    for marker in [ "integration", "system" ]:
        if request.node.get_closest_marker(marker) is not None:
            return True

    return False

@pytest.fixture
def test_context() -> AnalysisModuleContext:
    return create_test_context()


@pytest.fixture(autouse=True, scope="session")
def global_setup(request):
    # this session's own databases. the finalizer is registered before anything is created
    # so that it runs even if provisioning or execute_global_setup() fails part way through
    # (pytest_unconfigure drops them too, as a backstop). provisioning has to happen before
    # execute_global_setup(): that loads the configuration, and the connection pools,
    # flask_config's lru_cache and the SQLAlchemy engines all read the database names from
    # it on first use and keep them.
    request.addfinalizer(unittest_database.drop_current)

    try:
        unittest_database.provision()
    except Exception as e:
        if unittest_session.is_xdist_worker(request.config):
            # pytest.exit() inside a worker's session fixture leaves the worker's scheduled
            # tests behind and trips an assertion in xdist's scheduler on the controller. a
            # plain exception errors this worker's tests with the message and the run goes on.
            raise

        # a raising session fixture would report this same traceback as an ERROR on every
        # collected test; one message is enough
        pytest.exit(f"unable to provision unittest databases: {e}", returncode=4)

    execute_global_setup()

    yield

    # clean up the temp dir
    shutil.rmtree(get_temp_dir())

@dataclass
class DatabaseResetInformation:
    existing_nodes: Optional[list] = None
    existing_unit_test_user: Optional[tuple] = None
    existing_db_config: Optional[list] = None

DATABASE_RESET_INFORMATION: Optional[DatabaseResetInformation] = None

def record_database_reset_information():
    global DATABASE_RESET_INFORMATION

    with get_db_connection() as db:
        cursor = db.cursor()
        cursor.execute("SELECT id, name, location, company_id, last_update, is_primary, any_mode FROM nodes")
        existing_nodes = cursor.fetchall()

        cursor.execute("SELECT id, username, password_hash, email, omniscience, timezone, display_name, queue, enabled FROM users WHERE username = 'unittest'")
        existing_unit_test_user = cursor.fetchone()

        cursor.execute("SELECT `key`, `value` FROM `config`")
        existing_db_config = cursor.fetchall()

    DATABASE_RESET_INFORMATION = DatabaseResetInformation(
        existing_nodes=existing_nodes,
        existing_unit_test_user=existing_unit_test_user,
        existing_db_config=existing_db_config)

def get_database_reset_information() -> DatabaseResetInformation:
    assert DATABASE_RESET_INFORMATION is not None
    return DATABASE_RESET_INFORMATION

def execute_global_db_setup(database_reset_information: Optional[DatabaseResetInformation]=None):
    with get_db_connection() as db:
        cursor = db.cursor()
        cursor.execute("DELETE FROM alerts")
        cursor.execute("DELETE FROM workload")
        cursor.execute("DELETE FROM observables")
        cursor.execute("DELETE FROM observable_mapping")
        cursor.execute("DELETE FROM observable_detections")
        cursor.execute("DELETE FROM tags")
        cursor.execute("INSERT INTO tags ( `id`, `name` ) VALUES ( 1, 'whitelisted' )")
        cursor.execute("DELETE FROM analysis_types")
        cursor.execute("DELETE FROM events")
        cursor.execute("DELETE FROM remediation")
        cursor.execute("DELETE FROM external_remediation_check")
        cursor.execute("DELETE FROM alert_automation_runs")
        cursor.execute("DELETE FROM file_collection_waiters")
        cursor.execute("DELETE FROM file_collection_history")
        cursor.execute("DELETE FROM file_collection")
        cursor.execute("DELETE FROM persistence")
        cursor.execute("DELETE FROM persistence_source")
        cursor.execute("DELETE FROM company WHERE name != 'default'")
        #cursor.execute("DELETE FROM nodes WHERE is_local = 1")
        cursor.execute("DELETE FROM nodes")
        if database_reset_information is not None:
            for node in database_reset_information.existing_nodes:
                cursor.execute("INSERT INTO nodes (id, name, location, company_id, last_update, is_primary, any_mode) VALUES (%s, %s, %s, %s, %s, %s, %s)", node)
        #cursor.execute("UPDATE nodes SET is_primary = 0")
        cursor.execute("DELETE FROM locks")
        cursor.execute("DELETE FROM delayed_analysis")
        cursor.execute("DELETE FROM users")
        cursor.execute("DELETE FROM malware")
        cursor.execute("DELETE FROM threat_type")
        cursor.execute("DELETE FROM `config`")
        cursor.execute("DELETE FROM encrypted_passwords")
        cursor.execute("DELETE FROM incoming_workload")
        cursor.execute("DELETE FROM incoming_workload_type")
        cursor.execute("DELETE FROM work_distribution")
        cursor.execute("DELETE FROM work_distribution_groups")
        cursor.execute("DELETE FROM event_mapping")
        cursor.execute("DELETE FROM event_prevention_tool")
        cursor.execute("DELETE FROM event_remediation")
        cursor.execute("DELETE FROM event_risk_level")
        cursor.execute("DELETE FROM event_status")
        cursor.execute("DELETE FROM event_type")
        cursor.execute("DELETE FROM event_vector")
        cursor.execute("DELETE FROM events")
        cursor.execute("DELETE FROM campaign")
        cursor.execute("DELETE FROM comments")
        cursor.execute("DELETE FROM auth_group")
        cursor.execute("DELETE FROM auth_group_user")
        cursor.execute("DELETE FROM auth_permission_catalog")
        cursor.execute("DELETE FROM auth_user_permission")
        cursor.execute("DELETE FROM auth_group_permission")
        cursor.execute("DELETE FROM auth_api_key_permission")
        cursor.execute("DELETE FROM auth_api_key")
        cursor.execute("DELETE FROM cas_holds")
        cursor.execute("DELETE FROM cas_purges")
        cursor.execute("DELETE FROM cas_objects")
        cursor.execute("DELETE FROM yara_qa_matches")
        cursor.execute("DELETE FROM yara_qa_signatures")
        # its requests go with it, and with their alerts
        cursor.execute("DELETE FROM signature_tuning_items")
        cursor.execute("DELETE FROM svs_yara_captures")
        cursor.execute("DELETE FROM svs_sample_retirements")
        cursor.execute("DELETE FROM svs_sample_deletions")
        cursor.execute("DELETE FROM svs_validation_results")
        cursor.execute("DELETE FROM svs_validations")
        cursor.execute("DELETE FROM svs_run_comments")
        cursor.execute("DELETE FROM svs_run_results")
        cursor.execute("DELETE FROM svs_run_result_state")
        cursor.execute("DELETE FROM svs_attributions")
        cursor.execute("DELETE FROM svs_expectations")
        cursor.execute("DELETE FROM svs_ignores")
        cursor.execute("DELETE FROM svs_test_settings")
        cursor.execute("DELETE FROM svs_test_exclusions")
        cursor.execute("DELETE FROM svs_run_events")
        cursor.execute("DELETE FROM svs_run_targets")
        cursor.execute("DELETE FROM svs_runs")
        cursor.execute("DELETE FROM svs_registration_refusals")
        cursor.execute("DELETE FROM svs_maintenance_alerts")
        cursor.execute("DELETE FROM svs_maintenance_windows")
        cursor.execute("DELETE FROM svs_test_hosts")
        cursor.execute("DELETE FROM svs_catalog_tests")
        cursor.execute("DELETE FROM svs_catalog_repositories")
        cursor.execute("DELETE FROM svs_coverage")
        cursor.execute("DELETE FROM svs_coverage_state")
        cursor.execute("DELETE FROM svs_coverage_snapshots")
        cursor.execute("DELETE FROM svs_technique_worklist")

        # the automation user, as saq.database.seed creates it, at the id the configuration names
        automation_user_id = get_config().global_settings.automation_user_id
        cursor.execute("INSERT INTO users (id, username, email, omniscience, display_name) VALUES (%s, %s, %s, %s, %s)", (automation_user_id, "ace", "ace@localhost", 0, "automation"))
        cursor.execute("INSERT INTO auth_user_permission (user_id, major, minor) VALUES (%s, %s, %s)", (automation_user_id, "*", "*"))

        if database_reset_information is not None:
            cursor.execute("INSERT INTO users (id, username, password_hash, email, omniscience, timezone, display_name, queue, enabled) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)", database_reset_information.existing_unit_test_user)
            cursor.execute("INSERT INTO auth_user_permission (user_id, major, minor) VALUES (%s, %s, %s)", (database_reset_information.existing_unit_test_user[0], "*", "*"))
            for row in database_reset_information.existing_db_config:
                cursor.execute("INSERT INTO `config` (`key`, `value`) VALUES (%s, %s)", (row[0], row[1]))

        db.commit()

    with get_db_connection("brocess") as db:
        cursor = db.cursor()
        cursor.execute("""DELETE FROM smtplog""")
        cursor.execute("""DELETE FROM email_thread_message""")
        cursor.execute("""DELETE FROM email_thread_domain""")
        db.commit()

    with get_db_connection('email_archive') as db:
        cursor = db.cursor()
        cursor.execute("DELETE FROM archived_messages")
        # the legacy tables `ace email-archive migrate` reads
        cursor.execute("DELETE FROM archive")
        cursor.execute("DELETE FROM archive_index")
        cursor.execute("DELETE FROM archive_server")
        # the CAS index of the pools indexed here (the email_archive pool, test_ttl)
        cursor.execute("DELETE FROM cas_holds")
        cursor.execute("DELETE FROM cas_purges")
        cursor.execute("DELETE FROM cas_objects")
        cursor.execute("DELETE FROM cas_touches")

        db.commit()

    with get_db_connection("analysis_result_cache") as db:
        cursor = db.cursor()
        cursor.execute("DELETE FROM analysis_result_cache")
        cursor.execute("DELETE FROM blob_refs")
        db.commit()

def execute_global_setup():

    # where is ACE?
    saq_home = os.getcwd()
    if 'SAQ_HOME' in os.environ:
        saq_home = os.environ['SAQ_HOME']

    # XXX get rid of this
    get_global_runtime_settings().unit_testing = True

    # every pytest process (each pytest-xdist worker is one) gets its own data directory,
    # named after its slot, outside the checkout -- see tests/unittest_session.py
    os.makedirs(unittest_session.get_data_dir_root(), exist_ok=True)

    data_dir = unittest_session.get_session_data_dir()
    if os.path.exists(data_dir):
        shutil.rmtree(data_dir)

    os.mkdir(data_dir)

    temp_dir = tempfile.mkdtemp()

    initialize_environment(
        saq_home=saq_home, 
        data_dir=str(data_dir),
        temp_dir=temp_dir,
        config_paths=[], 
        # a copy of etc/logging_configs/unittest_logging.yaml that logs to this slot's own file
        logging_config_path=unittest_session.write_logging_config(temp_dir))

    execute_global_db_setup()

    # clear the tracking
    clear_all_tracking()

    # set a fake encryption password
    set_encryption_password("test")

    get_global_runtime_settings().saq_node = None
    get_global_runtime_settings().saq_node_id = None

    # what node is this?
    node = get_config().global_settings.node
    if node == "AUTO":
        node = socket.getfqdn()

    set_node(node)

    # load the configuration first
    if get_global_runtime_settings().instance_type != INSTANCE_TYPE_UNITTEST:
        raise Exception('*** CRITICAL ERROR ***: invalid instance_type setting in configuration for unit testing')

    # additional logging required for testing
    #initialize_unittest_logging()

    # XXX what is this for?
    # create a temporary storage directory
    test_dir = os.path.join(get_data_dir(), 'var', 'test')
    if os.path.exists(test_dir):
        shutil.rmtree(test_dir)

    os.makedirs(test_dir)

    # ???

    #initialize_configuration(config_paths=[os.path.join(get_base_dir(), 'etc', 'unittest_logging.ini')])

    # work dir
    work_dir = os.path.join(get_data_dir(), "work_dir")
    os.mkdir(work_dir)
    get_config().get_service_config(SERVICE_ENGINE).work_dir = work_dir

    user = add_user("unittest", "unittest@localhost", "unittest", "unittest")
    add_user_permission(user.id, "*", "*")

    initialize_unittest_logging()

    # record current database settings so we can restore them prior to integration/system tests
    record_database_reset_information()

def reap_stray_child_processes(test_name: str, preexisting: set):
    """Stop any child process the finished test started and did not stop.

    Only processes that appeared during the test are touched. The suite's own
    infrastructure -- the Manager() backing the cross-process log handler in
    tests.saq.helpers, for one -- shows up in active_children() too, and terminating that
    breaks every later test in the session, so it is excluded by having been there before
    the test began.

    Terminate first so the child unwinds through its own shutdown path, then kill what
    ignores that. Each one is logged: a stray child is a bug in the test that leaked it,
    and cleaning it up silently would hide the leak along with the hang.
    """
    for process in multiprocessing.active_children():
        if process in preexisting:
            continue

        logging.warning("test %s left child process %s (%s) running - terminating",
                        test_name, process.name, process.pid)

        try:
            process.terminate()
            process.join(5)

            if process.is_alive():
                logging.warning("child process %s did not terminate - killing", process.pid)
                process.kill()
                process.join(5)
        except Exception as e:
            logging.error("unable to reap child process %s: %s", process.pid, e)

@pytest.fixture(autouse=True, scope="function")
def global_function_setup(request):

    # everything already running belongs to the suite, not to this test
    preexisting_child_processes = set(multiprocessing.active_children())

    # reset emitter to default state
    reset_emitter()

    # the worker tracking files are state on disk that outlives the process that wrote
    # them -- that is the point of them. a test that leaves a pending analysis failure behind
    # would otherwise have it picked up by the next test to call WorkerManager.start_workers(),
    # which hands it to a worker as a pending_failure. with pytest-randomly shuffling order that
    # shows up as an intermittent failure somewhere unrelated, so clear it per test rather than
    # once per session.
    clear_all_tracking()

    # the storage adapter is cached in a module global, so a test that points it at its own
    # tmpdir would otherwise hand that (now-deleted) directory to every test that ran
    # afterwards. exactly the same hazard as the tracking files above, and the same fix.
    reset_storage_system()
    reset_cas()
    # the rate limits' redis connection is cached per process, and a test points it at a fake
    reset_rate_limit_connection()
    reset_yara_inventory()
    # a test that reaches get_shutdown_coordinator() in this process (supervise_shutdown(),
    # the engine controller loop) leaves the coordinator behind, and every engine a later
    # test forks inherits it
    reset_shutdown_coordinator()
    # the svs attribution gate and the hunt windows are cached per process, and tests now
    # reach them through the real executor and real hunt files
    svs_attribution.clear_caches()
    svs_windows.clear_cache()
    # the threat type list is cached in the router module for five minutes; only a test that
    # loaded the API has one, and importing it here would load the API into every test
    threat_types_router = sys.modules.get("aceapi_v2.threat_types.router")
    if threat_types_router is not None:
        threat_types_router._cache.clear()
    # a refused observable pattern is remembered per process, and a test expects its own lookup
    filter_query = sys.modules.get("saq.gui.filter_query")
    if filter_query is not None:
        filter_query.clear_refused_patterns()
    # each work root is swept once per process
    base_module._SWEPT_WORK_ROOTS.clear()
    # a cause is reported once per window, and a test expects its own report
    for handler in logging.getLogger().handlers:
        if isinstance(handler, ErrorReportHandler):
            handler._causes.clear()
    sandbox_runner._LANDLOCK_AVAILABLE = None

    # XXX we're initializing AND THEN we're resetting the database

    # remember the original sys.path
    original_sys_path = sys.path[:]

    # make a deep copy of the current configuration
    config_copy = copy.deepcopy(get_config())

    # the integration configurations are a *separate* set of process globals living in
    # saq.configuration.config -- set_config() below does not touch them, so a test that writes a
    # field on the object get_config(<name>) hands back would otherwise change what every later
    # test in the process sees
    integration_configuration_copy = snapshot_integration_configurations()

    # make a deep copy of the global runtime settings
    global_runtime_settings_copy = copy.deepcopy(get_global_runtime_settings())

    # the clicker providers integrations registered at import, which a test may add to
    clicker_registrations_copy = set(clicker_timeline._DEPRECATED_REGISTRATIONS)

    # reset the observable remediation interface registry
    reset_observable_remediation_interface_registry()

    # the alert automation trigger and action classes loaded so far (saq.alert_automation.rules)
    reset_alert_automation_registry()

    # the observable classes loaded so far (saq.observables.generator)
    observable_generator._LOADED_CLASSES.clear()

    existing_nodes = None

    # remember the nodes as they originally existed
    if needs_full_reset(request):
        # clear work directory
        work_dir = get_config().get_service_config(SERVICE_ENGINE).work_dir
        if os.path.exists(work_dir):
            shutil.rmtree(work_dir)

        os.mkdir(work_dir)

        # clear data directory
        if os.path.exists(get_data_dir()):
            shutil.rmtree(get_data_dir())

        os.mkdir(get_data_dir())
        initialize_data_dir()

        execute_global_db_setup(get_database_reset_information())

    # look at this garbage lol
    import ace_api
    default_remote_host = ace_api.get_default_remote_host()
    default_ssl_ca_path = ace_api.get_default_ssl_ca_path()
    default_api_key = ace_api.get_default_api_key()

    logging.info("-------------------------------------------------")
    logging.info("STARTING TEST: %s", request.node.name)
    logging.info("-------------------------------------------------")

    yield

    ace_api.set_default_remote_host(default_remote_host)
    ace_api.set_default_ssl_ca_path(default_ssl_ca_path)
    ace_api.set_default_api_key(default_api_key)

    reset_unittest_logging()

    # restore the original configuration
    set_config(config_copy)

    # restore the original integration configurations
    restore_integration_configurations(integration_configuration_copy)

    # restore the original global runtime settings
    set_global_runtime_settings(global_runtime_settings_copy)

    clicker_timeline._DEPRECATED_REGISTRATIONS.clear()
    clicker_timeline._DEPRECATED_REGISTRATIONS.update(clicker_registrations_copy)

    # reap anything the test forked and did not stop
    #
    # a test that starts an engine with start_nonblocking() and then fails before it gets
    # to its os.kill() leaves that process running. multiprocessing joins every non-daemon
    # child at interpreter exit with no timeout, so the whole session then hangs -- a five
    # second failure presents as an unbounded hang, with the actual assertion buried in
    # output pytest never gets to print.
    reap_stray_child_processes(request.node.name, preexisting_child_processes)

    # a test that calls WorkerManager.start_workers() and never shuts the manager down leaves this process adopting
    # every later test's orphans
    stop_adopting(request.node.name)

    # SQLAlchemy session management
    #
    # (09/24/2025) there's something weird going on here with SSL enabled
    # we end up with SSL sockets in an invalid state sometimes — the per-session
    # try/except inside remove_all_sessions() handles that
    #
    remove_all_sessions()

    from sqlalchemy.orm.session import close_all_sessions
    close_all_sessions()

    # restore the original sys.path
    sys.path = original_sys_path

@pytest.fixture
def root_analysis(tmpdir) -> RootAnalysis:
    root_uuid = str(uuid.uuid4())
    root = RootAnalysis(
        uuid=root_uuid,
        tool="tool",
        tool_instance="tool_instance",
        alert_type="alert_type",
        desc="Test Alert",
        storage_dir=storage_dir_from_uuid(root_uuid),
        analysis_mode=ANALYSIS_MODE_ANALYSIS)
    root.initialize_storage()
    return root

@pytest.fixture
def unlogged():
    """Drops every log record during the test, for a test whose records name a file that is not
    UTF-8: pytest-xdist cannot send the controller a report whose captured log holds one."""
    logging.disable(logging.CRITICAL)
    try:
        yield
    finally:
        logging.disable(logging.NOTSET)

@pytest.fixture
def declare_integration(monkeypatch):
    """Replaces the integrations apply_integration_hooks() reads with the ones declared here, so a test
    does not see the integrations installed in this checkout. Takes the integration's name and its
    integration_<name>: hooks (api_router=, gui_blueprint=)."""
    declared: list[IntegrationConfig] = []
    monkeypatch.setattr("saq.integration.integration_loader.get_config",
                        lambda: SimpleNamespace(integrations=declared))

    def _declare(name: str, enabled: bool = True, **hooks: str | None):
        declared.append(IntegrationConfig(name=name, description=name, enabled=enabled,
                                          python_module=f"{name}_package", **hooks))

    return _declare


@pytest.fixture
def api_server():
    api_server_process = start_api_server()
    yield
    stop_api_server(api_server_process)

@pytest.fixture
def mock_api_call(monkeypatch):
    """Sends ace_api's requests to the API v2 app in-process instead of over the network.

    Only the transport is replaced: the request is built from the same arguments, sent to the
    path the real server routes (``/api/v2/...``), and the answer comes back as a
    ``requests.Response`` that has gone through ``raise_for_status()``, as ``_execute_api_call``
    returns it.

    The request is driven through ``aceapi_v2.sync.run_async`` so it runs on the same persistent
    background event loop that the cached async SQLAlchemy engine is bound to. The synchronous
    ``fastapi.testclient.TestClient`` would spin up a new loop per instance and hit "Future
    attached to a different loop" against the cached engine.
    """
    # local: ace_api and the v2 app pull in the whole API layer, which most tests never load
    from tests.aceapi_v2.conftest import v2_app
    import ace_api
    from fastapi import FastAPI
    from httpx import ASGITransport, AsyncClient
    from aceapi_v2.sync import run_async

    # the API server (tests/saq/helpers.py::execute_api_server) mounts the v2 app the same way
    server = FastAPI()
    server.mount("/api/v2", v2_app())

    def mock_execute_api_call(command,
                        method=ace_api.METHOD_GET,
                        remote_host=None,
                        ssl_verification=None,
                        disable_ssl_verification=False,
                        api_key=None,
                        stream=False,
                        data=None,
                        json=None,
                        files=None,
                        params=None,
                        proxies=None,
                        timeout=None):

        if api_key is None:
            api_key = ace_api.default_api_key
            if api_key is None:
                api_key = os.environ.get("ACE_API_KEY", None)

        if method == ace_api.METHOD_GET:
            method_name = "GET"
        elif method == ace_api.METHOD_PUT:
            method_name = "PUT"
        elif method == ace_api.METHOD_PATCH:
            method_name = "PATCH"
        else:
            method_name = "POST"

        kwargs = {}
        if params is not None:
            kwargs["params"] = params
        if data is not None:
            kwargs["data"] = data
        if json is not None:
            kwargs["json"] = json
        if files is not None:
            kwargs["files"] = files
        if api_key is not None:
            kwargs["headers"] = {"x-ace-auth": api_key}

        async def _send():
            async with AsyncClient(transport=ASGITransport(app=server), base_url="https://testserver") as client:
                return await client.request(method_name, f"/api/{command}", **kwargs)

        answer = run_async(_send())

        response = requests.Response()
        response.status_code = answer.status_code
        response.reason = answer.reason_phrase
        response.headers.update(answer.headers)
        response.url = str(answer.url)
        response.encoding = answer.encoding
        response._content = answer.content
        # the body is already read, so iter_content() serves it from _content
        response._content_consumed = True
        response.raise_for_status()
        return response

    monkeypatch.setattr(ace_api, "_execute_api_call", mock_execute_api_call)

#
# for integrations we need to update the PYTHONPATH
# but it needs to be done dynamically based on available integrations
# this hook runs before the tests are collected and updates the PYTHONPATH
# for all available (enabled) integrations
#
# NOTE the initialization routines also do this but they execute after tests are collected
#

def pytest_sessionstart(session):
    global INTEGRATION_DIRS

    # the integrations are found under SAQ_HOME, which nothing has applied yet: without this they come from the
    # default /opt/ace, which a worktree's run would import ahead of its own
    initialize_base_dir()
    INTEGRATION_DIRS = [Path(os.path.abspath(dir_path)) for dir_path in get_valid_integration_dirs()]
    for dir_path in INTEGRATION_DIRS:
        load_integration_component_src(str(dir_path))

    add_integration_warning_filters(session.config, INTEGRATION_DIRS)

INTEGRATION_WARNING_FILTERS = os.path.join("tests", "filterwarnings.txt")

def add_integration_warning_filters(config, integration_dirs: list[Path]):
    """Adds each integration's tests/filterwarnings.txt (one pytest filterwarnings entry per line, #
    comments) to the run's filters. Core tests import integration code too, so a filter in an
    integration's conftest.py, which loads only when that integration's tests are collected, misses
    them. Added at session start, before collection, so it also covers what collection imports."""
    for integration_dir in integration_dirs:
        path = integration_dir / INTEGRATION_WARNING_FILTERS
        if not path.is_file():
            continue

        for line in path.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                config.addinivalue_line("filterwarnings", line)

# the integration directories as discovery finds them (a directory with an integration.md, at any depth),
# set when the session starts, before anything is collected
INTEGRATION_DIRS: Optional[list[Path]] = None

def pytest_ignore_collect(collection_path, config):
    """Under integrations/, collects only what is in an integration directory or on the way to one. A
    repository there that holds several integrations can carry other things beside them, such as a
    standalone project whose tests run in an image of its own, with dependencies /venv does not have."""
    if INTEGRATION_DIRS is None:
        return None

    integrations_dir = Path(os.path.abspath(get_integration_base_dir()))
    path = Path(os.path.abspath(collection_path))
    if path == integrations_dir or not path.is_relative_to(integrations_dir):
        return None

    for integration_dir in INTEGRATION_DIRS:
        if path.is_relative_to(integration_dir):
            return None
        if path.is_dir() and integration_dir.is_relative_to(path):
            return None

    return True

#
# one *run* of the test suite at a time per container and per checkout: a run may spread over
# pytest-xdist workers (each one its own databases, data directory, ports and log file, keyed
# by its slot -- see tests/unittest_session.py), but two runs in one container run it out of
# memory and take the same ports, two runs of one checkout would collide on the slot's data
# directory and Qdrant collections, and the stale-database sweep below is only safe when
# nothing else is provisioning. a lock that a second run in the container waits for, and a
# marker file that refuses a second run of the checkout from another container, make that
# constraint mechanical instead of a rule people remember; see tests/session_lock.py. under
# xdist the controller takes both and the workers ride on them.
#

# True only if *this* process holds the run lock and the marker. pytest_unconfigure runs even when
# pytest_configure raised, so without this a blocked session would delete the live session's marker.
SESSION_LOCK_HELD = False

def pytest_configure(config):
    global SESSION_LOCK_HELD

    if unittest_session.is_xdist_worker(config):
        # the controller holds the lock for the whole run and has already swept
        return

    # before the lock, which is taken in SAQ_HOME
    mismatch = unittest_session.get_checkout_mismatch(os.path.dirname(saq.__file__))
    if mismatch:
        raise pytest.UsageError(mismatch)

    try:
        session_lock.acquire_run()
    except session_lock.SessionLockError as e:
        # UsageError exits before collection, before any database access and before the
        # data directory wipe, and prints the message without a traceback
        raise pytest.UsageError(str(e))

    SESSION_LOCK_HELD = True

    if config.option.collectonly:
        return

    # a credential problem is reported once, here, rather than by every xdist worker
    try:
        with superuser_connection():
            pass
    except Exception as e:
        raise pytest.UsageError(
            f"the test suite needs the database superuser to provision its databases: {e}\n"
            "ACE_SUPERUSER_DB_USER_PASSWORD or /auth/passwords/ace-superuser must hold its password "
            "and ACE_DB_HOST must name the primary database server")

    # xdist starts its workers from pytest_sessionstart, after every pytest_configure has
    # run, so nothing of this run has provisioned yet: every registry record is stale.
    # logging is not configured at this point, hence stderr.
    try:
        dropped = unittest_database.sweep_stale()
    except Exception as e:
        sys.stderr.write(f"WARNING: unable to sweep stale unittest databases: {e}\n")
    else:
        if dropped:
            sys.stderr.write(f"dropped stale unittest databases left behind by an earlier run: {', '.join(dropped)}\n")

def pytest_unconfigure(config):
    global SESSION_LOCK_HELD

    try:
        # normally already done by the global_setup finalizer; this catches a session that
        # died between provisioning and that finalizer running. a no-op in the xdist
        # controller, which never provisions.
        unittest_database.drop_current()
    finally:
        if SESSION_LOCK_HELD:
            session_lock.release_run()
            SESSION_LOCK_HELD = False

