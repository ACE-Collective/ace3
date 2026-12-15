import logging
import os
import runpy

import pytest

import aceapi_ai.application
import aceapi_ai.startup_checks
import saq.environment

pytestmark = pytest.mark.unit

ENTRYPOINT = os.path.join(os.path.dirname(__file__), "..", "..", "api_ai_uvicorn.py")


@pytest.fixture
def entrypoint(monkeypatch):
    # the test process is initialized already; the entrypoint's own init would redo it for real
    monkeypatch.setattr(saq.environment, "initialize_environment", lambda **kwargs: None)
    return lambda: runpy.run_path(ENTRYPOINT)


def _refusal_records(caplog) -> list[logging.LogRecord]:
    return [r for r in caplog.records if r.getMessage().startswith("AI API failed to start")]


@pytest.mark.parametrize("target, attribute", [
    (aceapi_ai.startup_checks, "run_startup_checks"),
    (aceapi_ai.application, "create_app"),
])
def test_startup_failure_is_logged_at_error(entrypoint, monkeypatch, caplog, target, attribute):
    # the worker dies at import and uvicorn respawns it; stderr, where the traceback would
    # otherwise go, is not shipped, so this record is the only trace the failure leaves
    def fail(*args, **kwargs):
        raise RuntimeError("AI API custody checks failed, refusing to start:\n  - SAQ_ENC is set")

    monkeypatch.setattr(target, attribute, fail)

    with caplog.at_level(logging.ERROR), pytest.raises(RuntimeError) as raised:
        entrypoint()

    records = _refusal_records(caplog)
    assert len(records) == 1
    assert records[0].levelno == logging.ERROR
    assert "SAQ_ENC is set" in records[0].getMessage()
    assert records[0].exc_info[1] is raised.value


def test_successful_start_logs_no_error(entrypoint, monkeypatch, caplog):
    monkeypatch.setattr(aceapi_ai.startup_checks, "run_startup_checks", lambda: None)

    with caplog.at_level(logging.ERROR):
        namespace = entrypoint()

    assert namespace["application"] is not None
    assert _refusal_records(caplog) == []
