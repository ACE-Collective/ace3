"""What the alert page's poll does to the page (check_alert_meta() in saq_analysis.js).

Every few seconds the page reads GET /api/v2/alerts/{uuid}/meta (tests/aceapi_v2/alerts/test_meta.py
covers the endpoint) and updates the header's Status, Owner and Disposition rows in place, flashing
each one it changes, and shows the "this alert has changed" banner when the version moves. That
happens in the browser, and the suite drives no browser, so these run the real script in node over a
fake page (alert_meta_poll_harness.js). node is part of the ACE image.
"""

import json
import pathlib
import subprocess

import pytest

pytestmark = pytest.mark.unit

HARNESS = pathlib.Path(__file__).with_name("alert_meta_poll_harness.js")

# an open, unowned, completed alert, as analysis/alert.html renders it
PAGE = {"version": "v1", "status": "Completed", "is_locked": False, "owner_id": None, "disposition": "OPEN"}
UNCHANGED = {"version": "v1", "status": "Completed", "is_locked": False, "owner_id": None, "owner_name": None,
             "owner_time": None, "disposition": "OPEN", "disposition_user_name": None, "disposition_time": None}


def _poll(**changes) -> dict:
    return {**UNCHANGED, **changes}


def _run(*polls: dict, root_view: bool = True, page: dict | None = None) -> dict:
    scenario = {"root_view": root_view, "page": page or PAGE, "polls": list(polls)}
    result = subprocess.run(["node", str(HARNESS)], input=json.dumps(scenario),
                            capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


TAKEN = {"version": "v2", "owner_id": 1, "owner_name": "ace", "owner_time": "2026-03-30T12:00:00.123456Z"}
DISPOSITIONED = {"version": "v3", "disposition": "FALSE_POSITIVE", "disposition_user_name": "ace",
                 "disposition_time": "2026-03-30T12:05:00Z"}


def test_a_poll_that_changes_nothing_changes_nothing():
    shown = _run(_poll())

    assert shown["banner_hidden"] is True
    assert shown["owner_row"]["hidden"] is True
    assert shown["disposition_row"]["hidden"] is True
    assert not any(shown[cell]["flashed"] for cell in ("status", "owner", "disposition"))


def test_a_lock_shows_in_the_status_cell():
    shown = _run(_poll(version="v2", is_locked=True, status="Analyzing (engine-1)"))

    assert "Analyzing (engine-1)" in shown["status"]["html"]
    assert "locked actions are disabled" in shown["status"]["html"]
    assert shown["status"]["flashed"] is True


def test_taking_the_alert_shows_the_owner_row():
    shown = _run(_poll(**TAKEN))

    assert shown["owner_row"]["hidden"] is False
    assert shown["owner"]["html"] == "ace @ 2026-03-30 12:00:00 UTC"
    assert shown["owner"]["flashed"] is True
    assert shown["modal"] == "show"
    assert shown["owner_id"] == 1


def test_releasing_the_alert_hides_the_owner_row():
    shown = _run(_poll(**TAKEN), _poll(version="v3"))

    assert shown["owner_row"]["hidden"] is True
    assert shown["owner"]["html"] == ""
    assert shown["owner"]["flashed"] is True
    assert shown["owner_id"] is None


def test_releasing_the_alert_asks_nothing():
    page = {**PAGE, "owner_id": 1, "owner_name": "ace", "owner_text": "ace @ 2026-03-30 12:00:00"}

    shown = _run(_poll(version="v2"), page=page)

    assert shown["modal"] is None


def test_a_disposition_shows_the_disposition_row():
    shown = _run(_poll(**DISPOSITIONED))

    assert shown["disposition_row"]["hidden"] is False
    assert shown["disposition"]["html"] == "<b>FALSE_POSITIVE</b> by ace @ 2026-03-30 12:05:00 UTC"
    assert shown["disposition"]["flashed"] is True
    assert shown["disposition_global"] == "FALSE_POSITIVE"


def test_reopening_the_alert_hides_the_disposition_row():
    shown = _run(_poll(**DISPOSITIONED), _poll(version="v4"))

    assert shown["disposition_row"]["hidden"] is True
    assert shown["disposition"]["html"] == ""


def test_names_are_escaped():
    shown = _run(_poll(**{**TAKEN, "owner_name": "<img src=x>"}),
                 _poll(**{**DISPOSITIONED, "owner_id": 1, "owner_name": "<img src=x>",
                          "disposition_user_name": "<img src=x>"}))

    assert "<img" not in shown["owner"]["html"]
    assert "<img" not in shown["disposition"]["html"]


def test_any_change_shows_the_banner():
    shown = _run(_poll(**TAKEN))

    assert shown["banner_hidden"] is False


def test_a_sub_analysis_view_still_sees_the_alert_taken():
    # a sub-analysis view has the banner and the ownership dialog but no header table, and so
    # neither current_alert_is_locked nor current_alert_status
    shown = _run(_poll(**TAKEN), root_view=False)

    assert shown["logged"] == []
    assert shown["banner_hidden"] is False
    assert shown["modal"] == "show"
    assert shown["owner"] is None
