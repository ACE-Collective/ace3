"""What the Signatures -> Tuning page's script (app/static/js/signatures_tuning.js) shows.

The page is a shell over /api/v2/signatures/tuning, so what a reader sees is decided in the
browser: which requests get a Withdraw button, what a reader without alert:read gets, what a
withdrawal asks the API for. The suite drives no browser, so these run the real script and the
real ace_api.js in node over a fake page (tuning_page_harness.js) and assert on what the script
put in the page and on the calls it made. node is part of the ACE image.
"""

import json
import pathlib
import subprocess

import pytest

pytestmark = pytest.mark.unit

HARNESS = pathlib.Path(__file__).with_name("tuning_page_harness.js")
API = "/api/v2/signatures/tuning"
SIGNATURE = "aaaaaaaa-7777-4777-8777-aaaaaaaaaaaa"
ALERT_ONE = "11111111-1111-4111-8111-111111111111"
ALERT_TWO = "22222222-2222-4222-8222-222222222222"
MARKUP = '<img src=x onerror="alert(1)">'

REQUESTS_URL = f"{API}/items/7/requests?limit=100"


def _item(**changes) -> dict:
    item = {
        "id": 7, "signature_uuid": SIGNATURE, "signature_family": "yara", "state": "in_progress",
        "opened_at": "2026-11-01T08:00:00", "last_requested_at": "2026-11-03T09:30:00.123456",
        "updated_at": "2026-11-03T09:30:00", "closed_at": None, "closed_by": None,
        "live_requests": 2, "total_requests": 3, "versions": ["v1", "v2"],
        "resolution_version": None, "resolution_comment": None,
    }
    item.update(changes)
    return item


def _request(request_id: int, alert_uuid: str | None, **changes) -> dict:
    request = {
        "id": request_id, "alert_uuid": alert_uuid, "signature_version": "v1", "requested_by": "analyst",
        "requested_at": "2026-11-02T10:00:00", "comment": "noise", "monitor": None, "monitor_reference": None,
        "live": True, "can_withdraw": False,
    }
    request.update(changes)
    return request


def _answer(method: str, url: str, body, status: int = 200) -> dict:
    return {"method": method, "url": url, "status": status, "body": body}


def _requests_page(*requests: dict, next_cursor: str | None = None) -> dict:
    return _answer("GET", REQUESTS_URL, {"data": list(requests), "next_cursor": next_cursor})


def _run(*actions: str, item: dict | None = None, responses: list[dict] | None = None,
         can_read_alerts: bool = True) -> dict:
    scenario = {
        "dataset": {"api": API, "screen": "signature_tuning", "alertUrl": "/analysis", "tz": "UTC",
                    "canReadAlerts": "true" if can_read_alerts else "false"},
        "item": item or _item(),
        "responses": responses or [],
        "actions": list(actions),
    }
    result = subprocess.run(["node", str(HARNESS)], input=json.dumps(scenario), capture_output=True, text=True,
                            timeout=60)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


class TestList:
    def test_the_list_is_the_items_listing_on_the_tuning_screen(self):
        shown = _run()["list"]

        assert (shown["api"], shown["screen"], shown["tz"]) == ("/signatures/tuning/items", "signature_tuning", "UTC")
        assert shown["exports"] == ["csv", "ndjson"]
        # the list is drawn in the element the template gives the id tuning_list
        assert shown["root_is_list"] is True

    def test_a_row_shows_an_open_item(self):
        assert _run()["list"]["row"] == {
            "Signature": SIGNATURE, "Family": "yara", "State": "in progress", "Live": "2", "Requests": "3",
            "Last requested": "2026-11-03 09:30:00", "Closed": "", "Version": "", "Comment": "",
        }

    def test_a_row_shows_what_became_of_a_closed_item(self):
        row = _run(item=_item(state="tuned", closed_at="2026-11-05T12:00:00", resolution_version="4f2a9c1",
                              resolution_comment="narrowed the string"))["list"]["row"]

        assert (row["State"], row["Closed"], row["Version"], row["Comment"]) == (
            "tuned", "2026-11-05 12:00:00", "4f2a9c1", "narrowed the string")


class TestRequests:
    def test_opening_a_row_lists_its_requests(self):
        shown = _run("open", responses=[_requests_page(
            _request(11, ALERT_ONE),
            _request(12, ALERT_TWO, signature_version="v2", requested_by=None, comment=None, live=False))])

        assert shown["modal_shown"] is True
        assert shown["title"] == f"Tuning requests for {SIGNATURE}"
        assert shown["calls"] == [["GET", REQUESTS_URL]]
        assert [request["cells"] for request in shown["requests"]] == [
            [ALERT_ONE, "v1", "analyst", "2026-11-02 10:00:00", "noise", "live", ""],
            [ALERT_TWO, "v2", "a deleted user", "2026-11-02 10:00:00", "", "not live", ""],
        ]
        assert [request["alert_href"] for request in shown["requests"]] == [
            f"/analysis?direct={ALERT_ONE}", f"/analysis?direct={ALERT_TWO}"]
        assert (shown["notes"], shown["errors"]) == ([], [])

    def test_the_items_counts_are_shown_with_its_requests(self):
        summary = _run("open", responses=[_requests_page()])["summary"]

        assert summary == {
            "Family": "yara", "State": "in progress", "Requests": "2 live of 3", "Versions requested": "v1, v2",
            "Opened": "2026-11-01 08:00:00 UTC", "Last requested": "2026-11-03 09:30:00 UTC",
        }

    def test_a_closed_item_shows_how_it_was_closed(self):
        summary = _run("open", responses=[_requests_page()], item=_item(
            state="tuned", closed_at="2026-11-05T12:00:00", closed_by="tuner", resolution_version="4f2a9c1",
            resolution_comment="narrowed the string"))["summary"]

        assert (summary["State"], summary["Closed"], summary["Tuned at version"], summary["Comment"]) == (
            "tuned", "2026-11-05 12:00:00 UTC by tuner", "4f2a9c1", "narrowed the string")

    def test_a_monitors_request_names_its_monitor_and_reference_instead_of_an_alert(self):
        evidence = "row count fell 90%\nexpected 1200, saw 118"
        shown = _run("open", responses=[_requests_page(
            _request(11, ALERT_ONE),
            _request(12, None, monitor="data_health", monitor_reference="splunk:proxy:2026-11-02", comment=evidence,
                     requested_by=None, live=False))])

        mine, monitors = shown["requests"]
        assert (mine["source"], mine["alert_href"]) == ([ALERT_ONE], f"/analysis?direct={ALERT_ONE}")
        assert (monitors["source"], monitors["alert_href"]) == (["data_health", "splunk:proxy:2026-11-02"], None)
        # the evidence keeps its lines: placed as text, in a cell that shows line breaks
        assert monitors["cells"][4] == evidence
        assert "comment-text" in monitors["comment_class"].split()
        assert monitors["cells"][5] == "not live"

    def test_a_monitors_markup_is_placed_as_text(self):
        shown = _run("open", responses=[_requests_page(
            _request(12, None, monitor=MARKUP, monitor_reference=MARKUP, comment=f"line one\n{MARKUP}"))])

        assert shown["requests"][0]["source"] == [MARKUP, MARKUP]
        assert shown["requests"][0]["cells"][4] == f"line one\n{MARKUP}"
        assert "IMG" not in shown["tags"]

    def test_withdraw_is_offered_only_on_the_requests_the_api_says_may_be_withdrawn(self):
        shown = _run("open", responses=[_requests_page(
            _request(11, ALERT_ONE, can_withdraw=False), _request(12, ALERT_TWO, can_withdraw=True))])

        assert [(request["cells"][0], request["withdraw"]) for request in shown["requests"]] == [
            (ALERT_ONE, False), (ALERT_TWO, True)]

    def test_without_alert_read_the_counts_and_a_note_are_shown(self):
        shown = _run("open", can_read_alerts=False)

        # the API refuses the request list without alert:read, so the page never asks for it
        assert shown["calls"] == []
        assert shown["summary"]["Requests"] == "2 live of 3"
        assert shown["notes"] == [
            "Listing a signature's requests needs the alert:read permission, which you do not have."]
        assert (shown["requests"], shown["errors"]) == ([], [])

    def test_more_requests_are_fetched_by_cursor(self):
        shown = _run("open", "more", responses=[
            _requests_page(_request(11, ALERT_ONE), next_cursor="abc"),
            _answer("GET", f"{REQUESTS_URL}&cursor=abc", {"data": [_request(12, ALERT_TWO)], "next_cursor": None})])

        assert [request["cells"][0] for request in shown["requests"]] == [ALERT_ONE, ALERT_TWO]
        assert shown["more"] is False

    def test_a_first_page_with_more_to_come_offers_more(self):
        shown = _run("open", responses=[_requests_page(_request(11, ALERT_ONE), next_cursor="abc")])

        assert shown["more"] is True

    def test_a_request_list_that_fails_to_load_is_reported(self):
        shown = _run("open", responses=[_answer("GET", REQUESTS_URL, {"detail": "the database is away"}, status=500)])

        assert shown["errors"] == ["Unable to load the requests: the database is away"]
        assert shown["requests"] == []

    def test_analyst_text_is_placed_as_text(self):
        # the harness fails the run if the script sets innerHTML; markup placed as text makes no element
        shown = _run("open", item=_item(state="declined", closed_at="2026-11-05T12:00:00", resolution_comment=MARKUP),
                     responses=[_requests_page(_request(11, ALERT_ONE, comment=MARKUP, requested_by=MARKUP,
                                                        signature_version=MARKUP))])

        assert shown["list"]["row"]["Comment"] == MARKUP
        assert shown["summary"]["Comment"] == MARKUP
        assert shown["requests"][0]["cells"][1:5] == [MARKUP, MARKUP, "2026-11-02 10:00:00", MARKUP]
        assert "IMG" not in shown["tags"]


class TestWithdraw:
    def test_withdrawing_deletes_the_request_and_refreshes_the_item(self):
        shown = _run("open", f"withdraw {ALERT_TWO}", responses=[
            _requests_page(_request(11, ALERT_ONE), _request(12, ALERT_TWO, can_withdraw=True)),
            _answer("DELETE", f"{API}/requests/12", _item(live_requests=1, total_requests=2)),
            _requests_page(_request(11, ALERT_ONE))])

        assert shown["calls"] == [["GET", REQUESTS_URL], ["DELETE", f"{API}/requests/12"], ["GET", REQUESTS_URL]]
        # the item's counts are the ones the API returned, its requests are read again, and so is the list
        assert shown["summary"]["Requests"] == "1 live of 2"
        assert [request["cells"][0] for request in shown["requests"]] == [ALERT_ONE]
        assert shown["refreshes"] == 1
        assert shown["errors"] == []

    def test_withdrawing_the_last_request_shows_the_item_declined(self):
        shown = _run("open", f"withdraw {ALERT_ONE}", responses=[
            _requests_page(_request(11, ALERT_ONE, can_withdraw=True)),
            _answer("DELETE", f"{API}/requests/11", _item(
                state="declined", live_requests=0, total_requests=0, closed_at="2026-11-06T07:00:00",
                closed_by="analyst", resolution_comment="all requests withdrawn")),
            _requests_page()])

        assert (shown["summary"]["State"], shown["summary"]["Comment"]) == ("declined", "all requests withdrawn")
        assert shown["requests"] == []

    def test_a_refused_withdrawal_shows_the_apis_message_and_changes_nothing(self):
        refusal = "signature tuning item 7 is closed"
        shown = _run("open", f"withdraw {ALERT_ONE}", responses=[
            _requests_page(_request(11, ALERT_ONE, can_withdraw=True)),
            _answer("DELETE", f"{API}/requests/11", {"detail": refusal}, status=409)])

        assert shown["errors"] == [f"Not withdrawn: {refusal}"]
        assert shown["calls"] == [["GET", REQUESTS_URL], ["DELETE", f"{API}/requests/11"]]
        assert [(request["cells"][0], request["withdraw"], request["withdraw_disabled"])
                for request in shown["requests"]] == [(ALERT_ONE, True, False)]
        assert shown["refreshes"] == 0
