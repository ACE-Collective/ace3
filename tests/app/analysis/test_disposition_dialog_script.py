"""What the disposition dialog's Save and Remediate button shows (remediation.js, selection_guard.js).

The button submits the dialog's form like Save, with remediate=1 (tests/app/analysis/views/edit/
test_disposition.py covers what the server then does). Before that, the dialog shows it only for a
tp disposition of alerts with email to remediate, with how many emails it would remove. That
happens in the browser, and the suite drives no browser, so these run the real scripts in node over
a fake page (disposition_dialog_harness.js) and assert on the count requests and the button. node
is part of the ACE image.
"""

import json
import pathlib
import subprocess

import pytest

pytestmark = pytest.mark.unit

HARNESS = pathlib.Path(__file__).with_name("disposition_dialog_harness.js")
PREVIEW = "/remediation/alert-email-removals/preview"
USER = 1
OTHER = 7


def _alert(uuid: str, owner_id: int | None = None, frozen: bool = False) -> dict:
    return {"uuid": uuid, "queue": "default", "owner_id": owner_id, "owner_name": "other" if owner_id else "",
            "owner_enabled": owner_id is not None, "disposition": "SIMULATED" if frozen else "", "frozen": frozen}


def _run(*steps: dict, **scenario) -> dict:
    # the alert page's guard holds its one alert, so Save is enabled
    scenario.setdefault("guard", {"user_id": USER, "alerts": [_alert("a1")]})
    result = subprocess.run(["node", str(HARNESS)], input=json.dumps({**scenario, "steps": list(steps)}),
                            capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


TP = {"disposition": "tp"}


def _button(shown: dict) -> tuple:
    return shown["visible"], shown["disabled"], shown["count"]


class TestTheCount:
    """The alert page asks how many emails the button would remove for its alert."""

    def test_it_shows_how_many_emails_it_would_remove(self):
        shown = _run(TP, {"load": ["a1"], "remediable": True}, {"answer": 0, "emails": 37})

        assert shown["requests"] == [{"url": PREVIEW, "alert_uuids": ["a1"]}]
        assert _button(shown) == (True, False, "(37 emails)")

    def test_one_email(self):
        shown = _run(TP, {"load": ["a1"], "remediable": True}, {"answer": 0, "emails": 1})

        assert shown["count"] == "(1 email)"

    def test_it_is_disabled_until_the_count_arrives(self):
        shown = _run(TP, {"load": ["a1"], "remediable": True})

        assert _button(shown) == (True, True, "(counting emails...)")

    def test_with_nothing_left_to_remove_it_is_disabled(self):
        shown = _run(TP, {"load": ["a1"], "remediable": True}, {"answer": 0, "emails": 0})

        assert _button(shown) == (True, True, "(nothing left to remove)")

    def test_without_the_count_it_still_works(self):
        # the server finds the emails itself
        shown = _run(TP, {"load": ["a1"], "remediable": True}, {"fail": 0})

        assert _button(shown) == (True, False, "(email count unavailable)")

    def test_a_reply_for_an_earlier_opening_is_ignored(self):
        shown = _run(TP, {"load": ["a1"], "remediable": True}, {"load": ["a1"], "remediable": True},
                     {"answer": 1, "emails": 2}, {"answer": 0, "emails": 99})

        assert shown["count"] == "(2 emails)"

    def test_an_alert_without_email_asks_nothing(self):
        shown = _run(TP, {"load": ["a1"], "remediable": False})

        assert shown["requests"] == []
        assert shown["visible"] is False


class TestWhenItShows:
    @pytest.mark.parametrize("disposition", ["fp", None])
    def test_only_for_a_tp_disposition(self, disposition):
        shown = _run({"load": ["a1"], "remediable": True}, {"answer": 0, "emails": 3}, {"disposition": disposition})

        assert shown["visible"] is False

    def test_choosing_a_tp_disposition_shows_it(self):
        shown = _run({"disposition": "fp"}, {"load": ["a1"], "remediable": True}, {"answer": 0, "emails": 3}, TP)

        assert _button(shown) == (True, False, "(3 emails)")

    def test_it_follows_save(self):
        # the selection guard disables Save when the disposition would change nothing
        shown = _run(TP, {"load": ["a1"], "remediable": True}, {"answer": 0, "emails": 3}, {"save_disabled": True})

        assert shown["disabled"] is True


class TestTheAlertsItCounts:
    """On the manage page it counts the email of the alerts the disposition changes."""

    GUARD = {"user_id": USER,
             "alerts": [_alert("mine", USER), _alert("unowned"), _alert("theirs", OTHER), _alert("test", frozen=True)]}
    EVERY_ROW = ["mine", "unowned", "theirs", "test"]

    def test_alerts_left_alone_are_not_counted(self):
        shown = _run(TP, {"load_selection": True, "force": True}, guard=self.GUARD, remediable=self.EVERY_ROW)

        assert shown["applied"] == ["mine", "unowned"]
        assert shown["requests"] == [{"url": PREVIEW, "alert_uuids": ["mine", "unowned"]}]

    def test_taking_alerts_from_their_owner_counts_them_again(self):
        shown = _run(TP, {"load_selection": True, "force": True}, {"take": OTHER}, {"load_selection": True},
                     guard=self.GUARD, remediable=self.EVERY_ROW)

        assert [request["alert_uuids"] for request in shown["requests"]] == [
            ["mine", "unowned"], ["mine", "unowned", "theirs"]]

    def test_the_same_alerts_are_not_counted_twice_until_the_dialog_opens_again(self):
        shown = _run(TP, {"load_selection": True, "force": True}, {"load_selection": True},
                     {"load_selection": True, "force": True}, guard=self.GUARD, remediable=self.EVERY_ROW)

        assert len(shown["requests"]) == 2

    def test_only_alerts_left_alone_have_email(self):
        shown = _run(TP, {"load_selection": True, "force": True}, guard=self.GUARD, remediable=["theirs", "test"])

        assert shown["requests"] == []
        assert shown["visible"] is False
