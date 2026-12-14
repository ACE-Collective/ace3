"""What the disposition dialog's Save and Remediate does (remediation.js, selection_guard.js).

The button posts the dialog's form to set_disposition and then offers the remediation targets of
the alerts the disposition applies to. That happens in the browser, and the suite drives no
browser, so these run the real scripts in node over a fake page (disposition_dialog_harness.js)
and assert on the requests they made. node is part of the ACE image.
"""

import json
import pathlib
import subprocess

import pytest

pytestmark = pytest.mark.unit

HARNESS = pathlib.Path(__file__).with_name("disposition_dialog_harness.js")
ACTION = "/ace/analysis/set_disposition"
USER = 1
OTHER = 7
FORM = [["disposition", "FALSE_POSITIVE"], ["comment", "phish, removed"]]


def _alert(uuid: str, owner_id: int | None = None, frozen: bool = False) -> dict:
    return {"uuid": uuid, "queue": "default", "owner_id": owner_id, "owner_name": "other" if owner_id else "",
            "owner_enabled": owner_id is not None, "disposition": "SIMULATED" if frozen else "", "frozen": frozen}


def _run(**scenario) -> dict:
    result = subprocess.run(["node", str(HARNESS)], input=json.dumps(scenario), capture_output=True, text=True,
                            timeout=60)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


class TestRemediatingWhatTheDispositionAppliesTo:
    """On the manage page the targets offered are those of the alerts the disposition changes."""

    def _guard(self, take: list[int] | None = None) -> dict:
        return {"user_id": USER, "take": take or [],
                "alerts": [_alert("mine", USER), _alert("unowned"), _alert("theirs", OTHER), _alert("test", frozen=True)]}

    def test_alerts_left_alone_are_not_offered(self):
        shown = _run(guard=self._guard(), form=FORM, remediate={"selection": ["mine", "unowned", "theirs", "test"]})

        assert shown["applied"] == ["mine", "unowned"]
        assert shown["lookups"] == [{"url": "/remediation/targets/lookup", "alert_uuids": ["mine", "unowned"]}]
        # the disposition is still asked for every checked alert; the server leaves the same ones alone
        assert dict(shown["fetches"][0]["body"])["alert_uuids"] == "mine,unowned,theirs,test"

    def test_alerts_taken_from_their_owner_are_offered(self):
        shown = _run(guard=self._guard(take=[OTHER]), form=FORM,
                     remediate={"selection": ["mine", "unowned", "theirs", "test"]})

        assert shown["applied"] == ["mine", "unowned", "theirs"]
        assert shown["lookups"][0]["alert_uuids"] == ["mine", "unowned", "theirs"]
        assert dict(shown["fetches"][0]["body"])["take_owned"] == f"theirs:{OTHER}"

    def test_a_selection_the_disposition_leaves_alone_offers_nothing_to_click(self):
        shown = _run(guard={"user_id": USER, "alerts": [_alert("theirs", OTHER), _alert("test", frozen=True)]})

        assert shown["applied"] == []
        # Save is disabled, and Save and Remediate follows it (base.html)
        assert shown["save_disabled"] is True


class TestTheRequest:
    """Save and Remediate posts what Save posts."""

    def test_it_posts_the_dialogs_form_without_following_the_redirect(self):
        shown = _run(form=FORM + [["request_signature_tuning", "on"]], remediate={"alert_uuids": ["a1"]})

        assert len(shown["fetches"]) == 1
        fetch = shown["fetches"][0]
        assert (fetch["url"], fetch["method"], fetch["redirect"]) == (ACTION, "POST", "manual")
        # the comment under the name set_disposition reads, and the guard's take_owned
        assert fetch["body"] == [["disposition", "FALSE_POSITIVE"], ["comment", "phish, removed"],
                                 ["request_signature_tuning", "on"], ["take_owned", ""]]

    def test_extra_fields_are_added_to_the_form(self):
        shown = _run(form=FORM, remediate={"alert_uuids": ["a1", "a2"], "extra": {"alert_uuids": "a1,a2"}})

        assert dict(shown["fetches"][0]["body"])["alert_uuids"] == "a1,a2"

    def test_without_a_disposition_nothing_is_posted(self):
        shown = _run(form=[["comment", "no disposition picked"]], remediate={"alert_uuids": ["a1"]})

        assert shown["fetches"] == []
        assert shown["lookups"] == []
        assert shown["alerts"] == ["You must select a disposition."]


class TestTheAnswer:
    def test_the_redirect_opens_the_remediation_targets(self):
        shown = _run(form=FORM, remediate={"alert_uuids": ["a1"]})

        assert shown["lookups"] == [{"url": "/remediation/targets/lookup", "alert_uuids": ["a1"]}]
        assert ["#remediation-selection-modal", "show"] in shown["modals"]
        assert shown["alerts"] == []

    def test_an_error_answer_is_reported_and_offers_no_targets(self):
        shown = _run(form=FORM, remediate={"alert_uuids": ["a1"]},
                     response={"type": "basic", "ok": False, "status": 403, "body": "forbidden"})

        assert shown["alerts"] == ["Failed to set disposition: forbidden"]
        assert shown["lookups"] == []
        assert shown["reloads"] == 0

    def test_closing_the_targets_dialog_reloads_the_page(self):
        shown = _run(form=FORM, remediate={"alert_uuids": ["a1"]},
                     events=["#remediation-selection-modal hidden.bs.modal"])

        assert shown["reloads"] == 1

    def test_after_a_remediation_the_page_reloads_when_its_result_closes(self):
        # Remediate closes the selection and opens the result dialog: reloading then would lose it
        opened = _run(form=FORM, remediate={"alert_uuids": ["a1"]},
                      events=["#remediation-modal show.bs.modal", "#remediation-selection-modal hidden.bs.modal"])
        closed = _run(form=FORM, remediate={"alert_uuids": ["a1"]},
                      events=["#remediation-modal show.bs.modal", "#remediation-selection-modal hidden.bs.modal",
                              "#remediation-modal hidden.bs.modal"])

        assert (opened["reloads"], closed["reloads"]) == (0, 1)
