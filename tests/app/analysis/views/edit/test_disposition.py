import re
from types import SimpleNamespace

import pytest
from flask import url_for
from sqlalchemy import select
from unittest.mock import patch

from saq import signature_tuning
from saq.configuration.config import get_config
from saq.configuration.schema import DispositionConfig
from saq.constants import DISPOSITION_FALSE_POSITIVE, DISPOSITION_IGNORE, F_EMAIL_DELIVERY
from saq.disposition import get_selectable_dispositions
from saq.database.model import Alert, Comment, Remediation, SignatureTuningItem, SignatureTuningRequest, Workload
from saq.database.pool import get_db
from saq.database.util.user_management import add_user, delete_user
from saq.remediation.target import ObservableRemediationInterface, RemediationTarget, register_observable_remediation_interface
from tests.saq.helpers import (
    audit_actor_of,
    insert_alert,
    insert_alert_with_detections,
    insert_alert_with_email_targets,
    make_simulated,
    the_error_with_traceback,
)


@pytest.mark.integration
def test_set_disposition_single_alert_success(web_client):
    """Test successfully setting disposition for a single alert from analysis page."""
    # Create test alert
    alert = insert_alert()
    
    response = web_client.post(url_for("analysis.set_disposition"), data={
        "disposition": DISPOSITION_FALSE_POSITIVE,
        "comment": "Test disposition comment",
        "alert_uuid": alert.uuid
    })
    
    # Should redirect to analysis.index
    assert response.status_code == 302
    assert "analysis" in response.location
    
    # Verify disposition was set in database
    db = get_db()
    db.refresh(alert)
    assert alert.disposition == DISPOSITION_FALSE_POSITIVE
    assert alert.disposition_user_id is not None
    assert alert.disposition_time is not None
    
    # Verify comment was added
    comment = db.query(Comment).filter(
        Comment.uuid == alert.uuid,
        Comment.comment == "Test disposition comment"
    ).first()
    assert comment is not None


@pytest.mark.integration
def test_set_disposition_multiple_alerts_success(web_client):
    """Test successfully setting disposition for multiple alerts from manage page."""
    # Create test alerts
    alert1 = insert_alert()
    alert2 = insert_alert()
    alert3 = insert_alert()
    alert_uuids = f"{alert1.uuid},{alert2.uuid},{alert3.uuid}"
    
    response = web_client.post(url_for("analysis.set_disposition"), data={
        "disposition": DISPOSITION_FALSE_POSITIVE,
        "comment": "Bulk disposition test",
        "alert_uuids": alert_uuids
    })
    
    # Should redirect to analysis.manage
    assert response.status_code == 302
    assert "manage" in response.location
    
    # Verify all alerts have disposition set
    db = get_db()
    for alert in [alert1, alert2, alert3]:
        db.refresh(alert)
        assert alert.disposition == DISPOSITION_FALSE_POSITIVE
        assert alert.disposition_user_id is not None
        assert alert.disposition_time is not None
    
    # Verify comments were added to all alerts
    comments = db.query(Comment).filter(
        Comment.uuid.in_([alert1.uuid, alert2.uuid, alert3.uuid]),
        Comment.comment == "Bulk disposition test"
    ).all()
    assert len(comments) == 3


@pytest.mark.integration
def test_set_disposition_invalid_disposition(web_client):
    """Test setting an invalid disposition value."""
    alert = insert_alert()
    
    response = web_client.post(url_for("analysis.set_disposition"), data={
        "disposition": "INVALID_DISPOSITION",
        "alert_uuid": alert.uuid
    })
    
    # Should redirect to analysis.index with flash message
    assert response.status_code == 302
    assert "analysis" in response.location
    
    # Verify disposition was NOT set
    db = get_db()
    db.refresh(alert)
    assert alert.disposition != "INVALID_DISPOSITION"


@pytest.mark.integration
def test_set_disposition_no_uuids_provided(web_client):
    """Test setting disposition without providing any alert UUIDs."""
    response = web_client.post(url_for("analysis.set_disposition"), data={
        "disposition": DISPOSITION_FALSE_POSITIVE,
        "comment": "No UUIDs test"
    })
    
    # Should redirect to analysis.index with error message
    assert response.status_code == 302
    assert "analysis" in response.location


@pytest.mark.integration
def test_set_disposition_empty_comment_stripped(web_client):
    """Test that empty/whitespace comments are stripped properly."""
    alert = insert_alert()
    
    response = web_client.post(url_for("analysis.set_disposition"), data={
        "disposition": DISPOSITION_FALSE_POSITIVE,
        "comment": "   \n\t  ",  # Only whitespace
        "alert_uuid": alert.uuid
    })
    
    assert response.status_code == 302
    
    # Verify disposition was set
    db = get_db()
    db.refresh(alert)
    assert alert.disposition == DISPOSITION_FALSE_POSITIVE
    
    # Verify no comment was added (empty after stripping)
    comment = db.query(Comment).filter(Comment.uuid == alert.uuid).first()
    assert comment is None


@pytest.mark.integration
def test_set_disposition_ignore_no_workload(web_client):
    """Test that IGNORE disposition doesn't add alert back to workload."""
    alert = insert_alert()
    
    response = web_client.post(url_for("analysis.set_disposition"), data={
        "disposition": DISPOSITION_IGNORE,
        "alert_uuid": alert.uuid
    })
    
    assert response.status_code == 302
    
    # Verify disposition was set
    db = get_db()
    db.refresh(alert)
    assert alert.disposition == DISPOSITION_IGNORE
    
    # Verify no workload entry was created
    workload_entry = db.query(Workload).filter(
        Workload.uuid == alert.uuid
    ).first()
    assert workload_entry is None


@pytest.mark.integration
def test_set_disposition_non_ignore_adds_workload(web_client):
    """Test that non-IGNORE dispositions add alert back to workload."""
    alert = insert_alert()
    
    response = web_client.post(url_for("analysis.set_disposition"), data={
        "disposition": DISPOSITION_FALSE_POSITIVE,
        "alert_uuid": alert.uuid
    })
    
    assert response.status_code == 302
    
    # Verify disposition was set
    db = get_db()
    db.refresh(alert)
    assert alert.disposition == DISPOSITION_FALSE_POSITIVE
    
    # Verify workload entry was created
    workload_entry = db.query(Workload).filter(
        Workload.uuid == alert.uuid
    ).first()
    assert workload_entry is not None


@pytest.mark.integration
def test_set_disposition_session_cleanup_on_manage(web_client):
    """Test that session 'checked' is cleared when coming from manage page."""
    alert = insert_alert()
    
    # Simulate having checked items in session
    with web_client.session_transaction() as sess:
        sess['checked'] = ['uuid1', 'uuid2', 'uuid3']
    
    response = web_client.post(url_for("analysis.set_disposition"), data={
        "disposition": DISPOSITION_FALSE_POSITIVE,
        "alert_uuids": alert.uuid
    })
    
    assert response.status_code == 302
    
    # Verify session was cleared
    with web_client.session_transaction() as sess:
        assert 'checked' not in sess


@pytest.mark.integration
def test_set_disposition_session_not_cleared_on_analysis(web_client):
    """Test that session 'checked' is NOT cleared when coming from analysis page."""
    alert = insert_alert()
    
    # Simulate having checked items in session
    with web_client.session_transaction() as sess:
        sess['checked'] = ['uuid1', 'uuid2', 'uuid3']
    
    response = web_client.post(url_for("analysis.set_disposition"), data={
        "disposition": DISPOSITION_FALSE_POSITIVE,
        "alert_uuid": alert.uuid  # Single alert (analysis page)
    })
    
    assert response.status_code == 302
    
    # Verify session was NOT cleared (analysis page doesn't clear it)
    with web_client.session_transaction() as sess:
        assert 'checked' in sess
        assert sess['checked'] == ['uuid1', 'uuid2', 'uuid3']


@pytest.mark.integration
@patch('app.analysis.views.edit.disposition.set_dispositions')
def test_set_disposition_database_error_handling(mock_set_dispositions, web_client, caplog):
    """Test error handling when database operation fails."""
    # Mock the set_dispositions function to raise an exception
    mock_set_dispositions.side_effect = Exception("Database connection failed")
    
    alert = insert_alert()
    
    with caplog.at_level('ERROR'):
        response = web_client.post(url_for("analysis.set_disposition"), data={
            "disposition": DISPOSITION_FALSE_POSITIVE,
            "alert_uuid": alert.uuid
        })
    
    # Should still redirect but with error flash message
    assert response.status_code == 302
    assert "analysis" in response.location
    
    # Verify the function was called
    mock_set_dispositions.assert_called_once()
    assert any(record.getMessage().startswith("unable to set disposition for 1 alerts") and record.exc_info
               for record in caplog.records)


@pytest.mark.integration
def test_set_disposition_special_characters_in_comment(web_client):
    """Test setting disposition with special characters in comment."""
    alert = insert_alert()
    special_comment = "Test with special chars: <script>alert('xss')</script> & ñoño 中文"
    
    response = web_client.post(url_for("analysis.set_disposition"), data={
        "disposition": DISPOSITION_FALSE_POSITIVE,
        "comment": special_comment,
        "alert_uuid": alert.uuid
    })
    
    assert response.status_code == 302
    
    # Verify comment was stored correctly
    db = get_db()
    comment = db.query(Comment).filter(Comment.uuid == alert.uuid).first()
    assert comment is not None
    assert comment.comment == special_comment


@pytest.mark.integration
def test_set_disposition_multiple_uuids_with_duplicates(web_client):
    """Test setting disposition with duplicate UUIDs in the list."""
    alert = insert_alert()
    # Include duplicate UUIDs
    alert_uuids = f"{alert.uuid},{alert.uuid},{alert.uuid}"
    
    response = web_client.post(url_for("analysis.set_disposition"), data={
        "disposition": DISPOSITION_FALSE_POSITIVE,
        "alert_uuids": alert_uuids
    })
    
    assert response.status_code == 302
    
    # Verify disposition was set (should handle duplicates gracefully)
    db = get_db()
    db.refresh(alert)
    assert alert.disposition == DISPOSITION_FALSE_POSITIVE


@pytest.mark.integration
def test_set_disposition_empty_uuid_list(web_client):
    """Test setting disposition with empty UUID list."""
    response = web_client.post(url_for("analysis.set_disposition"), data={
        "disposition": DISPOSITION_FALSE_POSITIVE,
        "alert_uuids": ""  # Empty string
    })
    
    # Should redirect with error
    assert response.status_code == 302
    assert "manage" in response.location


@pytest.mark.integration 
def test_set_disposition_all_valid_dispositions(web_client):
    """Test setting each disposition an analyst may set (SIMULATED is set only by ACE)."""
    dispositions = list(get_selectable_dispositions())
    alerts = [insert_alert() for _ in dispositions]

    for i, disposition in enumerate(dispositions):
        alert = alerts[i]
        response = web_client.post(url_for("analysis.set_disposition"), data={
            "disposition": disposition,
            "alert_uuid": alert.uuid
        })
        
        assert response.status_code == 302
        
        # Verify disposition was set correctly
        db = get_db()
        db.refresh(alert)
        assert alert.disposition == disposition


@pytest.mark.integration
def test_set_disposition_audit_logging(web_client, session_actor, caplog):
    """Test that disposition changes are properly audit logged."""
    alert = insert_alert()
    
    with caplog.at_level('INFO'):
        response = web_client.post(url_for("analysis.set_disposition"), data={
            "disposition": DISPOSITION_FALSE_POSITIVE,
            "comment": "Audit test comment",
            "alert_uuid": alert.uuid
        })
    
    assert response.status_code == 302
    
    # the batch line covers the whole request and is what existing Splunk
    # searches match on, so its wording must not drift
    batch_logs = [
        record for record in caplog.records
        if record.message.startswith('AUDIT: user ')
    ]
    assert len(batch_logs) == 1

    audit_log = batch_logs[0]
    assert DISPOSITION_FALSE_POSITIVE in audit_log.message
    assert alert.uuid in audit_log.message
    assert "Audit test comment" in audit_log.message
    assert (*audit_actor_of(audit_log), audit_log.alert_uuids, audit_log.disposition) == (
        *session_actor, [alert.uuid], DISPOSITION_FALSE_POSITIVE)

    # the per-alert line carries the fields in extra={}; it is the only record
    # that survives once an IGNORE'd alert is deleted
    per_alert_logs = [
        record for record in caplog.records
        if record.message == 'AUDIT: alert dispositioned'
    ]
    assert len(per_alert_logs) == 1
    assert per_alert_logs[0].alert_uuid == alert.uuid
    assert per_alert_logs[0].new_disposition == DISPOSITION_FALSE_POSITIVE
    assert per_alert_logs[0].disposition_comment == "Audit test comment"
    assert audit_actor_of(per_alert_logs[0]) == session_actor

@pytest.fixture
def other_analyst():
    """An analyst other than the logged-in one, who owns alerts."""
    user = add_user("jane_owner", "jane_owner@localhost", "Jane", "password")
    yield user
    delete_user("jane_owner")


def _owned_by(alert, user_id):
    db = get_db()
    db.query(Alert).filter(Alert.id == alert.id).update({Alert.owner_id: user_id})
    db.commit()


def _flashes(web_client) -> list[str]:
    with web_client.session_transaction() as sess:
        return [message for _category, message in sess.get("_flashes", [])]


@pytest.mark.integration
def test_set_disposition_leaves_alert_owned_by_another_alone(web_client, other_analyst):
    """A bulk disposition does not change alerts another analyst owns unless they are taken."""
    owned = insert_alert()
    _owned_by(owned, other_analyst.id)
    unowned = insert_alert()

    response = web_client.post(url_for("analysis.set_disposition"), data={
        "disposition": DISPOSITION_FALSE_POSITIVE,
        "alert_uuids": f"{owned.uuid},{unowned.uuid}",
    })

    assert response.status_code == 302
    db = get_db()
    db.expire_all()
    assert db.get(Alert, owned.id).disposition != DISPOSITION_FALSE_POSITIVE
    assert db.get(Alert, owned.id).owner_id == other_analyst.id
    assert db.get(Alert, unowned.id).disposition == DISPOSITION_FALSE_POSITIVE
    assert _flashes(web_client) == ["disposition set for 1 alerts; left 1 alert owned by Jane alone"]


@pytest.mark.integration
def test_set_disposition_leaves_a_simulated_alert_alone(web_client):
    """A SIMULATED alert's disposition can't be changed by hand, from the manage page or the
    alert page (docs/SVS_RUNS.md)."""
    simulated = insert_alert()
    make_simulated(simulated)
    other = insert_alert()

    response = web_client.post(url_for("analysis.set_disposition"), data={
        "disposition": DISPOSITION_FALSE_POSITIVE,
        "alert_uuids": f"{simulated.uuid},{other.uuid}",
    })

    assert response.status_code == 302
    db = get_db()
    db.expire_all()
    assert db.get(Alert, simulated.id).disposition == "SIMULATED"
    assert db.get(Alert, other.id).disposition == DISPOSITION_FALSE_POSITIVE
    assert _flashes(web_client) == [
        "disposition set for 1 alerts; left 1 SIMULATED alert alone (only ACE sets that disposition)"]


@pytest.mark.integration
def test_set_disposition_takes_confirmed_alert(web_client, analyst, other_analyst):
    """The take_owned field is the analyst agreeing to take the alert from its owner."""
    owned = insert_alert()
    _owned_by(owned, other_analyst.id)

    response = web_client.post(url_for("analysis.set_disposition"), data={
        "disposition": DISPOSITION_FALSE_POSITIVE,
        "alert_uuid": owned.uuid,
        "take_owned": f"{owned.uuid}:{other_analyst.id}",
    })

    assert response.status_code == 302
    db = get_db()
    db.expire_all()
    row = db.get(Alert, owned.id)
    assert row.disposition == DISPOSITION_FALSE_POSITIVE
    assert row.owner_id == analyst


@pytest.mark.integration
def test_set_disposition_rejects_a_disposition_analysts_may_not_set(web_client, monkeypatch):
    """analyst_selectable: false means only ACE sets it; the modal does not offer it and the
    server refuses it from an analyst."""
    monkeypatch.setitem(get_config().dispositions, "GRAYWARE",
                        DispositionConfig(rank=60, css="secondary", analyst_selectable=False))
    alert = insert_alert()

    response = web_client.post(url_for("analysis.set_disposition"), data={
        "disposition": "GRAYWARE",
        "alert_uuid": alert.uuid
    })

    assert response.status_code == 302
    db = get_db()
    db.refresh(alert)
    assert alert.disposition != "GRAYWARE"

    # and the disposition modal does not offer it
    page = web_client.get(url_for("analysis.index", direct=alert.uuid))
    assert page.status_code == 200
    html = page.get_data(as_text=True)
    assert 'id="option_GRAYWARE"' not in html
    assert 'id="option_DELIVERY"' in html


#
# the Request signature tuning checkbox (docs/SIGNATURE_TUNING.md)
#

TUNE_A = "aaaaaaaa-5555-4555-8555-aaaaaaaaaaaa"
TUNE_B = "bbbbbbbb-6666-4666-8666-bbbbbbbbbbbb"


def _tuning_requests() -> list[tuple[str, str, str | None]]:
    """(alert uuid, signature uuid, comment) of every tuning request."""
    db = get_db()
    db.expire_all()
    return sorted(db.execute(
        select(Alert.uuid, SignatureTuningRequest.signature_uuid, SignatureTuningRequest.comment)
        .join(Alert, Alert.id == SignatureTuningRequest.alert_id)).all())


def _open_items() -> list[str]:
    db = get_db()
    db.expire_all()
    return sorted(db.execute(select(SignatureTuningItem.signature_uuid)
                             .where(SignatureTuningItem.active.is_(True))).scalars())


def _tuning_alert(*signatures: str):
    return insert_alert_with_detections(
        [{"description": f"rule {signature}", "signature_uuid": signature} for signature in signatures])


@pytest.mark.integration
def test_fp_with_the_box_checked_requests_tuning_from_the_alert_page(web_client):
    alert = _tuning_alert(TUNE_A, TUNE_B)

    web_client.post(url_for("analysis.set_disposition"), data={
        "disposition": DISPOSITION_FALSE_POSITIVE, "alert_uuid": alert.uuid, "comment": "benign updater",
        "request_signature_tuning": "1"})

    assert _tuning_requests() == [(alert.uuid, TUNE_A, "benign updater"), (alert.uuid, TUNE_B, "benign updater")]
    assert _open_items() == [TUNE_A, TUNE_B]
    assert _flashes(web_client) == ["disposition set for 1 alerts", "queued 2 signatures for tuning"]


@pytest.mark.integration
def test_fp_with_the_box_checked_requests_tuning_from_the_manage_page(web_client, other_analyst):
    first, second = _tuning_alert(TUNE_A, TUNE_B), _tuning_alert(TUNE_B)
    owned = _tuning_alert(TUNE_A)
    _owned_by(owned, other_analyst.id)

    web_client.post(url_for("analysis.set_disposition"), data={
        "disposition": DISPOSITION_FALSE_POSITIVE, "alert_uuids": f"{first.uuid},{second.uuid},{owned.uuid}",
        "request_signature_tuning": "1"})

    # the alert left alone for its owner gets no request
    assert _tuning_requests() == sorted([(first.uuid, TUNE_A, None), (first.uuid, TUNE_B, None),
                                         (second.uuid, TUNE_B, None)])
    assert _open_items() == [TUNE_A, TUNE_B]


@pytest.mark.integration
@pytest.mark.parametrize("disposition, fields", [
    ("DELIVERY", {"request_signature_tuning": "1"}),
    (DISPOSITION_FALSE_POSITIVE, {}),
])
def test_no_tuning_for_a_tp_disposition_or_without_the_box(web_client, disposition, fields):
    alert = _tuning_alert(TUNE_A)

    web_client.post(url_for("analysis.set_disposition"), data={
        "disposition": disposition, "alert_uuid": alert.uuid, **fields})

    assert _tuning_requests() == []
    assert _flashes(web_client) == ["disposition set for 1 alerts"]


@pytest.mark.integration
def test_an_alert_without_detections_is_named(web_client):
    bare, flagged = _tuning_alert(), _tuning_alert(TUNE_A)

    web_client.post(url_for("analysis.set_disposition"), data={
        "disposition": DISPOSITION_FALSE_POSITIVE, "alert_uuids": f"{bare.uuid},{flagged.uuid}",
        "request_signature_tuning": "1"})

    assert _tuning_requests() == [(flagged.uuid, TUNE_A, None)]
    assert _flashes(web_client) == [
        "disposition set for 2 alerts", f"queued 1 signatures for tuning; no signatures to tune on {bare.uuid}"]


@pytest.mark.integration
def test_a_failed_tuning_request_leaves_the_disposition_set(web_client, monkeypatch, caplog):
    alert = _tuning_alert(TUNE_A)

    def fail(*args, **kwargs):
        raise RuntimeError("the database went away")

    monkeypatch.setattr(signature_tuning, "_write_requests", fail)

    web_client.post(url_for("analysis.set_disposition"), data={
        "disposition": DISPOSITION_FALSE_POSITIVE, "alert_uuid": alert.uuid, "request_signature_tuning": "1"})

    db = get_db()
    db.expire_all()
    assert db.get(Alert, alert.id).disposition == DISPOSITION_FALSE_POSITIVE
    assert _tuning_requests() == []
    record = the_error_with_traceback(caplog, alert_uuids=[alert.uuid])
    assert alert.uuid in record.getMessage()
    assert _flashes(web_client) == [
        "disposition set for 1 alerts",
        "the disposition was set, but the signature tuning request was not saved (review error logs)"]


#
# the alert page's signature list: tune_listed, and a tune_signature per checked signature
#

TUNE_C = "cccccccc-7777-4777-8777-cccccccccccc"


@pytest.mark.integration
def test_only_the_checked_signatures_are_requested(web_client):
    alert = _tuning_alert(TUNE_A, TUNE_B)

    web_client.post(url_for("analysis.set_disposition"), data={
        "disposition": DISPOSITION_FALSE_POSITIVE, "alert_uuid": alert.uuid, "request_signature_tuning": "1",
        "tune_listed": "1", "tune_signature": [TUNE_B]})

    assert _tuning_requests() == [(alert.uuid, TUNE_B, None)]
    assert _open_items() == [TUNE_B]
    assert _flashes(web_client) == ["disposition set for 1 alerts", "queued 1 signatures for tuning"]


@pytest.mark.integration
def test_a_checked_signature_that_is_not_on_the_alert_is_ignored(web_client):
    alert = _tuning_alert(TUNE_A, TUNE_B)

    web_client.post(url_for("analysis.set_disposition"), data={
        "disposition": DISPOSITION_FALSE_POSITIVE, "alert_uuid": alert.uuid, "request_signature_tuning": "1",
        "tune_listed": "1", "tune_signature": [TUNE_A, TUNE_C]})

    assert _tuning_requests() == [(alert.uuid, TUNE_A, None)]
    assert _open_items() == [TUNE_A]
    assert _flashes(web_client) == ["disposition set for 1 alerts", "queued 1 signatures for tuning"]


@pytest.mark.integration
def test_with_every_signature_unchecked_nothing_is_requested(web_client):
    alert = _tuning_alert(TUNE_A, TUNE_B)

    web_client.post(url_for("analysis.set_disposition"), data={
        "disposition": DISPOSITION_FALSE_POSITIVE, "alert_uuid": alert.uuid, "request_signature_tuning": "1",
        "tune_listed": "1"})

    assert _tuning_requests() == []
    assert _open_items() == []
    assert _flashes(web_client) == [
        "disposition set for 1 alerts", "no signatures were checked, so none were queued for tuning"]


@pytest.mark.integration
def test_without_the_list_every_signature_is_requested(web_client):
    # the manage page lists no signatures, so it sends no tune_listed; a tune_signature without it
    # chooses nothing
    first, second = _tuning_alert(TUNE_A, TUNE_B), _tuning_alert(TUNE_B)

    web_client.post(url_for("analysis.set_disposition"), data={
        "disposition": DISPOSITION_FALSE_POSITIVE, "alert_uuids": f"{first.uuid},{second.uuid}",
        "request_signature_tuning": "1", "tune_signature": [TUNE_A]})

    assert _tuning_requests() == sorted([(first.uuid, TUNE_A, None), (first.uuid, TUNE_B, None),
                                         (second.uuid, TUNE_B, None)])


def _tuning_checkbox(html: str) -> str:
    match = re.search(r'<input[^>]*id="request_signature_tuning"[^>]*>', html)
    assert match is not None
    return match.group(0)


@pytest.mark.integration
def test_the_box_renders_unchecked_on_the_manage_page(web_client):
    html = web_client.get(url_for("analysis.manage")).data.decode()

    assert "checked" not in _tuning_checkbox(html)
    # the dialog shows it only for an fp-class disposition, which it reads from each option
    assert re.search(r'value="FALSE_POSITIVE"\s+data-disposition-class="fp"', html)
    assert re.search(r'value="DELIVERY"\s+data-disposition-class="tp"', html)


@pytest.mark.integration
def test_the_box_renders_unchecked_on_the_alert_page(web_client):
    alert = _tuning_alert(TUNE_A)

    html = web_client.get(url_for("analysis.index", direct=alert.uuid)).data.decode()

    assert "checked" not in _tuning_checkbox(html)
    assert re.search(r'value="FALSE_POSITIVE"\s+data-disposition-class="fp"', html)


#
# Save and Remediate (the remediate field)
#

ALICE = "<m1@example.com>|alice@example.com"
BOB = "<m1@example.com>|bob@example.com"
CAROL = "<m2@example.com>|carol@example.com"
DAVE = "<m3@example.com>|dave@example.com"


class _EmailTargets(ObservableRemediationInterface):
    def get_remediation_targets(self, observable):
        return [RemediationTarget("email", observable.type, observable.value)]


@pytest.fixture
def email_remediator():
    register_observable_remediation_interface(F_EMAIL_DELIVERY, _EmailTargets())


def _ace_row(status="COMPLETED", result="SUCCESS"):
    return SimpleNamespace(status=status, result=result, action="remove", name="email")


def _queued_removals() -> list[str]:
    return sorted(get_db().scalars(select(Remediation.key).where(
        Remediation.action == "remove", Remediation.status == "NEW")))


@pytest.mark.integration
@pytest.mark.usefixtures("email_remediator")
def test_save_and_remediate_queues_every_email_of_the_dispositioned_alerts(web_client, other_analyst):
    """Every email in the alerts is queued once, without the ones already removed or being removed,
    and an alert another analyst owns (so left undispositioned) is not remediated either."""
    first = insert_alert_with_email_targets((ALICE, BOB), ace={BOB: [_ace_row()]})
    second = insert_alert_with_email_targets((ALICE, CAROL), ace={CAROL: [_ace_row(status="IN_PROGRESS", result=None)]})
    owned = insert_alert_with_email_targets((DAVE,))
    _owned_by(owned, other_analyst.id)
    get_db().expire_all()

    response = web_client.post(url_for("analysis.set_disposition"), data={
        "disposition": "DELIVERY", "remediate": "1",
        "alert_uuids": f"{first.uuid},{second.uuid},{owned.uuid}"})

    assert response.status_code == 302
    assert "manage" in response.location
    assert _queued_removals() == [ALICE]
    assert _flashes(web_client)[-1] == "queued the removal of 1 emails; 2 emails already removed, being removed, or not in the mailbox"


@pytest.mark.integration
@pytest.mark.usefixtures("email_remediator")
def test_save_and_remediate_from_the_alert_page_returns_to_it(web_client):
    alert = insert_alert_with_email_targets((ALICE,))

    response = web_client.post(url_for("analysis.set_disposition"), data={
        "disposition": "DELIVERY", "remediate": "1", "alert_uuid": alert.uuid})

    assert response.status_code == 302
    assert response.location.endswith(url_for("analysis.index"))
    assert _queued_removals() == [ALICE]


@pytest.mark.integration
@pytest.mark.usefixtures("email_remediator")
def test_save_and_remediate_does_not_remediate_a_disposition_that_is_not_tp(web_client):
    alert = insert_alert_with_email_targets((ALICE,))

    web_client.post(url_for("analysis.set_disposition"), data={
        "disposition": DISPOSITION_FALSE_POSITIVE, "remediate": "1", "alert_uuid": alert.uuid})

    get_db().expire_all()
    assert get_db().get(Alert, alert.id).disposition == DISPOSITION_FALSE_POSITIVE
    assert _queued_removals() == []
    assert _flashes(web_client)[-1].startswith("nothing was remediated")
