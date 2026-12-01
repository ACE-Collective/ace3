"""The signature list of the alert page's disposition dialog (docs/SIGNATURE_TUNING.md, *The
disposition dialog*): a row per signature on the alert, with its tuning status and a Withdraw link."""

import re

import pytest
from flask import url_for
from sqlalchemy import select, update

from saq.constants import QUEUE_DEFAULT
from saq.database.model import DetectionPoint, SignatureTuningItem, SignatureTuningRequest
from saq.database.pool import get_db
from saq.database.util.user_management import add_user, delete_user
from saq.permissions.user import add_user_permission
from saq.signature_tuning import change_state, request_tuning
from tests.saq.helpers import insert_alert_with_detections, person

pytestmark = pytest.mark.integration

SIG_A = "aaaaaaaa-1212-4121-8121-aaaaaaaaaaaa"
SIG_B = "bbbbbbbb-3434-4343-8343-bbbbbbbbbbbb"
SIG_C = "cccccccc-5656-4565-8565-cccccccccccc"

PASSWORD = "TestPass123!"


def _alert(*signatures: str):
    return insert_alert_with_detections(
        [{"description": f"rule {signature[:8]}", "signature_uuid": signature} for signature in signatures],
        disposition="FALSE_POSITIVE")


def _page(client, alert) -> str:
    response = client.get(url_for("analysis.index", direct=alert.uuid))
    assert response.status_code == 200
    return response.data.decode()


def _row(html: str, signature: str) -> str:
    """The list's row of one signature."""
    marker = f'<tr data-tuning-signature="{signature}"'
    assert marker in html
    start = html.index(marker)
    return html[start:html.index("</tr>", start)]


def _item(signature: str) -> SignatureTuningItem:
    db = get_db()
    db.expire_all()
    return db.execute(select(SignatureTuningItem).where(SignatureTuningItem.signature_uuid == signature)
                      .order_by(SignatureTuningItem.id.desc())).scalars().first()


def _when(value) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S") + " UTC"


@pytest.fixture
def triager(app):
    """Logs in an analyst who reads and writes alerts and holds nothing on signatures. Yields the
    client, the user's id and a function that grants the user one more permission."""
    user = add_user(username="tuning_triager", email="tuning_triager@localhost", display_name="triager",
                    password=PASSWORD, queue=QUEUE_DEFAULT, timezone="UTC")
    add_user_permission(user.id, "alert", "read")
    add_user_permission(user.id, "alert", "write")
    with app.test_client() as client:
        client.post(url_for("auth.login"), data={"username": "tuning_triager", "password": PASSWORD})
        yield client, user.id, lambda major, minor: add_user_permission(user.id, major, minor)
    delete_user("tuning_triager")


@pytest.fixture
def colleague():
    user = add_user(username="tuning_colleague", email="tuning_colleague@localhost", display_name="colleague",
                    password=PASSWORD, queue=QUEUE_DEFAULT, timezone="UTC")
    yield person(user.id, "tuning_colleague")
    delete_user("tuning_colleague")


def test_each_signature_on_the_alert_is_a_checked_row(web_client):
    alert = insert_alert_with_detections([
        {"description": "generic logo rule", "signature_uuid": SIG_A},
        {"description": "generic logo rule, on the host", "signature_uuid": SIG_A, "fqdn": "one.example.com"},
        {"description": "phish kit", "signature_uuid": SIG_B}])
    db = get_db()
    db.execute(update(DetectionPoint).where(DetectionPoint.signature_uuid == SIG_A).values(signature_family="yara"))
    db.commit()

    html = _page(web_client, alert)

    assert html.count('name="tune_listed"') == 1
    # one row per signature, however many detections it has, described by one of them
    assert html.count("data-tuning-signature=") == 2
    row = _row(html, SIG_A)
    assert f'<input class="form-check-input" type="checkbox" name="tune_signature" value="{SIG_A}"' in row
    assert " checked" in row
    assert re.search(r">generic logo rule(, on the host)?</label>", row)
    assert '<td class="text-muted">yara</td>' in row
    assert ">phish kit</label>" in _row(html, SIG_B)
    # the checkbox no longer queues every signature here
    assert "Queues the signatures checked below for tuning, with your comment." in html
    assert "Queues every signature that fired on the alert" not in html
    assert "/js/signature_tuning.js?" in html


def test_the_statuses_render_for_an_analyst_without_signature_read(triager):
    client, user_id, _ = triager
    alert, other = _alert(SIG_A, SIG_B, SIG_C), _alert(SIG_A)
    # SIG_A: open, with a request from each alert
    request_tuning([alert.uuid, other.uuid], person(user_id, "tuning_triager"), signature_uuids=[SIG_A])
    # SIG_B: tuned
    request_tuning([alert.uuid], person(user_id, "tuning_triager"), signature_uuids=[SIG_B])
    change_state(_item(SIG_B).id, "tuned", person(user_id, "tuning_triager"), comment='narrowed the <"strings">')

    html = _page(client, alert)

    opened, closed = _item(SIG_A).opened_at, _item(SIG_B).closed_at
    row = _row(html, SIG_A)
    assert f'<td class="tuning-status">open · 2 live requests · opened {_when(opened)}</td>' in row
    assert "title=" not in row
    row = _row(html, SIG_B)
    assert f'<td class="tuning-status">tuned {_when(closed)}</td>' in row
    # the resolution comment is the row's tooltip
    assert row.startswith(f'<tr data-tuning-signature="{SIG_B}" '
                          'title="narrowed the &lt;&#34;strings&#34;&gt;">')
    # never queued: nothing
    assert '<td class="tuning-status"></td>' in _row(html, SIG_C)


def test_a_single_live_request_and_an_item_in_progress(triager):
    client, user_id, _ = triager
    alert = _alert(SIG_A)
    request_tuning([alert.uuid], person(user_id, "tuning_triager"))
    change_state(_item(SIG_A).id, "in_progress", person(user_id, "tuning_triager"))

    row = _row(_page(client, alert), SIG_A)

    assert f'in progress · 1 live request · opened {_when(_item(SIG_A).opened_at)}</td>' in row


@pytest.mark.parametrize("requester, granted, closed, offered", [
    ("viewer", None, False, True),
    ("colleague", None, False, False),
    ("colleague", ("signature", "tune"), False, True),
    # a closed item's requests are its history
    ("viewer", ("signature", "tune"), True, False),
])
def test_withdraw_is_offered_to_whoever_may_withdraw_the_request(triager, colleague, requester, granted, closed,
                                                                 offered):
    client, user_id, grant = triager
    if granted:
        grant(*granted)
    alert = _alert(SIG_A)
    request_tuning([alert.uuid], person(user_id, "tuning_triager") if requester == "viewer" else colleague)
    request_id = get_db().execute(select(SignatureTuningRequest.id)).scalar_one()
    if closed:
        change_state(_item(SIG_A).id, "declined", colleague)

    row = _row(_page(client, alert), SIG_A)

    if offered:
        assert f'<a href="#" data-tuning-withdraw="{request_id}">Withdraw</a>' in row
    else:
        assert "data-tuning-withdraw" not in row


def test_an_alert_without_detections_lists_nothing(web_client):
    html = _page(web_client, _alert())

    assert 'name="tune_listed"' not in html and "data-tuning-signature" not in html
    assert "Queues every signature that fired on the alert for tuning, with your comment." in html


def test_the_manage_page_lists_nothing(web_client):
    _alert(SIG_A)

    html = web_client.get(url_for("analysis.manage")).data.decode()

    assert 'name="tune_listed"' not in html and 'name="tune_signature"' not in html
    assert "Queues every signature that fired on the alert for tuning, with your comment." in html
