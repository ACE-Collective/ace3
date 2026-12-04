"""/api/v2/signatures/tuning, the signature tuning queue (docs/SIGNATURE_TUNING.md, *API*)."""

import csv
import io
import json

import pytest
from httpx import AsyncClient
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from aceapi_v2.saved_filters.service import DEFAULT_SAVED_FILTERS
from aceapi_v2.signature_tuning import service
from saq.configuration.config import get_config
from saq.database.model import Alert, SignatureTuningItem, SignatureTuningRequest, User
from saq.database.pool import get_db
from saq.database.util.user_management import add_user, delete_user
from saq.signature_tuning import request_monitor_tuning, request_tuning
from tests.aceapi_v2.conftest import api_key_client, make_api_key
from tests.saq.helpers import insert_alert_with_detections, person, write_alert_disposition

pytestmark = pytest.mark.integration

SIG_A = "aaaaaaaa-7777-4777-8777-aaaaaaaaaaaa"
SIG_B = "bbbbbbbb-8888-4888-8888-bbbbbbbbbbbb"
URL = "/signatures/tuning"


@pytest.fixture
def no_settle(monkeypatch):
    monkeypatch.setattr(service, "CHANGED_SINCE_SETTLE_SECONDS", 0)


@pytest.fixture
def unittest_user_id() -> int:
    return get_db().execute(select(User.id).where(User.username == "unittest")).scalar_one()


@pytest.fixture
def other_analyst_id():
    user = add_user("tuning_api_other", "tuning_api_other@localhost", "Other", "password")
    yield user.id
    delete_user("tuning_api_other")


def _alert(*signatures: str, disposition: str = "FALSE_POSITIVE") -> Alert:
    return insert_alert_with_detections(
        [{"description": f"rule {signature}", "signature_uuid": signature} for signature in signatures],
        disposition=disposition)



def _item_id(signature_uuid: str) -> int:
    db = get_db()
    db.expire_all()
    return db.execute(select(SignatureTuningItem.id).where(SignatureTuningItem.signature_uuid == signature_uuid)
                      .order_by(SignatureTuningItem.id.desc()).limit(1)).scalar_one()


def _request_id(alert: Alert, signature_uuid: str) -> int:
    db = get_db()
    db.expire_all()
    return db.execute(select(SignatureTuningRequest.id).where(
        SignatureTuningRequest.alert_id == alert.id,
        SignatureTuningRequest.signature_uuid == signature_uuid)).scalar_one()


@pytest.fixture
def queue(unittest_user_id):
    """SIG_A requested on two FP alerts, SIG_B on one that was re-dispositioned TP since."""
    first, second = _alert(SIG_A), _alert(SIG_A)
    gone_tp = _alert(SIG_B)
    request_tuning([first.uuid, second.uuid, gone_tp.uuid], person(unittest_user_id), "noise")
    write_alert_disposition(gone_tp, "DELIVERY")
    return first, second, gone_tp


async def _signatures(client: AsyncClient, *filters: str) -> list[str]:
    response = await client.get(f"{URL}/items", params={"f": list(filters)})
    assert response.status_code == 200, response.text
    return [item["signature_uuid"] for item in response.json()["data"]]


class TestItems:
    @pytest.mark.asyncio
    async def test_the_default_listing_holds_open_items_with_a_live_request(self, client: AsyncClient, queue):
        response = await client.get(f"{URL}/items")

        assert response.status_code == 200, response.text
        (item,) = response.json()["data"]
        assert (item["signature_uuid"], item["state"], item["live_requests"], item["total_requests"]) == (
            SIG_A, "open", 2, 2)
        assert len(item["versions"]) == 1

    @pytest.mark.asyncio
    @pytest.mark.parametrize("filters, expected", [
        (["has_live_requests:false"], [SIG_B]),
        (["has_live_requests:true"], [SIG_A]),
        (["state:open"], [SIG_A, SIG_B]),
        ([f"signature:{SIG_B}"], [SIG_B]),
        ([f"!signature:{SIG_B}"], [SIG_A]),
        (["last_requested:-1d"], [SIG_A, SIG_B]),
        (["closed:-1d"], []),
        (["has_live_requests:true,false"], [SIG_A, SIG_B]),
        # no detection here says its family, and an inverted filter still finds a NULL one
        (["family:yara"], []),
        (["!family:yara"], [SIG_A, SIG_B]),
    ])
    async def test_filters(self, client: AsyncClient, queue, filters, expected):
        assert await _signatures(client, *filters) == expected

    @pytest.mark.asyncio
    async def test_a_closed_item_is_found_by_its_state_and_close_date(self, client: AsyncClient, queue):
        response = await client.post(f"{URL}/items/{_item_id(SIG_A)}/state", json={"state": "declined"})
        assert response.status_code == 200, response.text

        assert await _signatures(client) == []
        assert await _signatures(client, "state:declined") == [SIG_A]
        assert await _signatures(client, "closed:-1d") == [SIG_A]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("value", ["state:closed", "queue:default"])
    async def test_an_invalid_filter_is_refused(self, client: AsyncClient, value):
        response = await client.get(f"{URL}/items", params={"f": value})
        assert response.status_code == 422

    @pytest.mark.asyncio
    async def test_pages_by_keyset(self, client: AsyncClient, queue):
        first = (await client.get(f"{URL}/items", params={"f": "state:open", "limit": 1})).json()
        second = (await client.get(f"{URL}/items", params={"f": "state:open", "limit": 1,
                                                            "cursor": first["next_cursor"]})).json()

        assert [item["signature_uuid"] for item in first["data"] + second["data"]] == [SIG_A, SIG_B]
        assert second["next_cursor"] is None

    @pytest.mark.asyncio
    async def test_the_listing_answers_with_a_trailing_slash(self, client: AsyncClient, queue):
        # the Signatures -> Tuning page's list controller (filter_list_page.js) asks for {api}/
        first = await client.get(f"{URL}/items/", params={"f": "state:open", "limit": 1})
        assert first.status_code == 200, first.text
        second = await client.get(f"{URL}/items/", params={"f": "state:open", "limit": 1,
                                                           "cursor": first.json()["next_cursor"]})

        assert [item["signature_uuid"] for item in first.json()["data"] + second.json()["data"]] == [SIG_A, SIG_B]

    @pytest.mark.asyncio
    async def test_the_default_saved_filters_list_what_they_name(self, client: AsyncClient, queue):
        """The quick filters a user starts with on the Signatures -> Tuning page."""
        response = await client.post(f"{URL}/items/{_item_id(SIG_A)}/state", json={"state": "tuned"})
        assert response.status_code == 200, response.text
        # SIG_A is closed and SIG_B is open with no live request, so the default listing has neither
        assert await _signatures(client) == []

        listed = {}
        for saved in DEFAULT_SAVED_FILTERS["signature_tuning"]:
            encoded = await client.post("/filter-screens/signature_tuning/encode", json={"filters": saved["filters"]})
            assert encoded.status_code == 200, encoded.text
            listed[saved["name"]] = await _signatures(client, *encoded.json()["f"])

        assert listed == {"Closed": [SIG_A], "All": [SIG_A, SIG_B]}

    @pytest.mark.asyncio
    async def test_changed_since(self, client: AsyncClient, queue, no_settle):
        page = (await client.get(f"{URL}/items", params={"f": "state:open",
                                                          "changed_since": "2000-01-01T00:00:00Z"})).json()
        assert sorted(item["signature_uuid"] for item in page["data"]) == [SIG_A, SIG_B]

        later = (await client.get(f"{URL}/items", params={"f": "state:open",
                                                           "changed_since": "2999-01-01T00:00:00Z"})).json()
        assert later["data"] == []

    @pytest.mark.asyncio
    async def test_changed_since_pages_in_updated_at_order(self, client: AsyncClient, queue, no_settle):
        # SIG_A's item was opened first, so changed SIG_B first puts the two orders apart
        db = get_db()
        for signature, updated_at in ((SIG_A, "2020-01-02 00:00:00"), (SIG_B, "2020-01-01 00:00:00")):
            db.execute(update(SignatureTuningItem).where(SignatureTuningItem.id == _item_id(signature))
                       .values(updated_at=updated_at))
        db.commit()

        params = {"f": "state:open", "changed_since": "2000-01-01T00:00:00Z", "limit": 1}
        first = (await client.get(f"{URL}/items", params=params)).json()
        second = (await client.get(f"{URL}/items", params=params | {"cursor": first["next_cursor"]})).json()

        assert [item["signature_uuid"] for item in first["data"] + second["data"]] == [SIG_B, SIG_A]
        assert second["next_cursor"] is None

        # a cursor of the (updated_at, id) order doesn't page the id order
        response = await client.get(f"{URL}/items", params={"f": "state:open", "cursor": first["next_cursor"]})
        assert response.status_code == 400

    @pytest.mark.asyncio
    async def test_unsettled_items_wait(self, client: AsyncClient, queue, monkeypatch):
        monkeypatch.setattr(service, "CHANGED_SINCE_SETTLE_SECONDS", 3600)
        page = (await client.get(f"{URL}/items", params={"f": "state:open",
                                                          "changed_since": "2000-01-01T00:00:00Z"})).json()
        assert page["data"] == []

    @pytest.mark.asyncio
    async def test_exports(self, client: AsyncClient, queue):
        ndjson = await client.get(f"{URL}/items/export/ndjson", params={"f": "state:open"})
        assert [json.loads(line)["signature_uuid"] for line in ndjson.text.splitlines()] == [SIG_A, SIG_B]

        exported = await client.get(f"{URL}/items/export/csv", params={"f": "state:open"})
        rows = list(csv.DictReader(io.StringIO(exported.text)))
        assert [(row["signature_uuid"], row["live_requests"]) for row in rows] == [(SIG_A, "2"), (SIG_B, "0")]

    @pytest.mark.asyncio
    async def test_one_item(self, client: AsyncClient, queue):
        response = await client.get(f"{URL}/items/{_item_id(SIG_B)}")

        assert response.status_code == 200
        assert (response.json()["live_requests"], response.json()["total_requests"]) == (0, 1)
        assert (await client.get(f"{URL}/items/987654")).status_code == 404


class TestState:
    @pytest.mark.asyncio
    async def test_tuning_an_item(self, client: AsyncClient, queue):
        item_id = _item_id(SIG_A)
        assert (await client.post(f"{URL}/items/{item_id}/state", json={"state": "in_progress"})).status_code == 200

        response = await client.post(f"{URL}/items/{item_id}/state",
                                     json={"state": "tuned", "version": "0123abcd", "comment": "narrowed it"})

        assert response.status_code == 200, response.text
        item = response.json()
        assert (item["state"], item["resolution_version"], item["resolution_comment"], item["closed_by"]) == (
            "tuned", "0123abcd", "narrowed it", "unittest")
        assert item["closed_at"] is not None

    @pytest.mark.asyncio
    @pytest.mark.parametrize("state", ["open", "in_progress", "tuned", "declined"])
    async def test_a_closed_item_conflicts(self, client: AsyncClient, queue, state):
        item_id = _item_id(SIG_A)
        assert (await client.post(f"{URL}/items/{item_id}/state", json={"state": "tuned"})).status_code == 200

        response = await client.post(f"{URL}/items/{item_id}/state", json={"state": state})

        assert response.status_code == 409

    @pytest.mark.asyncio
    async def test_a_comment_on_in_progress_is_refused(self, client: AsyncClient, queue):
        response = await client.post(f"{URL}/items/{_item_id(SIG_A)}/state",
                                     json={"state": "in_progress", "comment": "starting"})
        assert response.status_code == 422

    @pytest.mark.asyncio
    async def test_an_unknown_item(self, client: AsyncClient):
        response = await client.post(f"{URL}/items/987654/state", json={"state": "tuned"})
        assert response.status_code == 404


class TestRequests:
    @pytest.mark.asyncio
    async def test_an_items_requests(self, client: AsyncClient, queue):
        first, second, gone_tp = queue

        response = await client.get(f"{URL}/items/{_item_id(SIG_A)}/requests")

        assert response.status_code == 200, response.text
        rows = response.json()["data"]
        assert [(row["alert_uuid"], row["requested_by"], row["comment"], row["live"], row["can_withdraw"])
                for row in rows] == [(first.uuid, "unittest", "noise", True, True),
                                     (second.uuid, "unittest", "noise", True, True)]
        (dead,) = (await client.get(f"{URL}/items/{_item_id(SIG_B)}/requests")).json()["data"]
        assert (dead["alert_uuid"], dead["live"]) == (gone_tp.uuid, False)

    @pytest.mark.asyncio
    async def test_pages_by_keyset(self, client: AsyncClient, queue):
        first, second, _ = queue
        url = f"{URL}/items/{_item_id(SIG_A)}/requests"

        page = (await client.get(url, params={"limit": 1})).json()
        rest = (await client.get(url, params={"limit": 1, "cursor": page["next_cursor"]})).json()

        assert [row["alert_uuid"] for row in page["data"] + rest["data"]] == [first.uuid, second.uuid]
        assert rest["next_cursor"] is None
        assert (await client.get(url, params={"cursor": "garbage"})).status_code == 400

    @pytest.mark.asyncio
    async def test_requests_on_alerts_this_node_does_not_show_are_not_listed(self, client: AsyncClient, queue,
                                                                             monkeypatch):
        monkeypatch.setattr(get_config().gui, "local_node_only", False)
        monkeypatch.setattr(get_config().gui, "display_node_list", ["another-node"])

        response = await client.get(f"{URL}/items/{_item_id(SIG_A)}/requests")

        assert response.status_code == 200
        assert response.json()["data"] == []

    @pytest.mark.asyncio
    async def test_an_unknown_item(self, client: AsyncClient):
        assert (await client.get(f"{URL}/items/987654/requests")).status_code == 404


class TestMonitorRequests:
    """A monitor's request has no alert (docs/SIGNATURE_TUNING.md, *Requests from monitors*)."""

    @pytest.fixture
    def monitored(self, unittest_user_id):
        """SIG_A requested on an FP alert by the unittest analyst and by a monitor."""
        alert = _alert(SIG_A)
        request_tuning([alert.uuid], person(unittest_user_id), "noise")
        result = request_monitor_tuning(SIG_A, "hunt", "v-monitor", "data_health", "splunk:proxy:2026-11-02",
                                        "row count fell 90%\nexpected 1200, saw 118", person(unittest_user_id))
        return alert, result

    @pytest.mark.asyncio
    async def test_it_is_listed_with_its_monitor_and_no_alert(self, client: AsyncClient, monitored):
        alert, result = monitored

        response = await client.get(f"{URL}/items/{result.item_id}/requests")

        assert response.status_code == 200, response.text
        mine, monitors = response.json()["data"]
        assert (mine["alert_uuid"], mine["monitor"], mine["monitor_reference"]) == (alert.uuid, None, None)
        assert {key: monitors[key] for key in ("id", "alert_uuid", "monitor", "monitor_reference", "signature_version",
                                               "requested_by", "comment", "live", "can_withdraw")} == {
            "id": result.request_id, "alert_uuid": None, "monitor": "data_health",
            "monitor_reference": "splunk:proxy:2026-11-02", "signature_version": "v-monitor",
            "requested_by": "unittest", "comment": "row count fell 90%\nexpected 1200, saw 118", "live": True,
            "can_withdraw": True}

    @pytest.mark.asyncio
    async def test_node_scoping_keeps_it(self, client: AsyncClient, monitored, monkeypatch):
        _, result = monitored
        monkeypatch.setattr(get_config().gui, "local_node_only", False)
        monkeypatch.setattr(get_config().gui, "display_node_list", ["another-node"])

        response = await client.get(f"{URL}/items/{result.item_id}/requests")

        assert response.status_code == 200, response.text
        assert [(row["id"], row["alert_uuid"]) for row in response.json()["data"]] == [(result.request_id, None)]

    @pytest.mark.asyncio
    async def test_it_counts_as_live_in_the_listing(self, client: AsyncClient, monitored):
        alert, _ = monitored
        write_alert_disposition(alert, "DELIVERY")

        (item,) = (await client.get(f"{URL}/items")).json()["data"]

        assert (item["signature_uuid"], item["live_requests"], item["total_requests"]) == (SIG_A, 1, 2)
        assert "v-monitor" in item["versions"]

    @pytest.mark.asyncio
    async def test_withdrawing_it(self, client: AsyncClient, monitored):
        _, result = monitored

        response = await client.delete(f"{URL}/requests/{result.request_id}")

        assert response.status_code == 200, response.text
        assert (response.json()["state"], response.json()["total_requests"]) == ("open", 1)


class TestWithdraw:
    @pytest.fixture
    def theirs(self, other_analyst_id):
        """An alert whose SIG_A request is another analyst's."""
        alert = _alert(SIG_A)
        request_tuning([alert.uuid], person(other_analyst_id, "tuning_api_other"))
        return alert

    async def _scoped_client(self, session: AsyncSession, user_id: int, *permissions: tuple[str, str]):
        key = await make_api_key(session, user_id, inherit=False, scope=list(permissions))
        return api_key_client(key)

    @pytest.mark.asyncio
    async def test_the_requester_withdraws_their_own(self, _override_db_session, session, test_user, queue):
        first, second, _ = queue
        async with await self._scoped_client(session, test_user.id, ("alert", "write")) as client:
            response = await client.delete(f"{URL}/requests/{_request_id(first, SIG_A)}")

        assert response.status_code == 200, response.text
        assert (response.json()["state"], response.json()["total_requests"]) == ("open", 1)

    @pytest.mark.asyncio
    async def test_another_analysts_request_is_refused(self, _override_db_session, session, test_user, theirs):
        async with await self._scoped_client(session, test_user.id, ("alert", "write")) as client:
            response = await client.delete(f"{URL}/requests/{_request_id(theirs, SIG_A)}")

        assert response.status_code == 403

    @pytest.mark.asyncio
    async def test_a_holder_of_signature_tune_withdraws_anyones_and_declines_the_emptied_item(
            self, _override_db_session, session, test_user, theirs):
        async with await self._scoped_client(session, test_user.id, ("alert", "write"),
                                             ("signature", "tune")) as client:
            response = await client.delete(f"{URL}/requests/{_request_id(theirs, SIG_A)}")

        assert response.status_code == 200, response.text
        item = response.json()
        assert (item["state"], item["resolution_comment"], item["closed_by"], item["total_requests"]) == (
            "declined", "all requests withdrawn", "unittest", 0)

    @pytest.mark.asyncio
    async def test_a_closed_items_request_conflicts(self, client: AsyncClient, queue):
        first, _, _ = queue
        assert (await client.post(f"{URL}/items/{_item_id(SIG_A)}/state", json={"state": "tuned"})).status_code == 200

        response = await client.delete(f"{URL}/requests/{_request_id(first, SIG_A)}")

        assert response.status_code == 409

    @pytest.mark.asyncio
    async def test_a_request_on_an_alert_this_node_does_not_show(self, client: AsyncClient, queue, monkeypatch):
        first, _, _ = queue
        monkeypatch.setattr(get_config().gui, "local_node_only", False)
        monkeypatch.setattr(get_config().gui, "display_node_list", ["another-node"])

        response = await client.delete(f"{URL}/requests/{_request_id(first, SIG_A)}")

        assert response.status_code == 404

    @pytest.mark.asyncio
    async def test_withdrawing_needs_alert_write(self, _override_db_session, session, test_user, queue):
        first, _, _ = queue
        async with await self._scoped_client(session, test_user.id, ("signature", "tune")) as client:
            response = await client.delete(f"{URL}/requests/{_request_id(first, SIG_A)}")

        assert response.status_code == 403

    @pytest.mark.asyncio
    @pytest.mark.parametrize("permissions, expected", [
        # the requester, with alert:write
        ([("signature", "read"), ("alert", "read"), ("alert", "write")], {"mine": True, "theirs": False}),
        # anyone's, with signature:tune
        ([("signature", "read"), ("alert", "read"), ("alert", "write"), ("signature", "tune")],
         {"mine": True, "theirs": True}),
        # nobody's without alert:write, which withdrawing needs
        ([("signature", "read"), ("alert", "read"), ("signature", "tune")], {"mine": False, "theirs": False}),
    ])
    async def test_can_withdraw_agrees_with_the_endpoint(self, _override_db_session, session, test_user,
                                                         unittest_user_id, theirs, permissions, expected):
        mine = _alert(SIG_A)
        request_tuning([mine.uuid], person(unittest_user_id))
        requests = {"mine": _request_id(mine, SIG_A), "theirs": _request_id(theirs, SIG_A)}

        async with await self._scoped_client(session, test_user.id, *permissions) as client:
            rows = (await client.get(f"{URL}/items/{_item_id(SIG_A)}/requests")).json()["data"]
            listed = {name: next(row["can_withdraw"] for row in rows if row["id"] == request_id)
                      for name, request_id in requests.items()}
            # theirs first, so the item still has a request when mine is tried
            withdrawn = {name: (await client.delete(f"{URL}/requests/{requests[name]}")).status_code == 200
                         for name in ("theirs", "mine")}

        assert listed == expected
        assert withdrawn == expected


class TestPermissions:
    async def _client(self, session: AsyncSession, test_user, *permissions: tuple[str, str]):
        key = await make_api_key(session, test_user.id, inherit=False, scope=list(permissions))
        return api_key_client(key)

    @pytest.mark.asyncio
    async def test_signature_read_lists_but_cannot_change_state(self, _override_db_session, session, test_user, queue):
        async with await self._client(session, test_user, ("signature", "read")) as client:
            assert (await client.get(f"{URL}/items")).status_code == 200
            assert (await client.get(f"{URL}/items/{_item_id(SIG_A)}")).status_code == 200
            response = await client.post(f"{URL}/items/{_item_id(SIG_A)}/state", json={"state": "in_progress"})

        assert response.status_code == 403

    @pytest.mark.asyncio
    async def test_signature_tune_changes_state(self, _override_db_session, session, test_user, queue):
        async with await self._client(session, test_user, ("signature", "tune")) as client:
            response = await client.post(f"{URL}/items/{_item_id(SIG_A)}/state", json={"state": "in_progress"})

        assert response.status_code == 200, response.text

    @pytest.mark.asyncio
    async def test_listing_requests_needs_alert_read(self, _override_db_session, session, test_user, queue):
        async with await self._client(session, test_user, ("signature", "read")) as client:
            response = await client.get(f"{URL}/items/{_item_id(SIG_A)}/requests")

        assert response.status_code == 403

    @pytest.mark.asyncio
    async def test_alert_read_alone_reads_no_items(self, _override_db_session, session, test_user, queue):
        async with await self._client(session, test_user, ("alert", "read")) as client:
            assert (await client.get(f"{URL}/items")).status_code == 403
            assert (await client.get(f"{URL}/items/{_item_id(SIG_A)}/requests")).status_code == 403
