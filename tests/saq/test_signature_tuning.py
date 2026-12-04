"""The signature tuning queue's reads and writes (saq/signature_tuning.py, docs/SIGNATURE_TUNING.md)."""

import hashlib
import logging
import threading
from datetime import datetime, timedelta

import pytest
from sqlalchemy import insert, select, text

from saq.database.model import Alert, DetectionPoint, SignatureTuningItem, SignatureTuningRequest, User
from saq.database.pool import get_db
from saq.database.private_session import private_transaction
from saq.database.util.user_management import add_user, delete_user
from saq.signature_tuning import (
    ALL_REQUESTS_WITHDRAWN,
    TRANSITIONS,
    InvalidTuningChange,
    TuningConflict,
    TuningForbidden,
    TuningNotFound,
    alert_tuning_status,
    change_state,
    default_listing_conditions,
    item_counts,
    request_monitor_tuning,
    request_tuning,
    withdraw_request,
)
from saq.signatures.model import TuningState
from tests.saq.helpers import (
    audit_records,
    count_queries,
    insert_alert_with_detections,
    person,
    write_alert_disposition,
)

pytestmark = pytest.mark.integration

SIG_A = "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa"
SIG_B = "bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb"
SIG_C = "cccccccc-3333-4333-8333-cccccccccccc"


@pytest.fixture
def analyst_id() -> int:
    return get_db().execute(select(User.id).where(User.username == "unittest")).scalar_one()


@pytest.fixture
def other_analyst_id():
    user = add_user("tuning_other", "tuning_other@localhost", "Other", "password")
    yield user.id
    delete_user("tuning_other")


def _alert(*signatures: str, disposition: str = "FALSE_POSITIVE") -> Alert:
    return insert_alert_with_detections(
        [{"description": f"rule {signature}", "signature_uuid": signature} for signature in signatures],
        disposition=disposition)



def _items(signature_uuid: str | None = None) -> list[SignatureTuningItem]:
    db = get_db()
    db.expire_all()
    statement = select(SignatureTuningItem).order_by(SignatureTuningItem.id)
    if signature_uuid is not None:
        statement = statement.where(SignatureTuningItem.signature_uuid == signature_uuid)
    return list(db.execute(statement).scalars())


def _requests(item_id: int) -> list[SignatureTuningRequest]:
    db = get_db()
    db.expire_all()
    return list(db.execute(select(SignatureTuningRequest).where(SignatureTuningRequest.item_id == item_id)
                           .order_by(SignatureTuningRequest.id)).scalars())


def _request_id(item_id: int, alert: Alert) -> int:
    return get_db().execute(select(SignatureTuningRequest.id).where(
        SignatureTuningRequest.item_id == item_id, SignatureTuningRequest.alert_id == alert.id)).scalar_one()


class TestRequesting:
    def test_one_request_per_signature_on_each_alert_and_one_item_per_signature(self, analyst_id):
        first = _alert(SIG_A, SIG_B)
        second = _alert(SIG_B)

        result = request_tuning([first.uuid, second.uuid], person(analyst_id), "noisy rule\r\nagain  ")

        assert (result.signatures, result.created, result.alerts_without_detections) == ([SIG_A, SIG_B], 3, [])
        (item_a,) = _items(SIG_A)
        (item_b,) = _items(SIG_B)
        assert (item_a.state, item_a.active, item_a.signature_family) == ("open", True, None)
        assert [(r.alert_id, r.user_id, r.comment) for r in _requests(item_a.id)] == [
            (first.id, analyst_id, "noisy rule\nagain")]
        assert sorted(r.alert_id for r in _requests(item_b.id)) == sorted([first.id, second.id])

    def test_a_request_records_the_signature_version_that_fired(self, analyst_id):
        alert = _alert(SIG_A)

        request_tuning([alert.uuid], person(analyst_id))

        (item,) = _items(SIG_A)
        (fired,) = get_db().execute(select(DetectionPoint.signature_version)
                                    .where(DetectionPoint.alert_id == alert.id)).scalars()
        assert [r.signature_version for r in _requests(item.id)] == [fired]

    def test_a_signature_with_several_versions_on_an_alert_takes_the_newest(self, analyst_id):
        alert = _alert(SIG_A)
        db = get_db()
        now = datetime.now().replace(microsecond=0)
        for version, inserted in (("v-new", now + timedelta(hours=1)), ("v-old", now - timedelta(hours=1))):
            db.add(DetectionPoint(alert_id=alert.id, description=f"rule at {version}", signature_uuid=SIG_A,
                                  signature_version=version, signature_family="yara",
                                  content_hash=hashlib.sha256(version.encode()).hexdigest(), insert_date=inserted))
        db.commit()

        request_tuning([alert.uuid], person(analyst_id))

        (item,) = _items(SIG_A)
        assert [r.signature_version for r in _requests(item.id)] == ["v-new"]
        # the family of the newest detection
        assert item.signature_family == "yara"

    def test_a_second_request_joins_the_open_item_and_moves_it(self, analyst_id):
        first, second = _alert(SIG_A), _alert(SIG_A)
        request_tuning([first.uuid], person(analyst_id))
        (before,) = _items(SIG_A)
        requested_at, updated_at = before.last_requested_at, before.updated_at

        request_tuning([second.uuid], person(analyst_id))

        (after,) = _items(SIG_A)
        assert after.id == before.id
        assert len(_requests(after.id)) == 2
        assert after.last_requested_at > requested_at
        assert after.updated_at > updated_at

    def test_dispositioning_the_same_alert_again_adds_nothing(self, analyst_id):
        alert = _alert(SIG_A)
        request_tuning([alert.uuid], person(analyst_id))
        (before,) = _items(SIG_A)
        requested_at, updated_at = before.last_requested_at, before.updated_at

        result = request_tuning([alert.uuid], person(analyst_id))

        (after,) = _items(SIG_A)
        assert result.created == 0
        assert len(_requests(after.id)) == 1
        assert (after.last_requested_at, after.updated_at) == (requested_at, updated_at)

    def test_a_request_after_the_item_closed_opens_a_new_one(self, analyst_id):
        alert = _alert(SIG_A)
        request_tuning([alert.uuid], person(analyst_id))
        (closed,) = _items(SIG_A)
        change_state(closed.id, "tuned", person(analyst_id), version="abc123")

        request_tuning([alert.uuid], person(analyst_id))

        old, new = _items(SIG_A)
        assert (old.id, old.state, old.active, len(_requests(old.id))) == (closed.id, "tuned", None, 1)
        assert (new.state, new.active, len(_requests(new.id))) == ("open", True, 1)

    def test_an_alert_without_detections_requests_nothing(self, analyst_id):
        bare = _alert()
        flagged = _alert(SIG_A)

        result = request_tuning([bare.uuid, flagged.uuid], person(analyst_id))

        assert (result.signatures, result.alerts_without_detections) == ([SIG_A], [bare.uuid])
        assert [item.signature_uuid for item in _items()] == [SIG_A]

    def test_only_the_chosen_signatures_are_requested(self, analyst_id):
        first, second = _alert(SIG_A, SIG_B), _alert(SIG_B, SIG_C)

        result = request_tuning([first.uuid, second.uuid], person(analyst_id), signature_uuids=[SIG_B])

        assert (result.signatures, result.created, result.alerts_without_detections) == ([SIG_B], 2, [])
        (item,) = _items()
        assert item.signature_uuid == SIG_B
        assert sorted(r.alert_id for r in _requests(item.id)) == sorted([first.id, second.id])

    def test_a_chosen_signature_that_is_not_on_the_alert_is_ignored(self, analyst_id):
        alert = _alert(SIG_A, SIG_B)

        result = request_tuning([alert.uuid], person(analyst_id), signature_uuids=[SIG_A, SIG_C])

        assert (result.signatures, result.created) == ([SIG_A], 1)
        assert [item.signature_uuid for item in _items()] == [SIG_A]

    def test_no_chosen_signatures_request_nothing(self, analyst_id):
        alert = _alert(SIG_A)

        result = request_tuning([alert.uuid], person(analyst_id), signature_uuids=[])

        # the alert has detections, so it is not one of those with nothing to tune
        assert (result.signatures, result.created, result.alerts_without_detections) == ([], 0, [])
        assert _items() == []

    def test_no_alerts_request_nothing(self, analyst_id):
        result = request_tuning([], person(analyst_id))

        assert (result.signatures, result.created) == ([], 0)
        assert _items() == []

    def test_requests_are_audited_with_the_requester(self, analyst_id, caplog):
        caplog.set_level(logging.INFO)
        alert = _alert(SIG_A, SIG_B)

        request_tuning([alert.uuid], person(analyst_id))

        (record,) = audit_records(caplog, "requested tuning")
        assert (record.alert_uuids, record.signature_uuids, record.actor_user_id) == (
            [alert.uuid], [SIG_A, SIG_B], analyst_id)

    def test_concurrent_requests_over_the_same_signatures_open_one_item_each(self, analyst_id):
        # read here: a thread loading an attribute of the test thread's session would share its connection
        alerts = [_alert(SIG_A, SIG_B, SIG_C).uuid for _ in range(6)]
        barrier = threading.Barrier(2, timeout=30)
        errors: list[BaseException] = []

        def request(chosen):
            try:
                barrier.wait()
                request_tuning(chosen, person(analyst_id))
            except BaseException as e:  # handed to the test thread, which asserts on it
                errors.append(e)

        threads = [threading.Thread(target=request, args=(alerts[:4],)),
                   threading.Thread(target=request, args=(list(reversed(alerts[2:])),))]
        for thread in threads:
            thread.start()
        for thread in threads:
            # bounded: each thread runs one transaction, retried a few times at most
            thread.join(timeout=60)

        assert not any(thread.is_alive() for thread in threads)
        assert errors == []
        for signature in (SIG_A, SIG_B, SIG_C):
            (item,) = _items(signature)
            assert len(_requests(item.id)) == 6


class TestLiveness:
    def test_a_request_goes_dead_when_its_alert_is_no_longer_fp(self, analyst_id):
        alert, other = _alert(SIG_A), _alert(SIG_A)
        request_tuning([alert.uuid, other.uuid], person(analyst_id))
        (item,) = _items(SIG_A)

        write_alert_disposition(alert, "DELIVERY")

        counts = item_counts(get_db(), [item.id])[item.id]
        assert (counts.live_requests, counts.total_requests) == (1, 2)

        # and live again when it goes back to FP
        write_alert_disposition(alert, "FALSE_POSITIVE")
        assert item_counts(get_db(), [item.id])[item.id].live_requests == 2


def _status(alert: Alert, *signatures: str, caller: int | None = None, may_write: bool = True,
            may_withdraw_any: bool = False):
    return alert_tuning_status(get_db(), alert.id, list(signatures), caller_user_id=caller, may_write=may_write,
                               may_withdraw_any=may_withdraw_any)


class TestAlertStatus:
    """What the alert page's disposition dialog shows of each signature on the alert."""

    def test_an_open_item_has_its_state_live_count_and_opening_time(self, analyst_id):
        alert, second, third = _alert(SIG_A), _alert(SIG_A), _alert(SIG_A)
        request_tuning([alert.uuid, second.uuid, third.uuid], person(analyst_id))
        write_alert_disposition(third, "DELIVERY")
        (item,) = _items(SIG_A)

        status = _status(alert, SIG_A)[SIG_A]

        assert (status.state, status.active, status.live_requests) == ("open", True, 2)
        assert status.opened_at == item.opened_at
        assert (status.closed_at, status.resolution_comment) == (None, None)

    def test_an_item_in_progress_is_still_the_signatures_status(self, analyst_id):
        alert = _alert(SIG_A)
        request_tuning([alert.uuid], person(analyst_id))
        (item,) = _items(SIG_A)
        change_state(item.id, "in_progress", person(analyst_id))

        status = _status(alert, SIG_A)[SIG_A]

        assert (status.state, status.active, status.live_requests) == ("in_progress", True, 1)

    def test_the_latest_closed_item_when_none_is_open(self, analyst_id):
        alert = _alert(SIG_A)
        request_tuning([alert.uuid], person(analyst_id))
        change_state(_items(SIG_A)[0].id, "declined", person(analyst_id), comment="working as intended")
        request_tuning([alert.uuid], person(analyst_id))
        change_state(_items(SIG_A)[1].id, "tuned", person(analyst_id), comment="narrowed the string")
        _, latest = _items(SIG_A)

        status = _status(alert, SIG_A, caller=analyst_id, may_withdraw_any=True)[SIG_A]

        assert (status.state, status.active, status.resolution_comment) == ("tuned", False, "narrowed the string")
        assert status.closed_at == latest.closed_at
        # a closed item's requests are its history: none to count as live, none to withdraw
        assert (status.live_requests, status.request_id, status.can_withdraw) == (0, None, False)

    def test_an_open_item_comes_before_an_earlier_closed_one(self, analyst_id):
        alert = _alert(SIG_A)
        request_tuning([alert.uuid], person(analyst_id))
        change_state(_items(SIG_A)[0].id, "tuned", person(analyst_id), comment="narrowed the string")
        request_tuning([alert.uuid], person(analyst_id))

        status = _status(alert, SIG_A)[SIG_A]

        assert (status.state, status.live_requests, status.closed_at, status.resolution_comment) == (
            "open", 1, None, None)

    def test_a_signature_never_queued_has_no_status(self, analyst_id):
        alert = _alert(SIG_A, SIG_B)
        request_tuning([alert.uuid], person(analyst_id), signature_uuids=[SIG_A])

        assert sorted(_status(alert, SIG_A, SIG_B)) == [SIG_A]
        assert _status(alert) == {}

    def test_the_statement_count_does_not_grow_with_the_signatures(self, analyst_id):
        many = [f"{number:08d}-4444-4444-8444-444444444444" for number in range(20)]
        one, twenty = _alert(SIG_A), _alert(*many)
        request_tuning([one.uuid, twenty.uuid], person(analyst_id))

        with count_queries() as for_one:
            assert len(_status(one, SIG_A)) == 1
        with count_queries() as for_twenty:
            assert len(_status(twenty, *many)) == 20

        assert len(for_one) == len(for_twenty)

    def test_the_rows_read_do_not_grow_with_the_items_table(self, analyst_id):
        """The alert page runs this on every view, and nothing deletes from the items table."""
        others = 500
        alert = _alert(SIG_A)
        request_tuning([alert.uuid], person(analyst_id))
        with private_transaction() as session:
            session.execute(insert(SignatureTuningItem), [
                {"signature_uuid": f"{number:08d}-5555-4555-8555-555555555555", "state": "tuned"}
                for number in range(others)])
        db = get_db()
        # the optimizer plans by the table's size, which InnoDB samples only in the background
        db.execute(text("ANALYZE TABLE signature_tuning_items")).all()

        def rows_read() -> int:
            # this session's handler counters: every row the server read from a table or an index
            return sum(int(value) for _, value in db.execute(text("SHOW SESSION STATUS LIKE 'Handler_read%'")))

        before = rows_read()
        assert _status(alert, SIG_A)[SIG_A].state == "open"

        # a scan reads every other signature's item
        assert rows_read() - before < others

    @pytest.mark.parametrize("requester, may_write, may_withdraw_any, expected", [
        ("caller", True, False, True),
        ("other", True, False, False),
        ("other", True, True, True),
        # withdrawing needs alert:write, whoever asks
        ("caller", False, False, False),
        ("other", False, True, False),
    ])
    def test_who_may_withdraw_the_alerts_request(self, analyst_id, other_analyst_id, requester, may_write,
                                                 may_withdraw_any, expected):
        alert = _alert(SIG_A)
        auth = person(analyst_id) if requester == "caller" else person(other_analyst_id, "tuning_other")
        request_tuning([alert.uuid], auth)
        (item,) = _items(SIG_A)

        status = _status(alert, SIG_A, caller=analyst_id, may_write=may_write,
                         may_withdraw_any=may_withdraw_any)[SIG_A]

        assert (status.request_id, status.can_withdraw) == (_request_id(item.id, alert), expected)

    def test_each_alerts_request_is_judged_by_its_own_requester(self, analyst_id, other_analyst_id):
        mine, theirs = _alert(SIG_A), _alert(SIG_A)
        request_tuning([mine.uuid], person(analyst_id))
        request_tuning([theirs.uuid], person(other_analyst_id, "tuning_other"))
        (item,) = _items(SIG_A)

        def withdrawable(alert):
            status = _status(alert, SIG_A, caller=analyst_id)[SIG_A]
            return status.request_id, status.can_withdraw

        # both alerts are checked so that taking either requester for the whole item fails one
        assert withdrawable(mine) == (_request_id(item.id, mine), True)
        assert withdrawable(theirs) == (_request_id(item.id, theirs), False)

    def test_another_alerts_request_is_not_this_alerts_to_withdraw(self, analyst_id):
        alert, other = _alert(SIG_A), _alert(SIG_A)
        request_tuning([other.uuid], person(analyst_id))

        status = _status(alert, SIG_A, caller=analyst_id, may_withdraw_any=True)[SIG_A]

        assert (status.state, status.live_requests, status.request_id, status.can_withdraw) == ("open", 1, None, False)


    def test_an_open_item_whose_requests_went_with_their_alerts(self, analyst_id):
        alert, other = _alert(SIG_A), _alert(SIG_A)
        request_tuning([other.uuid], person(analyst_id))
        with private_transaction() as session:
            session.execute(Alert.__table__.delete().where(Alert.id == other.id))

        status = _status(alert, SIG_A, caller=analyst_id, may_withdraw_any=True)[SIG_A]

        assert (status.state, status.live_requests, status.request_id, status.can_withdraw) == ("open", 0, None, False)


class TestStates:
    ALL = [state.value for state in TuningState]

    @pytest.mark.parametrize("start, target", [
        (start, target) for start in ("open", "in_progress") for target in sorted(TRANSITIONS[start])])
    def test_each_allowed_transition(self, analyst_id, caplog, start, target):
        caplog.set_level(logging.INFO)
        _alert_with_item = _alert(SIG_A)
        request_tuning([_alert_with_item.uuid], person(analyst_id))
        (item,) = _items(SIG_A)
        if start == "in_progress":
            change_state(item.id, "in_progress", person(analyst_id))

        change_state(item.id, target, person(analyst_id))

        (item,) = _items(SIG_A)
        closed = target in ("tuned", "declined")
        assert (item.state, item.active, item.closed_at is not None) == (target, None if closed else True, closed)
        assert item.closed_by_user_id == (analyst_id if closed else None)
        assert [(r.old_state, r.new_state) for r in audit_records(caplog, "changed signature tuning item")][-1] == (
            start, target)

    @pytest.mark.parametrize("start, target", [
        ("open", "open"), ("in_progress", "in_progress"),
        *[(final, target) for final in ("tuned", "declined") for target in ("open", "in_progress", "tuned", "declined")],
    ])
    def test_every_other_transition_conflicts(self, analyst_id, start, target):
        alert = _alert(SIG_A)
        request_tuning([alert.uuid], person(analyst_id))
        (item,) = _items(SIG_A)
        if start != "open":
            change_state(item.id, start, person(analyst_id))

        with pytest.raises(TuningConflict):
            change_state(item.id, target, person(analyst_id))

        assert _items(SIG_A)[0].state == start

    def test_tuning_records_the_version_and_comment(self, analyst_id):
        alert = _alert(SIG_A)
        request_tuning([alert.uuid], person(analyst_id))
        (item,) = _items(SIG_A)

        change_state(item.id, "tuned", person(analyst_id), comment=" narrowed the string ", version="0123abcd")

        (item,) = _items(SIG_A)
        assert (item.resolution_version, item.resolution_comment) == ("0123abcd", "narrowed the string")

    @pytest.mark.parametrize("state, fields", [
        ("in_progress", {"comment": "starting"}),
        ("open", {"comment": "giving it back"}),
        ("declined", {"version": "0123abcd"}),
        ("unknown", {}),
    ])
    def test_a_comment_or_version_where_none_is_recorded_is_refused(self, analyst_id, state, fields):
        alert = _alert(SIG_A)
        request_tuning([alert.uuid], person(analyst_id))
        (item,) = _items(SIG_A)

        with pytest.raises(InvalidTuningChange):
            change_state(item.id, state, person(analyst_id), **fields)

        assert _items(SIG_A)[0].state == "open"

    def test_an_unknown_item(self, analyst_id):
        with pytest.raises(TuningNotFound):
            change_state(987654, "tuned", person(analyst_id))


class TestWithdrawing:
    @pytest.fixture
    def item(self, analyst_id, other_analyst_id):
        """An open item with a request by the unittest analyst and one by another."""
        mine, theirs = _alert(SIG_A), _alert(SIG_A)
        request_tuning([mine.uuid], person(analyst_id))
        request_tuning([theirs.uuid], person(other_analyst_id, "tuning_other"))
        (item,) = _items(SIG_A)
        return item, mine, theirs

    def test_the_requester_withdraws_their_own_request(self, analyst_id, item, caplog):
        caplog.set_level(logging.INFO)
        item, mine, theirs = item
        updated_at = item.updated_at

        withdrawal = withdraw_request(_request_id(item.id, mine), person(analyst_id), may_withdraw_any=False,
                                      locations=None)

        (after,) = _items(SIG_A)
        assert [r.alert_id for r in _requests(item.id)] == [theirs.id]
        assert (after.state, withdrawal.closed) == ("open", False)
        assert after.updated_at > updated_at
        (record,) = audit_records(caplog, "withdrew signature tuning request")
        assert (record.alert_uuid, record.requester_user_id, record.actor_user_id) == (mine.uuid, analyst_id, analyst_id)

    def test_another_analysts_request_is_refused(self, analyst_id, item):
        item, _, theirs = item

        with pytest.raises(TuningForbidden):
            withdraw_request(_request_id(item.id, theirs), person(analyst_id), may_withdraw_any=False, locations=None)

        assert len(_requests(item.id)) == 2

    def test_a_holder_of_signature_tune_withdraws_anyones(self, analyst_id, other_analyst_id, item, caplog):
        caplog.set_level(logging.INFO)
        item, _, theirs = item

        withdraw_request(_request_id(item.id, theirs), person(analyst_id), may_withdraw_any=True, locations=None)

        assert len(_requests(item.id)) == 1
        (record,) = audit_records(caplog, "withdrew signature tuning request")
        assert (record.requester_user_id, record.actor_user_id) == (other_analyst_id, analyst_id)

    def test_a_request_whose_user_was_deleted_needs_signature_tune(self, analyst_id):
        alert = _alert(SIG_A)
        ghost = add_user("tuning_ghost", "tuning_ghost@localhost", "Ghost", "password")
        request_tuning([alert.uuid], person(ghost.id, "tuning_ghost"))
        delete_user("tuning_ghost")
        (item,) = _items(SIG_A)
        request_id = _request_id(item.id, alert)

        with pytest.raises(TuningForbidden):
            withdraw_request(request_id, person(analyst_id), may_withdraw_any=False, locations=None)
        withdraw_request(request_id, person(analyst_id), may_withdraw_any=True, locations=None)

    def test_withdrawing_the_last_request_declines_the_item(self, analyst_id, other_analyst_id, item):
        item, mine, theirs = item
        withdraw_request(_request_id(item.id, mine), person(analyst_id), may_withdraw_any=False, locations=None)

        withdrawal = withdraw_request(_request_id(item.id, theirs), person(analyst_id), may_withdraw_any=True,
                                      locations=None)

        (after,) = _items(SIG_A)
        assert withdrawal.closed
        assert (after.state, after.active, after.resolution_comment, after.closed_by_user_id) == (
            "declined", None, ALL_REQUESTS_WITHDRAWN, analyst_id)
        assert after.closed_at is not None

    def test_a_closed_items_requests_are_its_history(self, analyst_id, item):
        item, mine, _ = item
        change_state(item.id, "tuned", person(analyst_id))

        with pytest.raises(TuningConflict):
            withdraw_request(_request_id(item.id, mine), person(analyst_id), may_withdraw_any=True, locations=None)

        assert len(_requests(item.id)) == 2

    def test_a_request_on_an_alert_this_node_does_not_show(self, analyst_id, item):
        item, mine, _ = item

        with pytest.raises(TuningNotFound):
            withdraw_request(_request_id(item.id, mine), person(analyst_id), may_withdraw_any=True,
                             locations=["another-node"])

        assert len(_requests(item.id)) == 2

    def test_an_unknown_request(self, analyst_id):
        with pytest.raises(TuningNotFound):
            withdraw_request(987654, person(analyst_id), may_withdraw_any=True, locations=None)


MONITOR = "data_health"
EVIDENCE = "row count fell 90%\nexpected 1200, saw 118"


def _monitor_request(auth, reference: str = "splunk:proxy:2026-11-02", signature_uuid: str = SIG_A,
                     monitor: str = MONITOR, comment: str | None = EVIDENCE):
    return request_monitor_tuning(signature_uuid, "hunt", "v-monitor", monitor, reference, comment, auth)


def _listed_by_default() -> list[int]:
    db = get_db()
    db.expire_all()
    return list(db.execute(select(SignatureTuningItem.id).where(*default_listing_conditions())
                           .order_by(SignatureTuningItem.id)).scalars())


class TestMonitorRequests:
    """A monitor asking for a signature to be tuned without an alert (*Requests from monitors*)."""

    def test_a_monitor_request_opens_an_item(self, analyst_id, caplog):
        caplog.set_level(logging.INFO)

        result = request_monitor_tuning(SIG_A, "hunt", "v-monitor", MONITOR, "splunk:proxy:2026-11-02",
                                        "row count fell 90%\r\nexpected 1200, saw 118  ", person(analyst_id))

        (item,) = _items(SIG_A)
        (request,) = _requests(item.id)
        assert (result.item_id, result.request_id, result.created) == (item.id, request.id, True)
        assert (item.state, item.active, item.signature_family) == ("open", True, "hunt")
        assert (request.alert_id, request.monitor, request.monitor_reference, request.user_id,
                request.signature_version, request.comment) == (
            None, MONITOR, "splunk:proxy:2026-11-02", analyst_id, "v-monitor", EVIDENCE)
        (record,) = audit_records(caplog, f"monitor {MONITOR} requested tuning")
        assert (record.signature_uuid, record.monitor, record.monitor_reference, record.tuning_item_id,
                record.tuning_request_id, record.actor_user_id) == (
            SIG_A, MONITOR, "splunk:proxy:2026-11-02", item.id, request.id, analyst_id)

    def test_a_monitor_request_joins_the_open_item_and_moves_it(self, analyst_id):
        alert = _alert(SIG_A)
        request_tuning([alert.uuid], person(analyst_id))
        (before,) = _items(SIG_A)
        requested_at, updated_at = before.last_requested_at, before.updated_at

        result = _monitor_request(person(analyst_id))

        (after,) = _items(SIG_A)
        assert (result.item_id, result.created) == (before.id, True)
        assert [(r.alert_id, r.monitor) for r in _requests(after.id)] == [(alert.id, None), (None, MONITOR)]
        assert after.last_requested_at > requested_at
        assert after.updated_at > updated_at

    def test_asking_again_with_the_same_reference_adds_nothing(self, analyst_id, caplog):
        caplog.set_level(logging.INFO)
        first = _monitor_request(person(analyst_id))
        (before,) = _items(SIG_A)
        requested_at, updated_at = before.last_requested_at, before.updated_at

        again = _monitor_request(person(analyst_id), comment="a newer reading")

        (after,) = _items(SIG_A)
        assert (again.item_id, again.request_id, again.created) == (first.item_id, first.request_id, False)
        assert [r.comment for r in _requests(after.id)] == [EVIDENCE]
        assert (after.last_requested_at, after.updated_at) == (requested_at, updated_at)
        assert len(audit_records(caplog, f"monitor {MONITOR} requested tuning")) == 1

    def test_another_reference_or_monitor_adds_a_request(self, analyst_id):
        first = _monitor_request(person(analyst_id))

        other_reference = _monitor_request(person(analyst_id), reference="splunk:proxy:2026-11-03")
        other_monitor = _monitor_request(person(analyst_id), monitor="volume_watch")

        assert (other_reference.created, other_monitor.created) == (True, True)
        assert len({first.request_id, other_reference.request_id, other_monitor.request_id}) == 3
        (item,) = _items(SIG_A)
        assert len(_requests(item.id)) == 3

    def test_the_same_reference_after_the_item_closed_opens_a_new_one(self, analyst_id):
        first = _monitor_request(person(analyst_id))
        change_state(first.item_id, "declined", person(analyst_id), comment="the source was down")

        again = _monitor_request(person(analyst_id))

        old, new = _items(SIG_A)
        assert (old.id, old.state, new.id, new.state) == (first.item_id, "declined", again.item_id, "open")
        assert again.created

    @pytest.mark.parametrize("monitor, reference", [
        ("", "splunk:proxy"), (MONITOR, ""), ("m" * 65, "splunk:proxy"), (MONITOR, "r" * 129)])
    def test_a_missing_or_overlong_monitor_or_reference_is_refused(self, analyst_id, monitor, reference):
        with pytest.raises(ValueError):
            request_monitor_tuning(SIG_A, "hunt", "v-monitor", monitor, reference, None, person(analyst_id))

        assert _items() == []

    def test_concurrent_requests_with_the_same_reference_write_one(self, analyst_id):
        barrier = threading.Barrier(2, timeout=30)
        results, errors = [], []

        def request():
            try:
                barrier.wait()
                results.append(_monitor_request(person(analyst_id)))
            except BaseException as e:  # handed to the test thread, which asserts on it
                errors.append(e)

        threads = [threading.Thread(target=request) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            # bounded: each thread runs one transaction, retried a few times at most
            thread.join(timeout=60)

        assert not any(thread.is_alive() for thread in threads)
        assert errors == []
        assert sorted(result.created for result in results) == [False, True]
        (item,) = _items(SIG_A)
        assert len(_requests(item.id)) == 1

    def test_it_is_live_while_its_item_is_open(self, analyst_id):
        result = _monitor_request(person(analyst_id))

        counts = item_counts(get_db(), [result.item_id])[result.item_id]
        assert (counts.live_requests, counts.total_requests, counts.versions) == (1, 1, ("v-monitor",))
        assert _listed_by_default() == [result.item_id]

        change_state(result.item_id, "in_progress", person(analyst_id))
        assert item_counts(get_db(), [result.item_id])[result.item_id].live_requests == 1

        change_state(result.item_id, "tuned", person(analyst_id))
        assert item_counts(get_db(), [result.item_id])[result.item_id].live_requests == 0
        assert _listed_by_default() == []

    def test_it_keeps_an_item_whose_alerts_went_tp_in_the_default_listing(self, analyst_id):
        alert = _alert(SIG_A)
        request_tuning([alert.uuid], person(analyst_id))
        write_alert_disposition(alert, "DELIVERY")
        (item,) = _items(SIG_A)
        assert _listed_by_default() == []

        _monitor_request(person(analyst_id))

        assert _listed_by_default() == [item.id]
        counts = item_counts(get_db(), [item.id])[item.id]
        assert (counts.live_requests, counts.total_requests) == (1, 2)

    def test_the_alert_page_counts_it_but_it_is_not_the_alerts_to_withdraw(self, analyst_id):
        alert = _alert(SIG_A)
        request_tuning([alert.uuid], person(analyst_id))
        _monitor_request(person(analyst_id))
        (item,) = _items(SIG_A)

        status = _status(alert, SIG_A, caller=analyst_id)[SIG_A]

        assert (status.state, status.live_requests, status.request_id, status.can_withdraw) == (
            "open", 2, _request_id(item.id, alert), True)

    def test_the_alert_page_counts_it_on_an_item_with_only_monitor_requests(self, analyst_id):
        alert = _alert(SIG_A)
        _monitor_request(person(analyst_id))

        status = _status(alert, SIG_A, caller=analyst_id, may_withdraw_any=True)[SIG_A]

        assert (status.state, status.live_requests, status.request_id, status.can_withdraw) == ("open", 1, None, False)


class TestWithdrawingMonitorRequests:
    def test_the_requester_withdraws_it_and_the_last_one_declines_the_item(self, analyst_id, caplog):
        caplog.set_level(logging.INFO)
        result = _monitor_request(person(analyst_id))

        withdrawal = withdraw_request(result.request_id, person(analyst_id), may_withdraw_any=False, locations=None)

        (item,) = _items(SIG_A)
        assert _requests(item.id) == []
        assert (withdrawal.closed, withdrawal.alert_uuid, withdrawal.monitor) == (True, None, MONITOR)
        assert (item.state, item.resolution_comment) == ("declined", ALL_REQUESTS_WITHDRAWN)
        (record,) = audit_records(caplog, "withdrew signature tuning request")
        assert f"from monitor {MONITOR} (reference splunk:proxy:2026-11-02)" in record.getMessage()
        assert (record.alert_uuid, record.monitor, record.monitor_reference, record.requester_user_id) == (
            None, MONITOR, "splunk:proxy:2026-11-02", analyst_id)

    def test_another_analyst_is_refused(self, analyst_id, other_analyst_id):
        result = _monitor_request(person(other_analyst_id, "tuning_other"))

        with pytest.raises(TuningForbidden):
            withdraw_request(result.request_id, person(analyst_id), may_withdraw_any=False, locations=None)

        assert len(_requests(result.item_id)) == 1

    def test_a_holder_of_signature_tune_withdraws_it(self, analyst_id, other_analyst_id):
        alert = _alert(SIG_A)
        request_tuning([alert.uuid], person(analyst_id))
        result = _monitor_request(person(other_analyst_id, "tuning_other"))

        withdrawal = withdraw_request(result.request_id, person(analyst_id), may_withdraw_any=True, locations=None)

        assert withdrawal.closed is False
        assert [r.alert_id for r in _requests(result.item_id)] == [alert.id]

    def test_a_monitor_without_a_user_needs_signature_tune(self, analyst_id):
        result = _monitor_request(person(None, "data_health"))

        with pytest.raises(TuningForbidden):
            withdraw_request(result.request_id, person(analyst_id), may_withdraw_any=False, locations=None)
        withdraw_request(result.request_id, person(analyst_id), may_withdraw_any=True, locations=None)

    def test_node_scoping_does_not_hide_it(self, analyst_id):
        result = _monitor_request(person(analyst_id))

        withdrawal = withdraw_request(result.request_id, person(analyst_id), may_withdraw_any=False,
                                      locations=["another-node"])

        assert withdrawal.closed

    def test_a_closed_items_monitor_request_is_its_history(self, analyst_id):
        result = _monitor_request(person(analyst_id))
        change_state(result.item_id, "tuned", person(analyst_id))

        with pytest.raises(TuningConflict):
            withdraw_request(result.request_id, person(analyst_id), may_withdraw_any=True, locations=None)


def test_deleting_an_alert_deletes_its_requests(analyst_id):
    alert = _alert(SIG_A)
    request_tuning([alert.uuid], person(analyst_id))
    (item,) = _items(SIG_A)

    with private_transaction() as session:
        session.execute(Alert.__table__.delete().where(Alert.id == alert.id))

    assert _requests(item.id) == []
