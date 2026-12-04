import logging

import fakeredis
import pytest
import redis

import saq.rate_limit
from saq.constants import REDIS_DB_RATE_LIMIT
from saq.rate_limit import pause, reset_connection, take_slot


class _Clock:
    def __init__(self):
        self.t = 1_000_000.0

    def time(self):
        return self.t


@pytest.fixture
def server(monkeypatch):
    """Each call to get_redis_connection is a new connection to one fake server, as it is for a
    process on another node."""
    server = fakeredis.FakeServer()
    databases = []

    def _connection(database, config_name=None):
        databases.append(database)
        return fakeredis.FakeStrictRedis(server=server, db=database, decode_responses=True)

    monkeypatch.setattr(saq.rate_limit, "get_redis_connection", _connection)
    server.databases = databases
    return server


@pytest.fixture
def clock(monkeypatch):
    clock = _Clock()
    monkeypatch.setattr(saq.rate_limit, "time", clock)
    return clock


@pytest.mark.unit
def test_a_budget_gives_out_its_slots_then_says_when_the_oldest_frees(server, clock):
    assert take_slot("vendor", 2, 60, fail_open=True) == 0
    clock.t += 10
    assert take_slot("vendor", 2, 60, fail_open=True) == 0
    clock.t += 10

    assert take_slot("vendor", 2, 60, fail_open=True) == pytest.approx(40)

    clock.t += 40.5
    assert take_slot("vendor", 2, 60, fail_open=True) == 0
    assert server.databases[0] == REDIS_DB_RATE_LIMIT


@pytest.mark.unit
def test_a_refused_request_takes_no_slot(server, clock):
    assert take_slot("vendor", 1, 60, fail_open=True) == 0
    for _ in range(5):
        clock.t += 1
        assert take_slot("vendor", 1, 60, fail_open=True) > 0

    clock.t = 1_000_000.0 + 60.5
    assert take_slot("vendor", 1, 60, fail_open=True) == 0


@pytest.mark.unit
def test_every_process_shares_one_window(server, clock):
    assert take_slot("vendor", 1, 60, fail_open=True) == 0

    # another process: its own connection, the same redis
    reset_connection()
    assert take_slot("vendor", 1, 60, fail_open=True) == pytest.approx(60)
    assert len(server.databases) == 2


@pytest.mark.unit
def test_limits_are_kept_apart_by_name(server, clock):
    assert take_slot("vendor-a", 1, 60, fail_open=True) == 0
    assert take_slot("vendor-b", 1, 60, fail_open=True) == 0
    pause("vendor-a", 30)

    assert take_slot("vendor-b", 2, 60, fail_open=True) == 0


@pytest.mark.unit
def test_a_pause_holds_every_slot_back_until_it_ends(server, clock):
    pause("vendor", 30)

    wait = take_slot("vendor", 5, 60, fail_open=True)

    assert 29 < wait <= 30
    # the pause took no slot: once it is gone, the whole budget is there
    fakeredis.FakeStrictRedis(server=server, db=REDIS_DB_RATE_LIMIT).delete("rate_limit:vendor:paused")
    assert [take_slot("vendor", 5, 60, fail_open=True) for _ in range(5)] == [0] * 5


@pytest.mark.unit
@pytest.mark.parametrize("fail_open, wait", [(True, 0), (False, 60)])
def test_without_redis_a_slot_follows_the_callers_policy(server, fail_open, wait, caplog):
    server.connected = False

    with caplog.at_level(logging.WARNING):
        assert take_slot("vendor", 5, 60, fail_open=fail_open) == wait

    assert "rate limit vendor slot (redis) unavailable" in caplog.text


@pytest.mark.unit
def test_an_unexpected_redis_failure_is_logged_with_its_traceback(monkeypatch, caplog):
    def _broken(database, config_name=None):
        raise redis.ResponseError("NOSCRIPT")

    monkeypatch.setattr(saq.rate_limit, "get_redis_connection", _broken)

    with caplog.at_level(logging.ERROR):
        assert take_slot("vendor", 5, 60, fail_open=False) == 60

    errors = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert errors and errors[0].exc_info and errors[0].rate_limit == "vendor"


@pytest.mark.unit
def test_a_pause_redis_did_not_record_is_logged_not_raised(server, caplog):
    server.connected = False

    with caplog.at_level(logging.WARNING):
        pause("vendor", 30)

    assert "rate limit vendor pause (redis) unavailable" in caplog.text


@pytest.mark.unit
@pytest.mark.parametrize("budget, window", [(0, 60), (5, 0)])
def test_a_budget_that_allows_no_call_is_refused(server, budget, window):
    with pytest.raises(ValueError):
        take_slot("vendor", budget, window, fail_open=True)


@pytest.mark.unit
@pytest.mark.parametrize("seconds", [0, -1, float("inf"), float("nan")])
def test_a_pause_that_never_ends_or_never_starts_is_refused(server, seconds):
    with pytest.raises(ValueError):
        pause("vendor", seconds)
