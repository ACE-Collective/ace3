"""GET /ai/v1/alerts/{alert_uuid}/observables/{observable_uuid}/content."""

import json
import os
import uuid

import pytest
import pytest_asyncio

from aceapi_ai.alerts import service as files_service
from aceapi_ai.alerts.schemas import MAX_FILE_CONTENT_LENGTH
from aceapi_ai.ratelimit import RateLimitExceeded, rate_limiter
from saq.analysis.serialize.root_serializer import KEY_OBSERVABLE_STORE
from saq.constants import F_TEST
from saq.database.util.alert import ALERT
from saq.environment import get_base_dir
from saq.observables.file import KEY_FILE_PATH
from tests.aceapi_ai.conftest import api_key_client
from tests.aceapi_v2.conftest import make_api_key
from tests.saq.helpers import create_root_analysis

pytestmark = pytest.mark.integration


@pytest_asyncio.fixture
async def file_client(_override_db_session, session, test_user):
    key = await make_api_key(session, test_user.id, inherit=False, scope=[("ai", "file")])
    async with api_key_client(key) as client:
        yield client


def _alert_with_file(tmpdir, content: bytes):
    """An alert with one file observable and one observable that is not a file."""
    root = create_root_analysis(uuid=str(uuid.uuid4()))
    root.initialize_storage()
    source = tmpdir / "sample.bin"
    source.write_binary(content)
    file_observable = root.add_file_observable(str(source))
    other = root.add_observable_by_spec(F_TEST, "not a file")
    root.save()
    ALERT(root)
    return root, file_observable, other


def _path(alert_uuid: str, observable_uuid: str) -> str:
    return f"/alerts/{alert_uuid}/observables/{observable_uuid}/content"


def _record_file_path(root, observable_uuid: str, file_path: str) -> None:
    json_path = os.path.join(get_base_dir(), root.storage_dir, "data.json")
    with open(json_path) as fp:
        data = json.load(fp)
    data[KEY_OBSERVABLE_STORE][observable_uuid][KEY_FILE_PATH] = file_path
    with open(json_path, "w") as fp:
        json.dump(data, fp)


@pytest.mark.asyncio
async def test_needs_ai_file(unauth_client, ai_scoped_client, file_client, tmpdir):
    root, file_observable, _ = _alert_with_file(tmpdir, b"data")
    path = _path(root.uuid, file_observable.uuid)

    assert (await unauth_client.get(path)).status_code == 401
    # ai:alert does not reach file content
    assert (await ai_scoped_client.get(path)).status_code == 403
    assert (await file_client.get(path)).status_code == 200


@pytest.mark.asyncio
async def test_text_is_read_by_range_and_audited(file_client, tmpdir, caplog):
    content = ("café " * 20).encode()
    root, file_observable, _ = _alert_with_file(tmpdir, content)
    path = _path(root.uuid, file_observable.uuid)

    text = ""
    offset = 0
    with caplog.at_level("INFO", logger="ace.ai_audit"):
        while offset is not None:
            response = await file_client.get(path, params={"offset": offset, "length": 16})
            assert response.status_code == 200, response.text
            body = response.json()
            assert body["size"] == len(content)
            # a range that would end inside an é stops before it
            assert "\ufffd" not in body["content"]
            text += body["content"]
            offset = body["next_offset"]

    assert text == content.decode()
    events = [json.loads(r.message.removeprefix("AI_AUDIT ")) for r in caplog.records if r.name == "ace.ai_audit"]
    assert events[0]["event"] == "file_content"
    assert (events[0]["alert_uuid"], events[0]["observable_uuid"]) == (root.uuid, file_observable.uuid)
    assert (events[0]["offset"], events[0]["returned"], events[0]["size"]) == (0, 15, len(content))
    assert "content" not in events[0]


@pytest.mark.asyncio
async def test_hex_counts_offsets_from_the_start_of_the_file(file_client, tmpdir):
    root, file_observable, _ = _alert_with_file(tmpdir, b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\xff\xfe" + b"payload" * 8)

    body = (await file_client.get(_path(root.uuid, file_observable.uuid),
                                  params={"mode": "hex", "offset": 5, "length": 32})).json()
    assert body["content"].startswith("00000005  00 00 00 04 00 ff fe 70")
    assert (body["length"], body["next_offset"]) == (32, 37)


@pytest.mark.asyncio
async def test_bounds(file_client, tmpdir):
    root, file_observable, _ = _alert_with_file(tmpdir, b"0123456789")
    path = _path(root.uuid, file_observable.uuid)

    body = (await file_client.get(path, params={"offset": 10})).json()
    assert (body["content"], body["length"], body["next_offset"]) == ("", 0, None)
    assert (await file_client.get(path, params={"offset": 11})).status_code == 416
    for params in ({"offset": -1}, {"length": 0}, {"length": MAX_FILE_CONTENT_LENGTH + 1}, {"mode": "base64"}):
        assert (await file_client.get(path, params=params)).status_code == 422, params


@pytest.mark.asyncio
async def test_unknown_alert_or_file_is_404(file_client, tmpdir):
    root, file_observable, other = _alert_with_file(tmpdir, b"data")

    assert (await file_client.get(_path(str(uuid.uuid4()), file_observable.uuid))).status_code == 404
    assert (await file_client.get(_path(root.uuid, str(uuid.uuid4())))).status_code == 404
    assert (await file_client.get(_path(root.uuid, other.uuid))).status_code == 404

    os.remove(file_observable.full_path)
    assert (await file_client.get(_path(root.uuid, file_observable.uuid))).status_code == 404


@pytest.mark.asyncio
async def test_never_reads_outside_the_alerts_files(file_client, tmpdir, caplog):
    root, file_observable, _ = _alert_with_file(tmpdir, b"data")
    outside = tmpdir / "outside.txt"
    outside.write_binary(b"not the alert's")
    os.symlink(str(outside), os.path.join(os.path.dirname(file_observable.full_path), "link.txt"))
    path = _path(root.uuid, file_observable.uuid)

    for recorded in ("../data.json", str(outside), ".", "link.txt"):
        _record_file_path(root, file_observable.uuid, recorded)
        caplog.clear()
        assert (await file_client.get(path)).status_code == 404, recorded
        assert any(r.levelname == "WARNING" and "refusing to read file observable" in r.getMessage()
                   for r in caplog.records), recorded


@pytest.mark.asyncio
async def test_rate_limited_in_its_own_bucket(file_client, monkeypatch, tmpdir):
    root, file_observable, _ = _alert_with_file(tmpdir, b"data")

    def refuse(backend_name, limits):
        assert backend_name == files_service.FILE_CONTENT_LIMIT_NAME
        raise RateLimitExceeded("rate", "simulated exhaustion", retry_after_seconds=7)

    monkeypatch.setattr(rate_limiter, "check_request", refuse)
    response = await file_client.get(_path(root.uuid, file_observable.uuid))
    assert response.status_code == 429
    assert response.headers["retry-after"] == "7"
