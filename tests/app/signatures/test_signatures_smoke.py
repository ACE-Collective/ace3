"""Smoke tests for the /signatures blueprint.

Like /admin, the area renders pages and nothing else: the Yara QA Results page is a shell whose
script gets everything from /api/v2/signatures/yara-qa (covered by tests/aceapi_v2/yara_qa/), and
the Samples pages are shells over /api/v2/svs/samples and the Validations pages over
/api/v2/svs/yara/validations (tests/aceapi_v2/svs/), and the Tuning page over
/api/v2/signatures/tuning (tests/aceapi_v2/signature_tuning/). These tests assert
that boundary, and the signature:read gate on the area and its nav link.
"""

import pytest
from flask import url_for
from sqlalchemy import select

from aceapi_v2.svs.yara.validations.service import report_path
from app.signatures.views import hub as hub_views
from app.signatures.views.hub import SIGNATURE_MODULES
from saq.constants import QUEUE_DEFAULT
from saq.database.model import SavedFilter, User
from saq.database.pool import get_db
from saq.database.util.user_management import add_user, delete_user
from saq.permissions.user import add_user_permission

pytestmark = pytest.mark.integration

SHA256 = "a" * 64
RULE_UUID = "00000000-0000-0000-0000-000000000001"
VALIDATION_UUID = "00000000-0000-0000-0000-0000000000aa"

# the nav link is `<a ... >Signatures</a>`; the hub heading is an <h2>, so this matches only the link
SIGNATURES_NAV_LINK = b">Signatures</a>"


def _make_user(username, perms):
    user = add_user(
        username=username,
        email=f"{username}@localhost",
        display_name=username,
        password="TestPass123!",
        queue=QUEUE_DEFAULT,
        timezone="UTC",
    )
    for major, minor in perms:
        add_user_permission(user.id, major, minor)
    return user


def _login(client, username):
    client.post(url_for("auth.login"), data={"username": username, "password": "TestPass123!"})


def _sample_pages():
    return (url_for("signatures.samples"),
            url_for("signatures.sample_detail", sha256=SHA256, rule_uuid=RULE_UUID))


def _validation_pages():
    return (url_for("signatures.validations"),
            url_for("signatures.validation_detail", validation_uuid=VALIDATION_UUID))


def _saved_filter_names(username, screen):
    get_db().expire_all()
    return sorted(get_db().execute(
        select(SavedFilter.name).join(User, User.id == SavedFilter.user_id)
        .where(User.username == username, SavedFilter.screen == screen)).scalars().all())


@pytest.fixture
def signature_reader():
    _make_user("sig_reader", [("signature", "read")])
    yield "sig_reader"
    delete_user("sig_reader")


@pytest.fixture
def signature_downloader():
    _make_user("sig_downloader", [("signature", "read"), ("signature", "download")])
    yield "sig_downloader"
    delete_user("sig_downloader")


@pytest.fixture
def signature_purger():
    _make_user("sig_purger", [("signature", "read"), ("signature", "qa_purge")])
    yield "sig_purger"
    delete_user("sig_purger")


@pytest.fixture
def signature_actor():
    _make_user("sig_actor", [("signature", "read"), ("alert", "write"), ("svs", "admin")])
    yield "sig_actor"
    delete_user("sig_actor")


class TestSignaturesIsPagesOnly:
    def test_signatures_blueprint_serves_only_get_pages(self, app):
        offenders = []
        for rule in app.url_map.iter_rules():
            if not str(rule).startswith("/signatures"):
                continue
            methods = rule.methods - {"HEAD", "OPTIONS"}
            if methods != {"GET"}:
                offenders.append((str(rule), sorted(methods)))
        assert offenders == [], f"non-GET signatures routes: {offenders}"


class TestSignaturesPages:
    def test_hub_requires_auth(self, app):
        with app.test_client() as client:
            resp = client.get(url_for("signatures.signatures_hub"))
            assert resp.status_code == 302
            assert "login" in resp.location

    def test_pages_render_for_a_signature_reader(self, app, signature_reader):
        with app.test_client() as client:
            _login(client, signature_reader)

            hub = client.get(url_for("signatures.signatures_hub"))
            assert hub.status_code == 200
            assert SIGNATURES_NAV_LINK in hub.data
            assert b"Yara QA Results" in hub.data
            assert url_for("signatures.yara_qa").encode() in hub.data

            page = client.get(url_for("signatures.yara_qa"))
            assert page.status_code == 200
            assert b"Yara QA Results" in page.data

    def test_page_is_driven_by_the_v2_api(self, app, signature_reader):
        with app.test_client() as client:
            _login(client, signature_reader)
            page = client.get(url_for("signatures.yara_qa")).data
            assert b'data-api="/api/v2/signatures/yara-qa"' in page
            assert b"signatures_yara_qa.js" in page

    def test_download_controls_follow_signature_download(self, app, signature_reader, signature_downloader):
        with app.test_client() as client:
            _login(client, signature_reader)
            assert b'data-can-download="false"' in client.get(url_for("signatures.yara_qa")).data

        with app.test_client() as client:
            _login(client, signature_downloader)
            assert b'data-can-download="true"' in client.get(url_for("signatures.yara_qa")).data

    def test_purge_controls_follow_signature_qa_purge(self, app, signature_reader, signature_purger):
        with app.test_client() as client:
            _login(client, signature_reader)
            assert b'data-can-purge="false"' in client.get(url_for("signatures.yara_qa")).data

        with app.test_client() as client:
            _login(client, signature_purger)
            assert b'data-can-purge="true"' in client.get(url_for("signatures.yara_qa")).data


class TestRegisteredModules:
    """register_signature_module(): an integration's page gets a tile beside the core ones."""

    def test_a_registered_module_replaces_the_tile_of_its_endpoint(self, app, signature_reader, monkeypatch):
        monkeypatch.setattr(hub_views, "SIGNATURE_MODULES", list(hub_views.SIGNATURE_MODULES))
        hub_views.register_signature_module("signatures.yara_qa", "QA, from an integration", "registered")
        with app.test_client() as client:
            _login(client, signature_reader)
            hub = client.get(url_for("signatures.signatures_hub")).data
        assert hub.count(url_for("signatures.yara_qa").encode()) == 1
        assert b"QA, from an integration" in hub and b"Yara QA Results" not in hub

    def test_a_module_whose_endpoint_is_not_registered_is_not_shown(self, app, signature_reader, monkeypatch):
        monkeypatch.setattr(hub_views, "SIGNATURE_MODULES", list(hub_views.SIGNATURE_MODULES))
        hub_views.register_signature_module("not_installed.index", "Not installed", "no such page")
        with app.test_client() as client:
            _login(client, signature_reader)
            assert b"Not installed" not in client.get(url_for("signatures.signatures_hub")).data

    def test_the_tile_follows_its_permission(self, app, signature_reader, monkeypatch):
        monkeypatch.setattr(hub_views, "SIGNATURE_MODULES", list(hub_views.SIGNATURE_MODULES))
        hub_views.register_signature_module("signatures.yara_qa", "Needs svs admin", "gated", "svs", "admin")
        with app.test_client() as client:
            _login(client, signature_reader)
            assert b"Needs svs admin" not in client.get(url_for("signatures.signatures_hub")).data


class TestSamplesPages:
    def test_hub_shows_the_samples_card(self, app, signature_reader):
        with app.test_client() as client:
            _login(client, signature_reader)
            hub = client.get(url_for("signatures.signatures_hub")).data
            assert b"<h5 class=\"card-title\">Samples</h5>" in hub
            assert url_for("signatures.samples").encode() in hub

    def test_pages_render_for_a_signature_reader(self, app, signature_reader):
        with app.test_client() as client:
            _login(client, signature_reader)
            for page_url in _sample_pages():
                page = client.get(page_url)
                assert page.status_code == 200, page_url
                assert b'data-api="/api/v2/svs/samples"' in page.data
                assert b'data-screen="svs_samples"' in page.data
                assert b'data-tz="UTC"' in page.data
                assert b"signatures_samples.js" in page.data
                assert b"verdicts.js" in page.data

    def test_list_page_is_a_filter_list_page_with_saved_filters(self, app, signature_reader):
        with app.test_client() as client:
            _login(client, signature_reader)
            page = client.get(url_for("signatures.samples")).data
            for script in (b"ace_api.js", b"saved_filters.js", b"filter_list_page.js", b"signatures_samples.js"):
                assert script in page
            # the order matters: each script uses the ones before it
            positions = [page.index(script) for script in (b"js/ace_api.js", b"js/saved_filters.js", b"js/verdicts.js",
                                                             b"js/filter_list_page.js", b"js/signatures_samples.js")]
            assert positions == sorted(positions)
            assert b'id="save_filter_modal"' in page
            assert b'id="manage_filters_modal"' in page

    def test_detail_page_carries_the_sample_key(self, app, signature_reader):
        with app.test_client() as client:
            _login(client, signature_reader)
            page = client.get(url_for("signatures.sample_detail", sha256=SHA256, rule_uuid=RULE_UUID)).data
            assert f'data-sha256="{SHA256}"'.encode() in page
            assert f'data-rule-uuid="{RULE_UUID}"'.encode() in page
            # one sample has no list and no saved filters
            assert b"filter_list_page.js" not in page
            assert b'id="save_filter_modal"' not in page

    def test_detail_page_escapes_the_key(self, app, signature_reader):
        # the key is validated by the API, not the page, so the page must never trust it
        with app.test_client() as client:
            _login(client, signature_reader)
            page = client.get(url_for("signatures.sample_detail", sha256='x"><script>', rule_uuid=RULE_UUID))
            assert page.status_code == 200
            assert b'x"><script>' not in page.data

    def test_download_controls_follow_signature_download(self, app, signature_reader, signature_downloader):
        with app.test_client() as client:
            _login(client, signature_reader)
            for page_url in _sample_pages():
                assert b'data-can-download="false"' in client.get(page_url).data

        with app.test_client() as client:
            _login(client, signature_downloader)
            for page_url in _sample_pages():
                assert b'data-can-download="true"' in client.get(page_url).data

    def test_action_controls_follow_their_permissions(self, app, signature_reader, signature_actor):
        with app.test_client() as client:
            _login(client, signature_reader)
            for page_url in _sample_pages():
                page = client.get(page_url).data
                assert b'data-can-relabel="false"' in page
                assert b'data-can-admin="false"' in page

        with app.test_client() as client:
            _login(client, signature_actor)
            for page_url in _sample_pages():
                page = client.get(page_url).data
                assert b'data-can-relabel="true"' in page
                assert b'data-can-admin="true"' in page

    def test_only_the_detail_page_asks_for_a_reason(self, app, signature_reader):
        with app.test_client() as client:
            _login(client, signature_reader)
            assert b'id="sample_reason_modal"' in client.get(
                url_for("signatures.sample_detail", sha256=SHA256, rule_uuid=RULE_UUID)).data
            assert b'id="sample_reason_modal"' not in client.get(url_for("signatures.samples")).data

    def test_list_page_seeds_the_default_saved_filters_once(self, app, signature_reader):
        assert _saved_filter_names(signature_reader, "svs_samples") == []
        with app.test_client() as client:
            _login(client, signature_reader)
            client.get(url_for("signatures.samples"))
            assert _saved_filter_names(signature_reader, "svs_samples") == ["Conflicted", "Missing data"]

            client.get(url_for("signatures.samples"))
            assert _saved_filter_names(signature_reader, "svs_samples") == ["Conflicted", "Missing data"]

        # the alert screen's defaults are the manage page's business
        assert _saved_filter_names(signature_reader, "alerts") == []


class TestValidationsPages:
    def test_hub_shows_the_validations_card(self, app, signature_reader):
        with app.test_client() as client:
            _login(client, signature_reader)
            hub = client.get(url_for("signatures.signatures_hub")).data
            assert b"<h5 class=\"card-title\">Validations</h5>" in hub
            assert url_for("signatures.validations").encode() in hub

    def test_the_report_is_where_ci_links_to(self, app):
        # CI's comment links to report_path(); the page must be served there (the GUI is mounted at
        # /ace, which the test app leaves out)
        assert report_path(VALIDATION_UUID) == "/ace" + url_for("signatures.validation_detail", validation_uuid=VALIDATION_UUID)

    def test_pages_render_for_a_signature_reader(self, app, signature_reader):
        with app.test_client() as client:
            _login(client, signature_reader)
            for page_url in _validation_pages():
                page = client.get(page_url)
                assert page.status_code == 200, page_url
                assert b'data-api="/api/v2/svs/yara/validations"' in page.data
                assert b'data-screen="svs_validations"' in page.data
                assert b'data-tz="UTC"' in page.data
                assert f'data-samples-url="{url_for("signatures.samples")}"'.encode() in page.data
                assert b"signatures_validations.js" in page.data
                assert b"verdicts.js" in page.data

    def test_list_page_is_a_filter_list_page_with_saved_filters(self, app, signature_reader):
        with app.test_client() as client:
            _login(client, signature_reader)
            page = client.get(url_for("signatures.validations")).data
            # the order matters: each script uses the ones before it
            positions = [page.index(script) for script in (b"js/ace_api.js", b"js/saved_filters.js", b"js/verdicts.js",
                                                             b"js/filter_list_page.js", b"js/signatures_validations.js")]
            assert positions == sorted(positions)
            assert b'id="save_filter_modal"' in page
            assert b'id="manage_filters_modal"' in page

    def test_report_page_carries_the_validation_uuid(self, app, signature_reader):
        with app.test_client() as client:
            _login(client, signature_reader)
            page = client.get(url_for("signatures.validation_detail", validation_uuid=VALIDATION_UUID)).data
            assert f'data-validation-uuid="{VALIDATION_UUID}"'.encode() in page
            # one validation has no list and no saved filters
            assert b"filter_list_page.js" not in page
            assert b'id="save_filter_modal"' not in page

    def test_report_page_escapes_the_uuid(self, app, signature_reader):
        # the uuid is validated by the API, not the page, so the page must never trust it
        with app.test_client() as client:
            _login(client, signature_reader)
            page = client.get(url_for("signatures.validation_detail", validation_uuid='x"><script>'))
            assert page.status_code == 200
            assert b'x"><script>' not in page.data

    def test_download_controls_follow_signature_download(self, app, signature_reader, signature_downloader):
        with app.test_client() as client:
            _login(client, signature_reader)
            for page_url in _validation_pages():
                assert b'data-can-download="false"' in client.get(page_url).data

        with app.test_client() as client:
            _login(client, signature_downloader)
            for page_url in _validation_pages():
                assert b'data-can-download="true"' in client.get(page_url).data

    def test_list_page_seeds_the_default_saved_filters_once(self, app, signature_reader):
        assert _saved_filter_names(signature_reader, "svs_validations") == []
        with app.test_client() as client:
            _login(client, signature_reader)
            client.get(url_for("signatures.validations"))
            assert _saved_filter_names(signature_reader, "svs_validations") == ["Failed", "Has regressions"]

            client.get(url_for("signatures.validations"))
            assert _saved_filter_names(signature_reader, "svs_validations") == ["Failed", "Has regressions"]

        # each screen seeds its own defaults
        assert _saved_filter_names(signature_reader, "svs_samples") == []


class TestTuningPage:
    def test_hub_shows_the_tuning_card(self, app, signature_reader):
        with app.test_client() as client:
            _login(client, signature_reader)
            hub = client.get(url_for("signatures.signatures_hub")).data
            assert b"<h5 class=\"card-title\">Tuning</h5>" in hub
            assert url_for("signatures.tuning").encode() in hub
            assert (b"Signatures analysts asked to have tuned after dispositioning alerts as false positives, "
                    b"and what became of each request.") in hub

    def test_the_card_follows_its_own_permission(self, app, signature_reader, monkeypatch):
        # nobody without signature:read reaches the hub, so the card's own gate is shown by naming a
        # permission the reader lacks
        card = next(module for module in SIGNATURE_MODULES if module["endpoint"] == "signatures.tuning")
        assert (card["major"], card["minor"]) == ("signature", "read")
        monkeypatch.setitem(card, "minor", "tune")
        with app.test_client() as client:
            _login(client, signature_reader)
            hub = client.get(url_for("signatures.signatures_hub")).data
            assert b"<h5 class=\"card-title\">Tuning</h5>" not in hub
            assert b"<h5 class=\"card-title\">Samples</h5>" in hub

    def test_page_is_a_shell_over_the_tuning_api(self, app, signature_reader):
        with app.test_client() as client:
            _login(client, signature_reader)
            page = client.get(url_for("signatures.tuning"))
            assert page.status_code == 200
            assert b'data-api="/api/v2/signatures/tuning"' in page.data
            assert b'data-screen="signature_tuning"' in page.data
            assert b'data-tz="UTC"' in page.data
            assert f'data-alert-url="{url_for("analysis.index")}"'.encode() in page.data
            assert b'id="tuning_requests_modal"' in page.data

    def test_page_is_a_filter_list_page_with_saved_filters(self, app, signature_reader):
        with app.test_client() as client:
            _login(client, signature_reader)
            page = client.get(url_for("signatures.tuning")).data
            # the order matters: each script uses the ones before it
            positions = [page.index(script) for script in (b"js/ace_api.js", b"js/saved_filters.js",
                                                             b"js/filter_list_page.js", b"js/signatures_tuning.js")]
            assert positions == sorted(positions)
            assert b'id="save_filter_modal"' in page
            assert b'id="manage_filters_modal"' in page

    def test_the_request_list_follows_alert_read(self, app, signature_reader):
        with app.test_client() as client:
            _login(client, signature_reader)
            assert b'data-can-read-alerts="false"' in client.get(url_for("signatures.tuning")).data

        _make_user("sig_alert_reader", [("signature", "read"), ("alert", "read")])
        try:
            with app.test_client() as client:
                _login(client, "sig_alert_reader")
                assert b'data-can-read-alerts="true"' in client.get(url_for("signatures.tuning")).data
        finally:
            delete_user("sig_alert_reader")

    def test_page_seeds_the_default_saved_filters_once(self, app, signature_reader):
        assert _saved_filter_names(signature_reader, "signature_tuning") == []
        with app.test_client() as client:
            _login(client, signature_reader)
            client.get(url_for("signatures.tuning"))
            assert _saved_filter_names(signature_reader, "signature_tuning") == ["All", "Closed"]

            client.get(url_for("signatures.tuning"))
            assert _saved_filter_names(signature_reader, "signature_tuning") == ["All", "Closed"]

        # each screen seeds its own defaults
        assert _saved_filter_names(signature_reader, "svs_samples") == []


class TestSignaturesAreaGate:
    def test_without_signature_read_the_area_is_closed(self, app):
        _make_user("sig_none", [("alert", "read")])
        try:
            with app.test_client() as client:
                _login(client, "sig_none")
                assert client.get(url_for("signatures.signatures_hub")).status_code == 403
                assert client.get(url_for("signatures.yara_qa")).status_code == 403
                for page_url in _sample_pages() + _validation_pages() + (url_for("signatures.tuning"),):
                    assert client.get(page_url).status_code == 403, page_url

                # the nav link is gated too, so it is absent on a page they can load
                page = client.get(url_for("auth.change_password"))
                assert page.status_code == 200
                assert SIGNATURES_NAV_LINK not in page.data
        finally:
            delete_user("sig_none")

    def test_superuser_sees_the_area(self, app, web_client):
        hub = web_client.get(url_for("signatures.signatures_hub"))
        assert hub.status_code == 200
        assert SIGNATURES_NAV_LINK in hub.data
        assert web_client.get(url_for("signatures.yara_qa")).status_code == 200
        for page_url in _sample_pages() + _validation_pages() + (url_for("signatures.tuning"),):
            assert web_client.get(page_url).status_code == 200, page_url
