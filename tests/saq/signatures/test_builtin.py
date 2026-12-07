import logging

import pytest

from saq.analysis.detection_point import DetectionPoint
from saq.signatures.builtin import BUILTIN_SIGNATURES, BuiltinSignature, register_builtin_signature
from saq.signatures.loaders.builtin import load_builtin_signatures
from saq.svs.signatures import describe_signatures

# what an integration declares for its own native detection logic
INTEGRATION_SIGNATURE = BuiltinSignature("example_native_detection", "5b0c8e43-6f0a-4c43-9a43-0f1e2d3c4b5a",
                                         "an integration's own detection logic")


@pytest.fixture
def builtin_registry():
    """Registrations are process state that an integration makes once, on import, so a test's own
    registration is taken back after it rather than reset for every test."""
    saved = dict(BUILTIN_SIGNATURES)
    yield
    BUILTIN_SIGNATURES.clear()
    BUILTIN_SIGNATURES.update(saved)


@pytest.mark.unit
def test_registered_signature_is_a_builtin_detection(builtin_registry):
    register_builtin_signature(INTEGRATION_SIGNATURE)

    assert DetectionPoint("d", signature_uuid="5b0c8e43-6f0a-4c43-9a43-0f1e2d3c4b5a").signature_family == "builtin"
    # a detection stored before the family existed gets it on load as well
    stored = {"description": "d", "signature_uuid": "5b0c8e43-6f0a-4c43-9a43-0f1e2d3c4b5a", "signature_version": "1"}
    assert DetectionPoint.from_json(stored).signature_family == "builtin"


@pytest.mark.unit
def test_registered_signature_is_listed(builtin_registry):
    register_builtin_signature(INTEGRATION_SIGNATURE)

    listed = [s.name for s in load_builtin_signatures() if s.uuid == "5b0c8e43-6f0a-4c43-9a43-0f1e2d3c4b5a"]
    assert listed == ["example_native_detection"]


@pytest.mark.unit
def test_registered_signature_is_described(builtin_registry):
    register_builtin_signature(INTEGRATION_SIGNATURE)

    described = describe_signatures(["5b0c8e43-6f0a-4c43-9a43-0f1e2d3c4b5a"])
    assert [(info.uuid, info.name, info.family) for info in described.values()] == \
        [("5b0c8e43-6f0a-4c43-9a43-0f1e2d3c4b5a", "example_native_detection", "builtin")]


@pytest.mark.unit
def test_uuid_of_another_signature_is_refused(builtin_registry):
    # a copied uuid would silently rename every detection of ACE's own generic signature
    with pytest.raises(ValueError):
        register_builtin_signature(BuiltinSignature("example_native_detection", "87fe1a4a-0e60-4e3b-b712-da9d3db12fa7",
                                                    "an integration's own detection logic"))

    assert BUILTIN_SIGNATURES["87fe1a4a-0e60-4e3b-b712-da9d3db12fa7"].name == "generic"


@pytest.mark.unit
def test_name_of_another_signature_is_refused(builtin_registry):
    with pytest.raises(ValueError):
        register_builtin_signature(BuiltinSignature("generic", "5b0c8e43-6f0a-4c43-9a43-0f1e2d3c4b5a", "another generic"))

    assert "5b0c8e43-6f0a-4c43-9a43-0f1e2d3c4b5a" not in BUILTIN_SIGNATURES


@pytest.mark.unit
@pytest.mark.parametrize("uuid", ["5B0C8E43-6F0A-4C43-9A43-0F1E2D3C4B5A", "{5b0c8e43-6f0a-4c43-9a43-0f1e2d3c4b5a}",
                                  "example_native_detection"])
def test_uuid_not_in_canonical_form_is_refused(builtin_registry, uuid):
    # detections are matched to their signature by string equality on the uuid
    with pytest.raises(ValueError):
        register_builtin_signature(BuiltinSignature("example_native_detection", uuid, "an integration's own detection logic"))

    assert uuid not in BUILTIN_SIGNATURES


@pytest.mark.unit
def test_registering_again_is_harmless(builtin_registry):
    # an integration module imported twice (a reload, a test that imports it again) registers twice
    first = register_builtin_signature(INTEGRATION_SIGNATURE)
    again = register_builtin_signature(BuiltinSignature("example_native_detection", "5b0c8e43-6f0a-4c43-9a43-0f1e2d3c4b5a",
                                                        "an integration's own detection logic"))

    assert first is INTEGRATION_SIGNATURE and again is INTEGRATION_SIGNATURE
    assert [s.uuid for s in BUILTIN_SIGNATURES.values()].count("5b0c8e43-6f0a-4c43-9a43-0f1e2d3c4b5a") == 1


@pytest.mark.unit
def test_registration_is_logged(builtin_registry, caplog):
    with caplog.at_level(logging.INFO):
        register_builtin_signature(INTEGRATION_SIGNATURE)

    assert [(r.levelno, r.signature_name, r.signature_uuid) for r in caplog.records if hasattr(r, "signature_uuid")] == \
        [(logging.INFO, "example_native_detection", "5b0c8e43-6f0a-4c43-9a43-0f1e2d3c4b5a")]
