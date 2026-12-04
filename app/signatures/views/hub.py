from flask import current_app, render_template

from app.blueprints import signatures

# Candidate modules shown on the Signatures hub. A tile renders only when its endpoint is registered
# AND the current user holds the required permission (enforced in the template via has_permission).
SIGNATURE_MODULES = [
    {
        "endpoint": "signatures.yara_qa",
        "title": "Yara QA Results",
        "description": "Browse YARA rules running in QA mode, how often they match, and download the files they matched.",
        "major": "signature",
        "minor": "read",
    },
    {
        "endpoint": "signatures.samples",
        "title": "Samples",
        "description": "Files YARA rules matched on alerts graded TP or FP, with their labels. These are what rule changes are tested against.",
        "major": "signature",
        "minor": "read",
    },
    {
        "endpoint": "signatures.validations",
        "title": "Validations",
        "description": "Reports on YARA rule changes, replayed against every graded sample: regressions, new false positives and what else a change does.",
        "major": "signature",
        "minor": "read",
    },
    {
        "endpoint": "signatures.tuning",
        "title": "Tuning",
        "description": "Signatures analysts asked to have tuned after dispositioning alerts as false positives, and what became of each request.",
        "major": "signature",
        "minor": "read",
    },
]


@signatures.route("/")
def signatures_hub():
    # Auth and the signature:read umbrella gate are enforced by the blueprint before_request (see
    # app/signatures/views/access.py), so no per-view decorator is needed here.
    modules = [m for m in SIGNATURE_MODULES if m["endpoint"] in current_app.view_functions]
    return render_template("signatures/hub.html", signature_modules=modules)


def register_signature_module(endpoint: str, title: str, description: str, major: str = "signature",
                              minor: str = "read") -> None:
    """Adds a tile to the Signatures hub for a page outside this blueprint.

    An integration calls it from its gui_blueprint function (docs/INTEGRATIONS.md), which the GUI
    runs once when it builds the app. Registering an endpoint again replaces its tile. The tile shows
    only to a user holding major:minor, but the page must still enforce signature:read itself: the
    area's gate (access.py) covers only this blueprint.
    """
    SIGNATURE_MODULES[:] = [m for m in SIGNATURE_MODULES if m["endpoint"] != endpoint]
    SIGNATURE_MODULES.append(
        {"endpoint": endpoint, "title": title, "description": description, "major": major, "minor": minor}
    )
