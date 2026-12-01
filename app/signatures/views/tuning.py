from flask import render_template
from flask_login import current_user

from aceapi_v2.saved_filters.service import ensure_default_saved_filters
from aceapi_v2.sync import run_async_with_session
from app.blueprints import signatures
from saq.gui.filter_screens import SIGNATURE_TUNING_SCREEN


@signatures.route("/tuning", methods=["GET"])
def tuning():
    # the page is a shell: its script loads everything from /api/v2/signatures/tuning, and its
    # filters and saved filters from /api/v2/filter-screens and /api/v2/saved-filters (screen
    # signature_tuning). The signature:read gate is the blueprint's; the request list follows
    # has_permission('alert', 'read') in the template, and the API enforces it regardless.
    #
    # A user new to the screen gets its default saved filters. This writes, which is why only
    # this real page render calls it (as the alert manage page does).
    run_async_with_session(ensure_default_saved_filters, current_user.id, screen=SIGNATURE_TUNING_SCREEN.name)
    return render_template("signatures/tuning.html", tuning_screen=SIGNATURE_TUNING_SCREEN.name)
