import logging
from flask import flash, redirect, request, session, url_for
from flask_login import current_user
from app.alert_ownership import confirmed_takes_from_form
from app.auth.permissions import current_user_auth, require_permission
from app.blueprints import analysis
from saq.database.model import Alert
from saq.database.pool import get_db
from saq.database.util.alert import describe_skipped, set_dispositions
from saq.detection_verdicts.query import list_alert_detection_points
from saq.detection_verdicts.store import VerdictNotAllowed, clear_verdict, confirm_alert, set_verdict
from saq.disposition import DISPOSITION_CLASS_FP, DISPOSITION_CLASS_TP, get_disposition_class, is_selectable_disposition
from saq.logging import log_audit
from saq.remediation.util import queue_alert_email_removals
from saq.signature_tuning import request_tuning


def apply_detection_verdicts(alert_uuid: str, form) -> None:
    """Applies the disposition dialog's detection verdict section (templates/analysis/index.html)
    after the alert's disposition was set: the checked detections become FP, the unchecked ones
    lose an FP they had, and "confirm" upgrades the remaining unconfirmed TPs. The section's
    inputs are only submitted when the analyst opened it, so verdict_listed is absent otherwise
    and nothing changes."""
    if not form.get("verdict_listed"):
        return

    alert_id = get_db().query(Alert.id).filter(Alert.uuid == alert_uuid).scalar()
    marked_fp = set(form.getlist("verdict_fp"))
    for row in list_alert_detection_points(alert_id):
        if row["content_hash"] in marked_fp:
            set_verdict(alert_id, row["content_hash"], "fp", current_user_auth())
        elif row["override"] == "fp":
            clear_verdict(alert_id, row["content_hash"], current_user_auth())

    if form.get("verdict_confirm"):
        confirm_alert(alert_id, current_user_auth())


def request_signature_tuning(alert_uuids: list[str], user_comment: str | None, form) -> None:
    """Queues the alerts' signatures for tuning (docs/SIGNATURE_TUNING.md), after the disposition
    committed: the ones the analyst left checked in the alert page's list (templates/analysis/index.html),
    or every signature on each alert when the dialog listed none (tune_listed is absent), as on the
    manage page. A failure here leaves the disposition set, so it is logged and flashed rather
    than raised."""
    checked = form.getlist("tune_signature") if form.get("tune_listed") else None
    if checked is not None and not checked:
        flash("no signatures were checked, so none were queued for tuning")
        return

    try:
        result = request_tuning(alert_uuids, current_user_auth(), user_comment, signature_uuids=checked)
    except Exception as e:
        logging.exception("unable to save the signature tuning request for alerts %s: %s", ",".join(alert_uuids), e,
                          extra={"alert_uuids": alert_uuids})
        flash("the disposition was set, but the signature tuning request was not saved (review error logs)")
        return

    message = f"queued {len(result.signatures)} signatures for tuning"
    if result.alerts_without_detections:
        message += "; no signatures to tune on {}".format(", ".join(result.alerts_without_detections))
    flash(message)


def remediate_alert_emails(alert_uuids: list[str], disposition: str) -> None:
    """Save and Remediate: queues the removal of every email in the alerts whose disposition was
    just set (saq.remediation.util.queue_alert_email_removals). The button is offered for a tp
    disposition only; the server holds to that too. A failure here leaves the disposition set,
    so it is logged and flashed rather than raised."""
    if get_disposition_class(disposition) != DISPOSITION_CLASS_TP:
        flash(f"nothing was remediated: Save and Remediate is for a true positive disposition, not {disposition}")
        return

    if not alert_uuids:
        return

    try:
        removals = queue_alert_email_removals(alert_uuids, current_user.id)
    except Exception as e:
        logging.exception("unable to queue the remediation of alerts %s: %s", ",".join(alert_uuids), e,
                          extra={"alert_uuids": alert_uuids})
        flash("the disposition was set, but remediation was not queued (review error logs)")
        return

    if removals.targets:
        log_audit("user %s queued %d email removals for alerts %s", current_user.username, len(removals.targets),
                  ",".join(alert_uuids), auth=current_user_auth(), alert_uuids=alert_uuids)

    message = f"queued the removal of {removals.emails} emails"
    if removals.skipped:
        message += f"; {removals.skipped} emails already removed, being removed, or not in the mailbox"
    if removals.unsupported:
        message += f"; no remediator handles {removals.unsupported} emails"
    flash(message)

@analysis.route('/set_disposition', methods=['POST'])
@require_permission('alert', 'write')
def set_disposition():
    alert_uuids = []
    analysis_page = False

    # get disposition and user comment
    disposition = request.form.get('disposition', None)
    user_comment = request.form.get('comment', None)

    # format user comment
    if user_comment is not None:
        user_comment = user_comment.strip()

    # a configured disposition an analyst may set; the modal only offers those, so anything
    # else is a stale page or a hand-made request
    if not is_selectable_disposition(disposition):
        flash("invalid alert disposition: {0}".format(disposition))
        return redirect(url_for('analysis.index'))

    # get uuids
    # we will either get one uuid from the analysis page or multiple uuids from the management page
    if 'alert_uuid' in request.form:
        analysis_page = True
        alert_uuids.append(request.form['alert_uuid'])
    elif 'alert_uuids' in request.form:
        alert_uuids = request.form['alert_uuids'].split(',')
    else:
        logging.debug("neither of the expected request fields were present")
        flash("internal error; no alerts were selected")
        return redirect(url_for('analysis.index'))

    # update the database
    logging.debug("user {} updating {} alerts to {}".format(current_user.username, len(alert_uuids), disposition))
    try:
        ownership = set_dispositions(alert_uuids, disposition, current_user_auth(), user_comment=user_comment,
                                     confirmed_takes=confirmed_takes_from_form(request.form))
        comment_clause = f"with comment {user_comment}" if user_comment else "without a comment"
        log_audit("user %s set disposition of alerts %s to %s %s", current_user.username,
                  ",".join(ownership.permitted), disposition, comment_clause,
                  auth=current_user_auth(), alert_uuids=ownership.permitted, disposition=disposition)
        message = "disposition set for {} alerts".format(len(ownership.permitted))
        skipped = describe_skipped(ownership)
        flash(f"{message}; {skipped}" if skipped else message)

        # the verdict step is offered on the alert page only, for a tp disposition; the manage
        # page's bulk disposition has none
        if analysis_page and alert_uuids[0] in ownership.permitted \
                and get_disposition_class(disposition) == DISPOSITION_CLASS_TP:
            try:
                apply_detection_verdicts(alert_uuids[0], request.form)
            except VerdictNotAllowed as e:
                flash(f"detection verdicts not saved: {e}")

        # the checkbox is offered for an fp disposition only, and requests nothing for the alerts
        # left alone
        if request.form.get("request_signature_tuning") and ownership.permitted \
                and get_disposition_class(disposition) == DISPOSITION_CLASS_FP:
            request_signature_tuning(ownership.permitted, user_comment, request.form)

        if request.form.get("remediate"):
            remediate_alert_emails(ownership.permitted, disposition)
    except Exception as e:
        flash("unable to set disposition (review error logs)")
        logging.exception("unable to set disposition for {} alerts: {}".format(len(alert_uuids), e))

    if analysis_page:
        return redirect(url_for('analysis.index'))

    # clear out the list of currently selected alerts
    if 'checked' in session:
        del session['checked']

    return redirect(url_for('analysis.manage'))