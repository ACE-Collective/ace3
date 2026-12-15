import logging
from dataclasses import dataclass, field
from typing import Optional

from sqlalchemy import func
from saq.constants import F_EMAIL_DELIVERY
from saq.database.model import Alert, Remediation, RemediationHistory, User
from saq.database.pool import get_db
from saq.observables.generator import create_observable
from saq.remediation.coverage import get_remediation_coverage
from saq.remediation.target import RemediationTarget, get_observable_remediation_targets
from saq.remediation.types import RemediationAction, RemediationStatus, RemediatorStatus


def cancel_remediation(remediation_id: int, user_id: Optional[int] = None) -> bool:
    """Stops one remediation that has not completed: queued (NEW) or IN_PROGRESS. Records history
    only when it actually cancelled something. Returns False when the remediation does not exist
    or has already completed."""
    cancelled = get_db().execute(
        Remediation.__table__.update()
        .where(
            Remediation.id == remediation_id,
            Remediation.status != RemediationStatus.COMPLETED.value,
        )
        .values(
            status=RemediatorStatus.CANCELLED.remediation_status.value,
            result=RemediatorStatus.CANCELLED.value,
            update_time=func.NOW(),
        )
    ).rowcount
    if not cancelled:
        get_db().rollback()
        return False

    user = get_db().get(User, user_id) if user_id is not None else None
    get_db().add(
        RemediationHistory(
            remediation_id=remediation_id,
            result=RemediatorStatus.CANCELLED.value,
            status=RemediatorStatus.CANCELLED.remediation_status.value,
            message=f"cancelled by {user.display_name}" if user else "cancelled by unknown user",
        )
    )
    get_db().commit()
    return True


def retry_remediation(remediation_id: int) -> bool:
    """Queues a completed remediation again, as it was. Returns False when the remediation does
    not exist or has not completed."""
    retried = get_db().execute(
        Remediation.__table__.update()
        .where(
            Remediation.id == remediation_id,
            Remediation.status == RemediationStatus.COMPLETED.value,
        )
        .values(
            status=RemediationStatus.NEW.value,
            result=None,
            update_time=None,
            lock=None,
            lock_time=None,
        )
    ).rowcount
    # remediation history does not allow NULL value for the result column, so a retry records none
    get_db().commit()
    return bool(retried)


def restore_remediation(remediation_id: int, user_id: int) -> Optional[int]:
    """Queues a restore of what a removal removed, with the restore key that removal produced,
    attributed to user_id. Returns the id of the queued restore, or None when the remediation does
    not exist or is not a removal that succeeded."""
    removal = (
        get_db()
        .query(Remediation)
        .filter(
            Remediation.id == remediation_id,
            Remediation.action == RemediationAction.REMOVE.value,
            Remediation.status == RemediationStatus.COMPLETED.value,
            Remediation.result == RemediatorStatus.SUCCESS.value,
        )
        .one_or_none()
    )
    if removal is None:
        return None

    return RemediationTarget(
        remediator_name=removal.name,
        observable_type=removal.type,
        observable_value=removal.key,
    ).queue_remediation(RemediationAction.RESTORE, user_id, removal.restore_key)


def delete_remediations(remediation_ids: list[int]) -> int:
    delete_query = Remediation.__table__.delete().where(
        Remediation.id.in_(remediation_ids)
    )
    get_db().execute(delete_query)
    get_db().commit()
    return len(remediation_ids)


@dataclass
class AlertEmailRemovals:
    """The removals of the emails in some alerts: what plan_alert_email_removals() would queue, or
    what queue_alert_email_removals() queued."""

    targets: list[RemediationTarget] = field(default_factory=list)
    """The removals to queue, or queued: one per remediator of each email."""

    skipped: int = 0
    """Emails left alone because nothing is left to do for them, or a removal is already running."""

    unsupported: int = 0
    """Emails no configured remediator handles."""

    @property
    def emails(self) -> int:
        """How many emails the removals cover."""
        return len({target.observable_value for target in self.targets})


def plan_alert_email_removals(alert_uuids: list[str]) -> AlertEmailRemovals:
    """The removals of every email (email_delivery target) in these alerts, for the disposition
    dialog's Save and Remediate, without queueing them. An email the alerts' Remediation badge
    (saq.remediation.coverage) already counts as removed, not in the mailbox, or as having nothing
    to remove, or whose removal ACE is still running, is skipped. An email in several of the
    alerts is removed once."""
    result = AlertEmailRemovals()
    alerts = get_db().query(Alert.id, Alert.uuid).filter(Alert.uuid.in_(alert_uuids)).all()
    pending: set[str] = set()
    done: set[str] = set()
    for coverage in get_remediation_coverage(alerts).values():
        for target in coverage.targets:
            if target.remediated or target.remediating or target.not_found or target.not_delivered:
                done.add(target.target)
            else:
                pending.add(target.target)

    pending -= done
    result.skipped = len(done)
    for value in sorted(pending):
        try:
            observable = create_observable(F_EMAIL_DELIVERY, value)
        except Exception as e:
            logging.warning("unable to remediate %s %r: %s", F_EMAIL_DELIVERY, value, e)
            observable = None

        targets = get_observable_remediation_targets(observable) if observable is not None else []
        if not targets:
            result.unsupported += 1
        result.targets.extend(targets)

    return result


def queue_alert_email_removals(alert_uuids: list[str], user_id: int) -> AlertEmailRemovals:
    """Queues the removals plan_alert_email_removals() finds for these alerts."""
    result = plan_alert_email_removals(alert_uuids)
    for target in result.targets:
        target.queue_remediation(RemediationAction.REMOVE, user_id)

    return result
