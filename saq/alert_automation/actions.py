"""The action types core ships (docs/ALERT_AUTOMATION.md, *Actions*), and the clicker gate every
action that dispositions an alert goes through (*Clicker gate*)."""

from dataclasses import dataclass
from typing import Literal, Optional

from pydantic import Field, field_validator
from sqlalchemy import func, literal_column, select

from saq.alert_automation.rules import (
    AUTOMATION_ACTOR,
    ActionConfig,
    ActionContext,
    ActionOutcome,
    ActionStatus,
    AlertAutomationAction,
    AlertAutomationTrigger,
    check_template,
)
from saq.analysis.observable import Observable
from saq.analysis.root import load_root
from saq.clicker_detection.timeline import (
    CHECK_ANSWERED,
    CHECK_NOT_RUN,
    CHECK_PENDING,
    clicker_check_state,
    clicks_found,
)
from saq.configuration.config import get_config
from saq.constants import DISPOSITION_OPEN, F_EMAIL_DELIVERY, parse_email_delivery
from saq.database.model import Alert, DelayedAnalysis, DetectionPoint, Lock, Workload, normalize_comment
from saq.database.private_session import private_transaction
from saq.database.util.alert import add_alert_comment, get_alert_by_uuid, set_dispositions
from saq.email import normalize_message_id
from saq.environment import get_global_runtime_settings
from saq.error.reporting import log_error_report
from saq.modules.email.lure import LureURLAnalysis
from saq.observables.type_hierarchy import get_type_hierarchy
from saq.remediation.database import removal_covers
from saq.remediation.target import RemediationTarget, get_observable_remediation_targets
from saq.remediation.types import RemediationAction
from saq.signatures.builtin import URL_CLICKER


#
# the clicker gate
#

@dataclass(frozen=True)
class GateDecision:
    """What the clicker gate decided for one alert: status None lets the disposition go ahead,
    HELD waits for a later sweep, SKIPPED never dispositions it. version is the alerts.version the
    decision was made on, which the disposition checks again under the row lock."""
    status: Optional[ActionStatus]
    reason: Optional[str] = None
    version: Optional[str] = None
    disposition: Optional[str] = None


def _unsettled_because(session, alert_uuid: str) -> Optional[str]:
    """Why the alert's analysis is not finished, or None when it is. Its detection_points rows and
    the lure's clicker checks are final only once the engine has nothing left to do on it."""
    if session.execute(select(Workload.id).where(Workload.uuid == alert_uuid).limit(1)).first():
        return "the alert is queued for analysis"
    if session.execute(select(DelayedAnalysis.id).where(DelayedAnalysis.uuid == alert_uuid).limit(1)).first():
        return "the alert has analysis waiting to resume"
    if session.execute(select(Lock.uuid).where(
            Lock.uuid == alert_uuid,
            func.TIMESTAMPDIFF(literal_column("SECOND"), Lock.lock_time, func.NOW())
            < get_global_runtime_settings().lock_timeout_seconds)).first():
        return "the alert is being analyzed"
    return None


def _clicker_detection(session, alert_uuid: str) -> Optional[str]:
    """The description of a clicker detection on the alert, from whichever check found it."""
    return session.execute(
        select(DetectionPoint.description)
        .join(Alert, Alert.id == DetectionPoint.alert_id)
        .where(Alert.uuid == alert_uuid, DetectionPoint.signature_uuid == URL_CLICKER.uuid)
        .limit(1)).scalar()


def _clicker_check_decision(storage_dir: str) -> Optional[GateDecision]:
    """Skips the alert when any clicker check in it found a click, and holds or skips it while a
    clicker check the lure analysis asked for (not an analyst's) has not answered. None when every
    one of them answered and none found a click."""
    root = load_root(storage_dir)
    for observable, hits in clicks_found(root):
        if hits is None:
            return GateDecision(ActionStatus.SKIPPED, f"the results of the clicker check of {observable.value} "
                                                      f"could not be read")
        # a hit a search does not turn into a detection point is still a click
        return GateDecision(ActionStatus.SKIPPED, f"the clicker check of {observable.value} found "
                                                  f"{hits} click{'' if hits == 1 else 's'}")

    pending = []
    for analysis in root.get_analysis_by_type(LureURLAnalysis):
        analysis.load_details()
        for observable_uuid in analysis.clicker_checked:
            observable = root.get_observable(observable_uuid)
            if observable is None:
                return GateDecision(ActionStatus.SKIPPED, f"the URL ACE checked for clickers ({observable_uuid}) "
                                                          f"is no longer in the alert")

            check = clicker_check_state(root, observable)
            if check.state == CHECK_PENDING:
                pending.append(observable.value)
            elif check.state != CHECK_ANSWERED:
                if check.state == CHECK_NOT_RUN:
                    # asked for and never run: no clicker module checks url observables on this node
                    log_error_report(f"the automatic clicker check of {observable.value} in alert {root.uuid} never "
                                     f"ran, so alert automation can't disposition the alert; check that a clicker "
                                     f"detection module is enabled with a search for url observables",
                                     cause="an automatic clicker check never ran",
                                     extra={"alert_uuid": root.uuid, "observable_uuid": observable.uuid,
                                            "url": observable.value})
                return GateDecision(ActionStatus.SKIPPED, f"the automatic clicker check of {observable.value} "
                                                          f"{check.state.replace('_', ' ')}: {check.detail}")

    if pending:
        return GateDecision(ActionStatus.HELD, f"waiting on the automatic clicker check of {', '.join(pending)}")

    return None


def disposition_gate(alert_uuid: str) -> GateDecision:
    """Decides whether alert automation may disposition the alert now. Every action type that
    dispositions an alert calls it, and passes still_clear() to set_dispositions(eligible=...) with
    the version it returned. It holds the alert while its analysis is unfinished or a clicker check
    ACE launched on its own has not answered, and skips it for good when someone clicked (a
    URL_CLICKER detection, from any check) or that check failed."""
    with private_transaction() as session:
        row = session.execute(select(Alert.disposition, Alert.version, Alert.storage_dir)
                              .where(Alert.uuid == alert_uuid)).first()
        if row is None:
            raise RuntimeError(f"alert {alert_uuid} does not exist")

        disposition, version, storage_dir = row
        if disposition != DISPOSITION_OPEN:
            return GateDecision(None, version=version, disposition=disposition)

        reason = _unsettled_because(session, alert_uuid)
        if reason is not None:
            return GateDecision(ActionStatus.HELD, reason, version)

        detection = _clicker_detection(session, alert_uuid)
        if detection is not None:
            return GateDecision(ActionStatus.SKIPPED, f"clicker detection: {detection}", version)

    # read after the version: a sync that saves the tree after this read rotates the version too
    decision = _clicker_check_decision(storage_dir)
    if decision is not None:
        return GateDecision(decision.status, decision.reason, version)

    return GateDecision(None, version=version, disposition=disposition)


def still_clear(alert_uuid: str, version: str) -> bool:
    """Whether what disposition_gate() let through still holds: the alert is unchanged since (its
    version), no analysis started on it and no clicker detection appeared. Read on a connection of
    its own, under the alert's row lock, which every sync's write of the alert waits for."""
    with private_transaction() as session:
        current = session.execute(select(Alert.version).where(Alert.uuid == alert_uuid)).scalar()
        return (current == version and _unsettled_because(session, alert_uuid) is None
                and _clicker_detection(session, alert_uuid) is None)


class DispositionActionConfig(ActionConfig):
    disposition: str = Field(..., description="the disposition to set; one analysts may select")
    comment: Optional[str] = Field(default=None, description="a comment added with the disposition; a template of the trigger's fields")

    @field_validator("disposition")
    @classmethod
    def _analyst_selectable(cls, value: str) -> str:
        dispositions = get_config().dispositions
        if value not in dispositions:
            raise ValueError(f"disposition {value} is not in the dispositions: block")
        if not dispositions[value].analyst_selectable:
            raise ValueError(f"disposition {value} is not analyst_selectable; only ACE's own subsystems set it")
        return value


class DispositionAction(AlertAutomationAction):
    """Sets the alert's disposition as the automation user, but only while it is still OPEN, nobody
    else owns it and the trigger still holds, all read under the alert's row lock. Otherwise it
    defers: the rest of the rule does not run, and the alert is considered again later."""

    config_class = DispositionActionConfig

    def check(self, trigger: AlertAutomationTrigger) -> None:
        if self.config.comment:
            check_template(self.config.comment, trigger)

    def run(self, context: ActionContext) -> ActionOutcome:
        comment = context.render(self.config.comment) if self.config.comment else None
        detail = {"disposition": self.config.disposition, "comment": comment}

        gate = disposition_gate(context.alert_uuid)
        if gate.disposition is not None and gate.disposition != DISPOSITION_OPEN:
            return self._left_alone(context, detail, f"the alert's disposition is now {gate.disposition}")
        if gate.status is not None:
            # the alert page shows the runs of the alert whose action the gate held or skipped
            return ActionOutcome(gate.status, {**detail, "gate": True}, gate.reason)

        if context.dry_run:
            return ActionOutcome(ActionStatus.DONE, detail)

        cleared: list[bool] = []

        def eligible(alert_uuids: list[str]) -> set[str]:
            holding = set(context.trigger.still_holds(alert_uuids))
            if context.alert_uuid in holding:
                cleared.append(still_clear(context.alert_uuid, gate.version))
                if not cleared[-1]:
                    holding.discard(context.alert_uuid)
            return holding

        result = set_dispositions([context.alert_uuid], self.config.disposition, AUTOMATION_ACTOR,
                                  user_comment=comment, system=True, expected_dispositions={DISPOSITION_OPEN},
                                  eligible=eligible)
        if context.alert_uuid in result.permitted:
            return ActionOutcome(ActionStatus.DONE, detail)

        if context.alert_uuid in result.skipped:
            # kept, started or not: the ownership guard holds the run until nobody owns the alert
            return ActionOutcome(ActionStatus.DEFERRED, detail, f"{result.skipped[context.alert_uuid]} owns the alert")
        if context.alert_uuid in result.unexpected:
            return self._left_alone(context, detail,
                                    f"the alert's disposition is now {result.unexpected[context.alert_uuid]}")
        if context.alert_uuid in result.ineligible and cleared == [False]:
            return ActionOutcome(ActionStatus.HELD, {**detail, "gate": True},
                                 "the alert changed after the clicker gate read it; it is checked again")
        if context.alert_uuid in result.ineligible:
            return self._left_alone(context, detail, "the trigger no longer holds")

        return ActionOutcome(ActionStatus.DEFERRED, detail, "the alert was not dispositioned")

    @staticmethod
    def _left_alone(context: ActionContext, detail: dict, reason: str) -> ActionOutcome:
        """A run that has not started is deleted (DEFERRED), so the rule considers the alert again.
        One that has (a remediate that ran while this action was held) is finished instead: kept
        pending, it would be retried on every sweep for an alert that will never qualify again."""
        return ActionOutcome(ActionStatus.SKIPPED if context.started else ActionStatus.DEFERRED, detail, reason)


class RemediateActionConfig(ActionConfig):
    targets: Literal["evidence", "same_message"] = Field(..., description="evidence: the observables the trigger's evidence names; same_message: every email_delivery in the alert whose message-id matches one of theirs")


def _message_id(email_delivery: str) -> Optional[str]:
    try:
        message_id, _ = parse_email_delivery(email_delivery)
    except ValueError:
        # not message-id|mailbox: there is no message to match, which is the answer
        return None

    return (normalize_message_id(message_id) or "").lower() or None


class RemediateAction(AlertAutomationAction):
    """Queues ACE's own removal of the observables it targets, as the automation user, skipping a
    target whose removal is already under way or found nothing to remove (removal_covers())."""

    config_class = RemediateActionConfig

    def _observables(self, context: ActionContext, observables: list[Observable]) -> list[Observable]:
        evidence = {(observable_type, value.lower())
                    for observable_type, value in context.trigger.evidence_observables(context.evidence)}
        if self.config.targets == "evidence":
            return [o for o in observables if (o.type, o.value.lower()) in evidence]

        hierarchy = get_type_hierarchy()
        message_ids = {_message_id(value) for observable_type, value in evidence
                       if hierarchy.is_subtype(observable_type, F_EMAIL_DELIVERY)} - {None}
        return [o for o in observables if o.is_a(F_EMAIL_DELIVERY) and _message_id(o.value) in message_ids]

    def run(self, context: ActionContext) -> ActionOutcome:
        alert = get_alert_by_uuid(context.alert_uuid)
        if alert is None:
            raise RuntimeError(f"alert {context.alert_uuid} does not exist")

        observables = self._observables(context, alert.root_analysis.all_observables)
        if not observables:
            return ActionOutcome(ActionStatus.SKIPPED, reason="the alert has no observable to remediate")

        targets: list[RemediationTarget] = []
        untargeted: list[str] = []
        for observable in observables:
            observable_targets = get_observable_remediation_targets(observable)
            if not observable_targets:
                # ACE's removal is the backstop for an external product's; without a target there is none
                untargeted.append(f"{observable.type}:{observable.value}")
                # the cause names only the type, so the operator gets one report per type every ten
                # minutes rather than one per observable
                log_error_report(f"alert automation rule {context.rule_name}: no remediation target for "
                                 f"{observable.type} {observable.value} in alert {context.alert_uuid}, so ACE "
                                 f"can't remove it; check the remediation configuration for {observable.type}",
                                 cause=f"no remediation target for {observable.type}",
                                 extra={"rule": context.rule_name, "alert_uuid": context.alert_uuid,
                                        "action": self.config.type, "mode": context.mode,
                                        "observable": f"{observable.type}:{observable.value}"})
            targets.extend(t for t in observable_targets if t not in targets)

        queued: list[str] = []
        covered: list[str] = []
        automation_user_id = get_config().global_settings.automation_user_id
        for target in targets:
            name = f"{target.remediator_name}:{target.observable_type}:{target.observable_value}"
            if removal_covers(target):
                covered.append(name)
                continue

            if not context.dry_run:
                target.queue_remediation(RemediationAction.REMOVE, automation_user_id)
            queued.append(name)

        return ActionOutcome(ActionStatus.DONE, {"queued": queued, "covered": covered, "untargeted": untargeted})


class CommentActionConfig(ActionConfig):
    comment: str = Field(..., min_length=1, description="the comment; a template of the trigger's fields")


class CommentAction(AlertAutomationAction):
    """Adds a comment to the alert as the automation user."""

    config_class = CommentActionConfig

    def check(self, trigger: AlertAutomationTrigger) -> None:
        check_template(self.config.comment, trigger)

    def run(self, context: ActionContext) -> ActionOutcome:
        comment = normalize_comment(context.render(self.config.comment))
        if not context.dry_run:
            add_alert_comment([context.alert_uuid], get_config().global_settings.automation_user_id, comment)

        return ActionOutcome(ActionStatus.DONE, {"comment": comment})
