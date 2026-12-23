import logging
import os
import re
from flask import current_app, url_for
from jinja2 import TemplateNotFound
import pytz
from typing import Optional
from saq.analysis.root import KEY_ALERT_TEMPLATE, RootAnalysis
from saq.analysis.presenter import register_analysis_presenter, AnalysisPresenter
from saq.configuration.config import get_config
from saq.constants import EVENT_TIME_FORMAT, EVENT_TIME_FORMAT_TZ
from saq.database.model import Alert
from saq.environment import get_base_dir
from saq.gui.icon import BlueprintFileLocation, IconConfiguration, KEY_ICON_CONFIGURATION

class GUIAlert(Alert):

    def _initialize(self, *args, **kwargs):
        super()._initialize(*args, **kwargs)

        # the timezone we use to display datetimes, defaults to UTC
        self.display_timezone = pytz.utc

    def get_metadata_json(self) -> dict:
        """Returns a dict of alert metadata intended to be used by client API calls."""
        lock = self.lock
        return {
            "disposition": self.disposition,
            "disposition_user_id": self.disposition_user_id,
            "disposition_user_name": self.disposition_user.gui_display if self.disposition_user_id is not None else None,
            "disposition_time": self.disposition_time.isoformat() + "Z" if self.disposition_time is not None else None,
            "owner_id": self.owner_id,
            "owner_name": self.owner.gui_display if self.owner_id is not None else None,
            "owner_time": self.owner_time.isoformat() + "Z" if self.owner_time is not None else None,
            "is_locked": lock is not None,
            "status": self.status,
            "version": self.version,
        }

    @property
    def display_insert_date(self):
        """Returns the insert date in the timezone specified by display_timezone."""
        return self.insert_date.astimezone(self.display_timezone).strftime(EVENT_TIME_FORMAT_TZ)

    @property
    def display_insert_date_no_tz(self):
        """The insert date in display_timezone without the UTC offset suffix, for
        tables whose column header already names the timezone."""
        return self.insert_date.astimezone(self.display_timezone).strftime(EVENT_TIME_FORMAT)

    @property
    def display_disposition_time(self):
        """Returns the disposition time in the timezone specified by display_timezone."""
        return self.disposition_time.astimezone(self.display_timezone).strftime(EVENT_TIME_FORMAT_TZ)

    @property
    def display_event_time(self):
        """Returns the time the alert was observed (which may be different from when the alert was inserted
           into the database."""
        return self.event_time.astimezone(self.display_timezone).strftime(EVENT_TIME_FORMAT_TZ)

    @property
    def icon(self) -> str:
        if self.icon_configuration:
            if self.icon_configuration.blueprint_file_location:
                try:
                    return url_for(self.icon_configuration.blueprint_file_location.name, filename=self.icon_configuration.blueprint_file_location.path)
                except Exception as e:
                    logging.exception(f"error getting icon for {self.alert_type}: {e}",
                                      extra={"alert_uuid": self.uuid, "alert_type": self.alert_type})
            elif self.icon_configuration.url:
                return self.icon_configuration.url

        return url_for("static", filename=f"images/alert_icons/{self.legacy_icon}.png")

    @property
    def icon_configuration(self) -> Optional[IconConfiguration]:
        # return legacy blueprint icon configuration if defined
        if self.icon_blueprint_name and self.icon_blueprint_path:
            return IconConfiguration(blueprint_file_location=BlueprintFileLocation(
                name=self.icon_blueprint_name, path=self.icon_blueprint_path))

        # return url icon configuration if defined
        if self.icon_url:
            return IconConfiguration(url=self.icon_url)

        # otherwise return None to use the old legacy icon system
        return None

    @icon_configuration.setter
    def icon_configuration(self, value: IconConfiguration):
        # NOTE: the root analysis extensions remain the authoritative source
        self.root_analysis.set_extension(KEY_ICON_CONFIGURATION, value.model_dump())
        self.apply_icon_configuration(value)

    @property
    def legacy_icon(self) -> str:
        # use alert type as icon name if it exists
        icon_files = os.listdir(os.path.join(get_base_dir(), 'app', 'static', 'images', 'alert_icons'))
        if f'{self.alert_type}.png' in icon_files:
            return self.alert_type

        # otherwise do this old thing that is wildly over complicated
        description_tokens = {token.lower() for token in re.split('[ _]', self.description)}
        tool_tokens = {token.lower() for token in self.tool.split(' ')}
        type_tokens = {token.lower() for token in self.alert_type.split(' ')}

        available_favicons = set([k for k in get_config().gui_favicons])

        result = available_favicons.intersection(description_tokens)
        if not result:
            result = available_favicons.intersection(tool_tokens)
            if not result:
                result = available_favicons.intersection(type_tokens)

        if not result:
            return 'default'
        else:
            return result.pop()

class GUIAlertPresenter(AnalysisPresenter):
    """Presenter for GUIAlert that handles complex template logic."""

    @property
    def template_path(self) -> str:
        """Returns the template path with complex logic from the original GUIAlert."""
        assert isinstance(self._analysis, RootAnalysis)
        alert_template = None
        if self._analysis.extensions:
            alert_template = self._analysis.extensions.get(KEY_ALERT_TEMPLATE, None)
        if alert_template:
            return alert_template

        if not self._analysis.alert_type:
            return "analysis/alert.html"

        try:
            logging.debug(
                f"checking for custom template for {self._analysis.alert_type}"
            )

            # first check backward compatible config to see if there is already a template set for this alert_type value
            backwards_compatible = get_config().custom_alerts_backward_compatibility.get(self._analysis.alert_type, None)
            if backwards_compatible:
                logging.debug(
                    "using backwards compatible template %s for %s",
                    backwards_compatible,
                    self._analysis.alert_type,
                )
                return backwards_compatible

            base_template_dir = get_config().custom_alerts.template_dir
            dirs = get_config().custom_alerts.dirs

            # gather all available custom templates into dictionary with their parent directory
            files = {}
            for directory in dirs:
                files.update(
                    {
                        file: directory
                        for file in os.listdir(
                            os.path.join(get_base_dir(), base_template_dir, directory)
                        )
                    }
                )

            # "hunter - splunk - aws" looks for hunter_splunk_aws.html, then hunter_splunk.html, then hunter.html
            alert_subtype = self._analysis.alert_type.replace(" - ", "_").replace(
                " ", "_"
            )
            while True:
                if f"{alert_subtype}.html" in files.keys():
                    logging.debug(f"found custom template {alert_subtype}.html")
                    return os.path.join(
                        files[f"{alert_subtype}.html"], f"{alert_subtype}.html"
                    )

                if "_" not in alert_subtype:
                    break
                else:
                    alert_subtype = alert_subtype.rsplit("_", 1)[0]

            logging.debug(
                f"template not found for {self._analysis.alert_type}; defaulting to alert.html"
            )

        except Exception as e:
            # a custom template directory that cannot be read hides every custom alert view
            logging.exception(f"unable to choose a custom template for alert {self._analysis.uuid}: {e}",
                              extra={"alert_uuid": self._analysis.uuid, "alert_type": self._analysis.alert_type})

        # Default fallback
        return "analysis/alert.html"


def get_selectable_alert_templates() -> list[str]:
    """Returns the alert templates an analyst can pick for a manual analysis submission.
    Must be called with a flask app context."""
    # only listed templates: most custom alert templates read details only their own alert type has
    templates = ["analysis/alert.html"]
    if get_config().custom_alerts is None:
        return templates

    jinja_env = current_app.jinja_env
    for template in get_config().custom_alerts.selectable_templates:
        if template in templates:
            continue

        try:
            jinja_env.loader.get_source(jinja_env, template)
        except TemplateNotFound:
            logging.exception(f"selectable alert template {template} does not exist", extra={"template": template})
            continue

        templates.append(template)

    return templates

register_analysis_presenter(RootAnalysis, GUIAlertPresenter)
#register_analysis_presenter(GUIAlert, GUIAlertPresenter)
#register_analysis_presenter(Alert, GUIAlertPresenter)
