# vim: sw=4:ts=4:et:cc=120

import logging
import re
from enum import Enum
from typing import TYPE_CHECKING, Callable, Optional

from pydantic import BaseModel, Field, model_validator

from saq.query.decoder import DecoderType

if TYPE_CHECKING:
    from saq.analysis.observable import Observable


class FieldsMode(str, Enum):
    ANY = "any"
    ALL = "all"


class FieldFormat(str, Enum):
    JSON_LIST = "json_list"


def compile_ignored_value_patterns(patterns: list[str]) -> list[re.Pattern]:
    """Compile a list of regex pattern strings into compiled re.Pattern objects."""
    compiled = []
    for p in patterns:
        try:
            compiled.append(re.compile(p))
        except re.error as e:
            logging.error(f"invalid ignored_values regex pattern {p!r}: {e}")
    return compiled


def is_ignored_value(patterns: list[re.Pattern], value: str) -> bool:
    """Check if a value matches any of the compiled regex patterns using fullmatch."""
    return any(p.fullmatch(value) for p in patterns)


class BaseObservableMapping(BaseModel):
    """Base class for observable mapping configurations shared by query hunters and API analyzers."""
    model_config = {"extra": "forbid"}

    field: Optional[str] = Field(default=None, description="Single field to map to an observable")
    fields: list[str] = Field(default_factory=list, description="One or more fields to map to an observable")
    type: str = Field(
        ...,
        description="The type of observable to map to. May be a Jinja2 template "
                    "({{ field }} syntax) rendered against each event; the rendered "
                    "type is lowercased and must be a defined observable type."
    )
    tags: list[str] = Field(default_factory=list, description="Tags to add to the observable")
    directives: list[str] = Field(default_factory=list, description="Directives to add to the observable")
    time: bool = Field(default=False, description="Whether to use the time of the event as the time of the observable")
    ignored_values: list[str] = Field(
        default_factory=list,
        description="Regex patterns to skip when creating observables. Patterns are matched with re.fullmatch()."
    )
    display_type: Optional[str] = Field(default=None, description="The display type to use for the observable")
    display_value: Optional[str] = Field(default=None, description="The display value to use for the observable")
    fields_mode: FieldsMode = Field(
        default=FieldsMode.ALL,
        description="'all' requires all fields present to create one observable (default). "
                    "'any' creates a separate observable for each present field."
    )
    _ignored_value_patterns: list[re.Pattern] = []

    @model_validator(mode='after')
    def validate_field_or_fields(self):
        """Ensure either field or fields is specified, and normalize field into fields."""
        if not self.field and not self.fields:
            raise ValueError("Either 'field' or 'fields' must be specified in observable mapping")
        if self.field and not self.fields:
            self.fields = [self.field]
        return self

    @model_validator(mode='after')
    def compile_ignored_value_patterns(self):
        """Pre-compile ignored_values into regex patterns."""
        self._ignored_value_patterns = compile_ignored_value_patterns(self.ignored_values)
        return self

    def is_ignored_value(self, value: str) -> bool:
        """Check if a value matches any ignored_values regex pattern."""
        return is_ignored_value(self._ignored_value_patterns, value)

    def get_fields(self) -> list[str]:
        """Returns the list of fields to check, whether from field or fields."""
        if self.field:
            return [self.field]
        return self.fields

    @property
    def type_is_templated(self) -> bool:
        """True if the type is a Jinja2 template to be rendered per-event."""
        return "{{" in self.type

    def resolve_fields(self, is_field_present: Callable[[str], bool]) -> list[list[str]]:
        """Determine which field groups to process based on fields_mode.

        Args:
            is_field_present: callable that takes a field name and returns True if
                the field is present and non-null in the event/result.

        Returns:
            A list of field groups to process. Each group is a list of field names.
            - ALL mode: [[all_fields]] if every field is present, else []
            - ANY mode: [[field1], [field2], ...] for each present field
        """
        fields = self.get_fields()
        if self.fields_mode == FieldsMode.ANY:
            return [[f] for f in fields if is_field_present(f)]
        else:
            # ALL mode: every field must be present
            if all(is_field_present(f) for f in fields):
                return [fields]
            return []


# Constant defined here to avoid cross-package import from saq.query.field_lookup
FIELD_LOOKUP_TYPE_KEY = "key"


class RelationshipMappingTarget(BaseModel):
    model_config = {"extra": "forbid"}

    type: str = Field(..., description="The type of target to create")
    value: str = Field(..., description="The value of the target")


class RelationshipMapping(BaseModel):
    model_config = {"extra": "forbid"}

    type: str = Field(..., description="The type of relationship to create")
    target: RelationshipMappingTarget = Field(..., description="The target of the relationship")


class ObservableMapping(BaseObservableMapping):
    """Full observable mapping used by both query hunts and API analysis modules.

    Extends BaseObservableMapping with interpolation, file observables, volatile flags,
    and relationship support. All extended fields have safe defaults so existing API
    analysis YAML configs (which only use base fields) work unchanged.
    """
    field_lookup_type: Optional[str] = Field(
        default=FIELD_LOOKUP_TYPE_KEY,
        description="The type of lookup to perform for the fields."
    )
    field_format: Optional[FieldFormat] = Field(
        default=None,
        description="How the text of the field encodes its values. 'json_list' means the field is a "
                    "JSON array in a string, and maps one observable per item. None maps the field as it is."
    )
    value: Optional[str] = Field(
        default=None,
        description="OPTIONAL value to use for the observable (Jinja2 template with {{ field }} syntax)"
    )
    file_name: Optional[str] = Field(
        default=None,
        description="OPTIONAL if the type is F_FILE, the name of the file to use for the observable"
    )
    file_decoder: Optional[DecoderType] = Field(
        default=None,
        description="OPTIONAL if the type is F_FILE, the decoder to use for the observable"
    )
    volatile: bool = Field(
        default=False,
        description="Whether to add the observable as volatile. Volatile observables are added for the purposes of detection."
    )
    relationships: list[RelationshipMapping] = Field(
        default_factory=list,
        description="The relationships to add to the observable"
    )
    limit: Optional[int] = Field(
        default=None, ge=1,
        description="Cap the number of observables this mapping emits from a list-valued field, "
                    "a '*' wildcard path, or a Jinja value template. None means no cap."
    )
    fallback_type: Optional[str] = Field(
        default=None,
        description="OPTIONAL static observable type to use when a Jinja-templated 'type' "
                    "resolves to a type not defined in observable_types.yaml. Must itself "
                    "be a defined observable type."
    )

    @model_validator(mode='after')
    def validate_fields_mode_any_with_value(self):
        """Validate that fields_mode=ANY cannot be used with a custom value template."""
        if self.fields_mode == FieldsMode.ANY and self.value is not None:
            raise ValueError("fields_mode='any' cannot be used with a custom 'value' template")
        return self

    @model_validator(mode='after')
    def validate_field_format_without_value(self):
        """A value template reads the event itself, so field_format would have no effect on it."""
        if self.field_format is not None and self.value is not None:
            raise ValueError("field_format cannot be used with a custom 'value' template")
        return self

    @model_validator(mode='after')
    def validate_display_value_for_file_type(self):
        """validate that display_value is not set for file type observables"""
        from saq.constants import F_FILE
        if self.type == F_FILE and self.display_value is not None:
            raise ValueError(f"display_value is not supported for file type observables (type={self.type})")
        return self

    @model_validator(mode='after')
    def validate_templated_type_constraints(self):
        """Validate constraints around a Jinja-templated 'type' and its fallback_type."""
        from saq.constants import F_FILE
        if self.type_is_templated:
            if self.file_name is not None or self.file_decoder is not None:
                raise ValueError(
                    "file_name/file_decoder cannot be used with a Jinja-templated 'type' "
                    "(file observables require a static 'file' type)"
                )
        elif self.fallback_type is not None:
            raise ValueError("fallback_type is only valid when 'type' is a Jinja template")
        if self.fallback_type is not None:
            if "{{" in self.fallback_type:
                raise ValueError("fallback_type must be a static observable type, not a template")
            if self.fallback_type == F_FILE:
                raise ValueError("fallback_type cannot be 'file' (file observables require file_name handling)")
        return self


def apply_mapping_properties(
    observable: "Observable",
    mapping: BaseObservableMapping,
    interpolate_fn: Optional[Callable[[str, dict], list[str]]] = None,
    event: Optional[dict] = None,
) -> None:
    """Apply tags, directives, and display settings from a mapping to an observable.

    If interpolate_fn and event are provided, tags/directives are interpolated
    against the event data (Jinja {{ field }} syntax). Empty rendered values
    are skipped. Otherwise tags/directives are applied as literal strings.
    """
    if observable is None:
        return

    if interpolate_fn is not None and event is not None:
        for directive in mapping.directives:
            for directive_value in interpolate_fn(directive, event):
                if directive_value:
                    observable.add_directive(directive_value)

        for tag in mapping.tags:
            for tag_value in interpolate_fn(tag, event):
                if tag_value:
                    observable.add_tag(tag_value)
    else:
        for tag in mapping.tags:
            observable.add_tag(tag)

        for directive in mapping.directives:
            observable.add_directive(directive)

    if mapping.display_type is not None:
        observable.display_type = mapping.display_type
    if mapping.display_value is not None:
        observable.display_value = mapping.display_value
