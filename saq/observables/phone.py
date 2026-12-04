import re
from typing import Optional

from saq.analysis.observable import Observable
from saq.constants import F_PHONE_NUMBER
from saq.observables.base import ObservableValueError


# digits plus the separators a written number uses; a value with letters in it is not a phone number
RE_PHONE_CHARS = re.compile(r'^\+?[\d\s().\-]+$')
# NANP: area code and exchange both start with 2-9
RE_NANP = re.compile(r'^[2-9]\d\d[2-9]\d{6}$')


def normalize_phone_number(value: str) -> Optional[str]:
    """Returns the phone number in E.164 form (+12025550143), or None if it does not parse.

    Lures write one callback number many ways (+ 1 202 555 0143, (202)555-0143, 1-202-555-0143), and the
    same number must be the same observable across alerts. A number without a + is taken as NANP. A +
    with a country code other than 1 gets only a length check."""
    value = value.strip()
    if not RE_PHONE_CHARS.match(value):
        return None

    digits = re.sub(r'\D', '', value)
    if not digits:
        return None

    if len(digits) == 11 and digits[0] == '1' and RE_NANP.match(digits[1:]):
        return f'+{digits}'

    if value.startswith('+'):
        if digits[0] not in '01' and 8 <= len(digits) <= 15:
            return f'+{digits}'
        return None

    if RE_NANP.match(digits):
        return f'+1{digits}'

    return None


class PhoneNumberObservable(Observable):
    def __init__(self, *args, **kwargs):
        super().__init__(F_PHONE_NUMBER, *args, **kwargs)

    @Observable.value.setter
    def value(self, new_value):
        normalized = normalize_phone_number(new_value)
        if normalized is None:
            raise ObservableValueError(f"{new_value} does not parse as a phone number")

        self._value = normalized

    # lookups (get_observable_by_spec) and exclusions pass the raw value they were given,
    # so it is compared in canonical form, falling back to as-is when it does not parse
    def _compare_value(self, other_value):
        if isinstance(other_value, str):
            other_value = normalize_phone_number(other_value) or other_value
        return self.value == other_value

    def matches(self, value):
        return self._compare_value(value)
