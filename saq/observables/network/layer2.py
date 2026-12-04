import re
from typing import Optional

from saq.analysis.observable import Observable
from saq.constants import F_MAC_ADDRESS


RE_MAC = re.compile(r'^([a-fA-F0-9]{2})[^a-fA-F0-9]*?([a-fA-F0-9]{2})[^a-fA-F0-9]*?([a-fA-F0-9]{2})[^a-fA-F0-9]*?([a-fA-F0-9]{2})[^a-fA-F0-9]*?([a-fA-F0-9]{2})[^a-fA-F0-9]*?([a-fA-F0-9]{2})[^a-fA-F0-9]*?$')


def normalize_mac_address(value: str) -> Optional[str]:
    """Returns the mac address as lowercase aa-bb-cc-dd-ee-ff, or None if it does not parse.

    Producers disagree on the separator (tshark uses ':', Windows and EDR tools '-'), and the same card
    must be the same observable whichever one saw it."""
    m = RE_MAC.match(value.strip())
    if m is None:
        return None
    return '-'.join(m.groups()).lower()


class MacAddressObservable(Observable):
    def __init__(self, *args, **kwargs):
        super().__init__(F_MAC_ADDRESS, *args, **kwargs)

    @classmethod
    def normalize_value(cls, value):
        return normalize_mac_address(value)

    def mac_address(self, sep=':'):
        """Return the mac address formatted with the given separator. Defaults to :"""
        return sep.join(self.value.split('-'))
