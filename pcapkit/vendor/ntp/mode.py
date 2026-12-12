# -*- coding: utf-8 -*-
"""NTP Association Modes
===========================

.. module:: pcapkit.vendor.ntp.mode

This module contains the vendor crawler for **NTP Association Modes**,
which is automatically generating :class:`pcapkit.const.ntp.mode.Mode`.

The crawler reads :data:`DATA` rather than a URL: the field's eight codes are
fixed by Figure 10 of :rfc:`5905#section-7.3`, and IANA publishes no registry for
them.

"""

import collections
import sys
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['Mode']

#: Association modes of Figure 10 of :rfc:`5905#section-7.3`.
#:
#: Maps a code to the enumeration name it takes and the comment rendered
#: above it.
DATA = {
    0: ('Reserved', 'reserved [:rfc:`5905`]'),
    1: ('Symmetric_Active', 'symmetric active [:rfc:`5905`]'),
    2: ('Symmetric_Passive', 'symmetric passive [:rfc:`5905`]'),
    3: ('Client', 'client [:rfc:`5905`]'),
    4: ('Server', 'server [:rfc:`5905`]'),
    5: ('Broadcast', 'broadcast [:rfc:`5905`]'),
    6: ('NTP_Control_Message', 'NTP control message [:rfc:`5905`]'),
    7: ('Reserved_for_Private_Use', 'reserved for private use [:rfc:`5905`]'),
}  # type: dict[int, tuple[str, str]]


class Mode(Vendor):
    """NTP Association Modes [:rfc:`5905`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 7'

    def request(self) -> 'dict[int, tuple[str, str]]':  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.ntp.mode.DATA`).

        """
        return DATA

    def count(self, data: 'dict[int, tuple[str, str]]') -> 'Counter[str]':  # type: ignore[override]
        """Count field records.

        Args:
            data: Registry data.

        Returns:
            Field recordings.

        """
        return collections.Counter(self.safe_name(name) for name, _ in data.values())

    def process(self, data: 'dict[int, tuple[str, str]]') -> 'tuple[list[str], list[str]]':  # type: ignore[override]
        """Process registry data.

        Args:
            data: Registry data.

        Returns:
            Enumeration fields and missing fields, the latter empty: every code
            the three-bit field carries is defined.

        """
        enum = []  # type: list[str]
        for code, (name, desc) in data.items():
            renm = self.rename(name, str(code))
            enum.append(f'#: {self.wrap_comment(desc)}\n    {renm} = {code}')
        return enum, []


if __name__ == '__main__':
    sys.exit(Mode())  # type: ignore[arg-type]
