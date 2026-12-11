# -*- coding: utf-8 -*-
"""NTP Leap Indicator
========================

.. module:: pcapkit.vendor.ntp.leap_indicator

This module contains the vendor crawler for **NTP Leap Indicator**,
which is automatically generating :class:`pcapkit.const.ntp.leap_indicator.LeapIndicator`.

The crawler reads :data:`DATA` rather than a URL: the field's four codes are fixed
by Figure 9 of :rfc:`5905#section-7.3`, and IANA publishes no registry for them.

"""

import collections
import sys
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['LeapIndicator']

#: Leap Indicator codes of Figure 9 of :rfc:`5905#section-7.3`.
#:
#: Maps a code to the enumeration name it takes and the comment rendered
#: above it.
DATA = {
    0: ('No_Warning', 'no warning [:rfc:`5905`]'),
    1: ('Last_Minute_Has_61_Seconds', 'last minute of the day has 61 seconds [:rfc:`5905`]'),
    2: ('Last_Minute_Has_59_Seconds', 'last minute of the day has 59 seconds [:rfc:`5905`]'),
    3: ('Unknown', 'unknown (clock unsynchronized) [:rfc:`5905`]'),
}  # type: dict[int, tuple[str, str]]


class LeapIndicator(Vendor):
    """NTP Leap Indicator [:rfc:`5905`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 3'

    def request(self) -> 'dict[int, tuple[str, str]]':  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.ntp.leap_indicator.DATA`).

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
            the two-bit field carries is defined.

        """
        enum = []  # type: list[str]
        for code, (name, desc) in data.items():
            enum.append(f'#: {self.wrap_comment(desc)}\n    {self.safe_name(name)} = {code}')
        return enum, []


if __name__ == '__main__':
    sys.exit(LeapIndicator())  # type: ignore[arg-type]
