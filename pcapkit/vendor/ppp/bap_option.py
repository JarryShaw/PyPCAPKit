# -*- coding: utf-8 -*-
"""PPP BAP Datagram Option Types
===================================

.. module:: pcapkit.vendor.ppp.bap_option

This module contains the vendor crawler for **PPP BAP Datagram Option Types**,
which is automatically generating :class:`pcapkit.const.ppp.bap_option.BAPOption`.

The crawler reads :data:`DATA` rather than a URL, as IANA keeps no registry of
these values. A value is the Type of a Bandwidth Allocation Protocol Datagram Option
(:rfc:`2125#section-6`).

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['BAPOption']

#: Datagram Option Types of :rfc:`2125#section-6`.
#:
#: Maps a value to the enumeration name it takes and the comment rendered
#: above it.
DATA = {
    1: ('Link_Type', 'Link-Type [:rfc:`2125#section-6.1`]'),
    2: ('Phone_Delta', 'Phone-Delta [:rfc:`2125#section-6.2`]'),
    3: ('No_Phone_Number_Needed', 'No-Phone-Number-Needed [:rfc:`2125#section-6.3`]'),
    4: ('Reason', 'Reason [:rfc:`2125#section-6.4`]'),
    5: ('Link_Discriminator', 'Link-Discriminator [:rfc:`2125#section-6.5`]'),
    6: ('Call_Status', 'Call-Status [:rfc:`2125#section-6.6`]'),
}  # type: dict[int, tuple[str, str]]


class BAPOption(Vendor):
    """PPP BAP Datagram Option Types [:rfc:`2125`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'

    def request(self) -> dict[int, tuple[str, str]]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.ppp.bap_option.DATA`).

        """
        return DATA

    def count(self, data: dict[int, tuple[str, str]]) -> Counter[str]:  # type: ignore[override]
        """Count field records.

        Args:
            data: Registry data.

        Returns:
            Field recordings.

        """
        return collections.Counter(self.safe_name(name) for name, _ in data.values())

    def process(self, data: dict[int, tuple[str, str]]) -> tuple[list[str], list[str]]:  # type: ignore[override]
        """Process registry data.

        Args:
            data: Registry data.

        Returns:
            Enumeration fields and missing fields, the latter resolving every
            value :rfc:`2125` assigns none.

        """
        enum = []  # type: list[str]
        for code, (name, desc) in data.items():
            renm = self.rename(name, str(code))
            enum.append(f'#: {self.wrap_comment(desc)}\n    {renm} = {code}')
        miss = [
            '#: Unassigned [:rfc:`2125`]',
            "return cls._unregistered_member(value, 'Unassigned')",
        ]
        return enum, miss


if __name__ == '__main__':
    BAPOption()
