# -*- coding: utf-8 -*-
"""PPP BAP Datagram Types
============================

.. module:: pcapkit.vendor.ppp.bap_type

This module contains the vendor crawler for **PPP BAP Datagram Types**,
which is automatically generating :class:`pcapkit.const.ppp.bap_type.BAPType`.

The crawler reads :data:`DATA` rather than a URL, as IANA keeps no registry of
these values. A value is the Type field of a Bandwidth Allocation Protocol datagram
(:rfc:`2125#section-5.5`).

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['BAPType']

#: Datagram Types of :rfc:`2125#section-5.5`.
#:
#: Maps a value to the enumeration name it takes and the comment rendered
#: above it.
DATA = {
    1: ('Call_Request', 'Call-Request [:rfc:`2125#section-5.5.1`]'),
    2: ('Call_Response', 'Call-Response [:rfc:`2125#section-5.5.2`]'),
    3: ('Callback_Request', 'Callback-Request [:rfc:`2125#section-5.5.3`]'),
    4: ('Callback_Response', 'Callback-Response [:rfc:`2125#section-5.5.4`]'),
    5: ('Link_Drop_Query_Request', 'Link-Drop-Query-Request [:rfc:`2125#section-5.5.5`]'),
    6: ('Link_Drop_Query_Response', 'Link-Drop-Query-Response [:rfc:`2125#section-5.5.6`]'),
    7: ('Call_Status_Indication', 'Call-Status-Indication [:rfc:`2125#section-5.5.7`]'),
    8: ('Call_Status_Response', 'Call-Status-Response [:rfc:`2125#section-5.5.8`]'),
}  # type: dict[int, tuple[str, str]]


class BAPType(Vendor):
    """PPP BAP Datagram Types [:rfc:`2125`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'

    def request(self) -> dict[int, tuple[str, str]]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.ppp.bap_type.DATA`).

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
    BAPType()
