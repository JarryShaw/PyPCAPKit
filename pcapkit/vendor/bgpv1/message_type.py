# -*- coding: utf-8 -*-
"""BGP-1 Message Types
=========================

.. module:: pcapkit.vendor.bgpv1.message_type

This module contains the vendor crawler for **BGP-1 Message Types**,
which is automatically generating :class:`pcapkit.const.bgpv1.message_type.MessageType`.

The crawler reads :data:`DATA` rather than a URL: :rfc:`1105#section-3.1`
defines Types 1 to 5; IANA's BGP registries are BGP-4's, whose Type 5 is
ROUTE-REFRESH (:rfc:`2918`).

.. versionadded:: 1.13.0

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['MessageType']

#: Message Types of RFC 1105, section 3.1, spelled as it spells them.
#:
#: Maps a code to the enumeration name it takes and the comment rendered
#: above it.
DATA = {
    1: ('OPEN', 'OPEN [:rfc:`1105`]'),
    2: ('UPDATE', 'UPDATE [:rfc:`1105`]'),
    3: ('NOTIFICATION', 'NOTIFICATION [:rfc:`1105`]'),
    4: ('KEEPALIVE', 'KEEPALIVE [:rfc:`1105`]'),
    5: ('OPEN CONFIRM', 'OPEN CONFIRM [:rfc:`1105`]'),
}  # type: dict[int, tuple[str, str]]


class MessageType(Vendor):
    """BGP-1 Message Types [RFC 1105]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'

    def request(self) -> dict[int, tuple[str, str]]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.bgpv1.message_type.DATA`).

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
            other code, which RFC 1105 does not define.

        """
        enum = []  # type: list[str]
        for code, (name, desc) in data.items():
            renm = self.rename(name, str(code))
            enum.append(f'#: {self.wrap_comment(desc)}\n    {renm} = {code}')
        miss = [
            '#: undefined, which is a bad type code [:rfc:`1105#section-3.1`]',
            "return cls._unregistered_member(value, 'Unassigned')",
        ]
        return enum, miss


if __name__ == '__main__':
    MessageType()
