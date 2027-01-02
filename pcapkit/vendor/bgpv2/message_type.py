# -*- coding: utf-8 -*-
"""BGP-2 Message Types
=========================

.. module:: pcapkit.vendor.bgpv2.message_type

This module contains the vendor crawler for **BGP-2 Message Types**,
which is automatically generating :class:`pcapkit.const.bgpv2.message_type.MessageType`.

The crawler reads :data:`DATA` rather than a URL: :rfc:`1163#section-4.1`
defines Types 1 to 4 alone, which BGP-3 keeps (:rfc:`1267#section-4.1`); the
IANA registry :class:`~pcapkit.const.bgp.message_type.MessageType` is BGP-4's.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['MessageType']

#: Message Types of RFC 1163, section 4.1, and RFC 1267, section 4.1.
#:
#: Maps a Type to the enumeration name it takes and the comment rendered
#: above it.
DATA = {
    1: ('OPEN', 'OPEN [:rfc:`1163`] [:rfc:`1267`]'),
    2: ('UPDATE', 'UPDATE [:rfc:`1163`] [:rfc:`1267`]'),
    3: ('NOTIFICATION', 'NOTIFICATION [:rfc:`1163`] [:rfc:`1267`]'),
    4: ('KEEPALIVE', 'KEEPALIVE [:rfc:`1163`] [:rfc:`1267`]'),
}  # type: dict[int, tuple[str, str]]


class MessageType(Vendor):
    """BGP-2 Message Types [RFC 1163]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'

    def request(self) -> dict[int, tuple[str, str]]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.bgpv2.message_type.DATA`).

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
            other Type, which no RFC defines.

        """
        enum = []  # type: list[str]
        for code, (name, desc) in data.items():
            renm = self.rename(name, str(code))
            enum.append(f'#: {self.wrap_comment(desc)}\n    {renm} = {code}')
        miss = [
            '#: undefined, which is a Bad Message Type [:rfc:`1163#section-6.1`]',
            "return cls._unregistered_member(value, 'Unassigned')",
        ]
        return enum, miss


if __name__ == '__main__':
    MessageType()
