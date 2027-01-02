# -*- coding: utf-8 -*-
"""BGP-1 NOTIFICATION Opcodes
================================

.. module:: pcapkit.vendor.bgpv1.opcode

This module contains the vendor crawler for **BGP-1 NOTIFICATION Opcodes**,
which is automatically generating :class:`pcapkit.const.bgpv1.opcode.Opcode`.

The crawler reads :data:`DATA` rather than a URL: :rfc:`1105#section-3.5`
defines Opcodes 1 to 10, a 16-bit field; IANA's BGP registries are BGP-4's.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['Opcode']

#: NOTIFICATION opcodes of RFC 1105, section 3.5, spelled as it spells them.
#:
#: Maps a code to the enumeration name it takes and the comment rendered
#: above it.
DATA = {
    1: ('link type error in open', 'link type error in open [:rfc:`1105`]'),
    2: ('unknown authentication code', 'unknown authentication code [:rfc:`1105`]'),
    3: ('authentication failure', 'authentication failure [:rfc:`1105`]'),
    4: ('update error', 'update error [:rfc:`1105`]'),
    5: ('connection out of sync', 'connection out of sync [:rfc:`1105`]'),
    6: ('invalid message length', 'invalid message length [:rfc:`1105`]'),
    7: ('invalid message type', 'invalid message type [:rfc:`1105`]'),
    8: ('invalid version number', 'invalid version number [:rfc:`1105`]'),
    9: ('invalid AS field in OPEN', 'invalid AS field in OPEN [:rfc:`1105`]'),
    10: ('BGP Cease', 'BGP Cease [:rfc:`1105`]'),
}  # type: dict[int, tuple[str, str]]


class Opcode(Vendor):
    """BGP-1 NOTIFICATION Opcodes [RFC 1105]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 65535'

    def request(self) -> dict[int, tuple[str, str]]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.bgpv1.opcode.DATA`).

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
            '#: undefined, which no NOTIFICATION names [:rfc:`1105#section-3.5`]',
            "return cls._unregistered_member(value, 'Unassigned')",
        ]
        return enum, miss


if __name__ == '__main__':
    Opcode()
