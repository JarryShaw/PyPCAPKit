# -*- coding: utf-8 -*-
"""BGP-3 OPEN Message Error Subcodes
=======================================

.. module:: pcapkit.vendor.bgpv3.open_message_error

This module contains the vendor crawler for **BGP-3 OPEN Message Error Subcodes**,
which is automatically generating :class:`pcapkit.const.bgpv3.open_message_error.OpenMessageError`.

The crawler reads :data:`DATA` rather than a URL: :rfc:`1267#section-4.5`
defines Error Subcodes 1 to 5, and 0 where none applies; BGP-2's are
:class:`~pcapkit.const.bgpv2.open_message_error.OpenMessageError`, and the IANA
registry :class:`~pcapkit.const.bgp.open_message_error.OpenMessageError` is BGP-4's.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['OpenMessageError']

#: OPEN Message Error subcodes of RFC 1267, section 4.5.
#:
#: Maps an Error Subcode to the enumeration name it takes and the comment
#: rendered above it.
DATA = {
    0: ('Unspecific', 'Unspecific [:rfc:`1267`]'),
    1: ('Unsupported Version Number', 'Unsupported Version Number [:rfc:`1267`]'),
    2: ('Bad Peer AS', 'Bad Peer AS [:rfc:`1267`]'),
    3: ('Bad BGP Identifier', 'Bad BGP Identifier [:rfc:`1267`]'),
    4: ('Unsupported Authentication Code', 'Unsupported Authentication Code [:rfc:`1267`]'),
    5: ('Authentication Failure', 'Authentication Failure [:rfc:`1267`]'),
}  # type: dict[int, tuple[str, str]]


class OpenMessageError(Vendor):
    """BGP-3 OPEN Message Error Subcodes [RFC 1267]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'

    def request(self) -> dict[int, tuple[str, str]]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.bgpv3.open_message_error.DATA`).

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
            other Subcode, which no RFC defines.

        """
        enum = []  # type: list[str]
        for code, (name, desc) in data.items():
            renm = self.rename(name, str(code))
            enum.append(f'#: {self.wrap_comment(desc)}\n    {renm} = {code}')
        miss = [
            '#: undefined, which the receiver logs [:rfc:`1267#section-6.4`]',
            "return cls._unregistered_member(value, 'Unassigned')",
        ]
        return enum, miss


if __name__ == '__main__':
    OpenMessageError()
