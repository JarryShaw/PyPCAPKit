# -*- coding: utf-8 -*-
"""BGP-2 UPDATE Message Error Subcodes
=========================================

.. module:: pcapkit.vendor.bgpv2.update_message_error

This module contains the vendor crawler for **BGP-2 UPDATE Message Error Subcodes**,
which is automatically generating :class:`pcapkit.const.bgpv2.update_message_error.UpdateMessageError`.

The crawler reads :data:`DATA` rather than a URL: :rfc:`1163#section-4.5`
defines Error Subcodes 1 to 10, and 0 where none applies, which BGP-3 keeps
(:rfc:`1267#section-4.5`); the IANA registry
:class:`~pcapkit.const.bgp.update_message_error.UpdateMessageError` is BGP-4's.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['UpdateMessageError']

#: UPDATE Message Error subcodes of RFC 1163, section 4.5, and RFC 1267, section 4.5.
#:
#: Maps an Error Subcode to the enumeration name it takes and the comment
#: rendered above it.
DATA = {
    0: ('Unspecific', 'Unspecific [:rfc:`1163`] [:rfc:`1267`]'),
    1: ('Malformed Attribute List', 'Malformed Attribute List [:rfc:`1163`] [:rfc:`1267`]'),
    2: ('Unrecognized Well-known Attribute', 'Unrecognized Well-known Attribute [:rfc:`1163`] [:rfc:`1267`]'),
    3: ('Missing Well-known Attribute', 'Missing Well-known Attribute [:rfc:`1163`] [:rfc:`1267`]'),
    4: ('Attribute Flags Error', 'Attribute Flags Error [:rfc:`1163`] [:rfc:`1267`]'),
    5: ('Attribute Length Error', 'Attribute Length Error [:rfc:`1163`] [:rfc:`1267`]'),
    6: ('Invalid ORIGIN Attribute', 'Invalid ORIGIN Attribute [:rfc:`1163`] [:rfc:`1267`]'),
    7: ('AS Routing Loop', 'AS Routing Loop [:rfc:`1163`] [:rfc:`1267`]'),
    8: ('Invalid NEXT_HOP Attribute', 'Invalid NEXT_HOP Attribute [:rfc:`1163`] [:rfc:`1267`]'),
    9: ('Optional Attribute Error', 'Optional Attribute Error [:rfc:`1163`] [:rfc:`1267`]'),
    10: ('Invalid Network Field', 'Invalid Network Field [:rfc:`1163`] [:rfc:`1267`]'),
}  # type: dict[int, tuple[str, str]]


class UpdateMessageError(Vendor):
    """BGP-2 UPDATE Message Error Subcodes [RFC 1163]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'

    def request(self) -> dict[int, tuple[str, str]]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.bgpv2.update_message_error.DATA`).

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
            '#: undefined, which the receiver logs [:rfc:`1163#section-6.4`]',
            "return cls._unregistered_member(value, 'Unassigned')",
        ]
        return enum, miss


if __name__ == '__main__':
    UpdateMessageError()
