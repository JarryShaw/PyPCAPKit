# -*- coding: utf-8 -*-
"""BGP-1 Update Error Subcodes
=================================

.. module:: pcapkit.vendor.bgpv1.update_error

This module contains the vendor crawler for **BGP-1 Update Error Subcodes**,
which is automatically generating :class:`pcapkit.const.bgpv1.update_error.UpdateError`.

The crawler reads :data:`DATA` rather than a URL: :rfc:`1105#section-3.5`
defines the subcodes 1 to 8 of an update error, a 16-bit field; IANA's BGP
registries are BGP-4's.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['UpdateError']

#: Update error subcodes of RFC 1105, section 3.5, spelled as it spells them.
#:
#: Maps a code to the enumeration name it takes and the comment rendered
#: above it.
DATA = {
    1: ('invalid AS count', 'invalid AS count [:rfc:`1105`]'),
    2: ('invalid direction code', 'invalid direction code [:rfc:`1105`]'),
    3: ('invalid autonomous system', 'invalid autonomous system [:rfc:`1105`]'),
    4: ('EGP_LINK or INCOMPLETE_LINK link type at other than the end of the AS path list',
        'EGP_LINK or INCOMPLETE_LINK link type at other than the end of the AS path list [:rfc:`1105`]'),
    5: ('routing loop', 'routing loop [:rfc:`1105`]'),
    6: ('invalid gateway field', 'invalid gateway field [:rfc:`1105`]'),
    7: ('invalid Net Count field', 'invalid Net Count field [:rfc:`1105`]'),
    8: ('invalid network field', 'invalid network field [:rfc:`1105`]'),
}  # type: dict[int, tuple[str, str]]


class UpdateError(Vendor):
    """BGP-1 Update Error Subcodes [RFC 1105]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 65535'

    def request(self) -> dict[int, tuple[str, str]]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.bgpv1.update_error.DATA`).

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
            '#: undefined, which no update error names [:rfc:`1105#section-3.5`]',
            "return cls._unregistered_member(value, 'Unassigned')",
        ]
        return enum, miss


if __name__ == '__main__':
    UpdateError()
