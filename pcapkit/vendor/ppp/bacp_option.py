# -*- coding: utf-8 -*-
"""PPP BACP Configuration Option Types
=========================================

.. module:: pcapkit.vendor.ppp.bacp_option

This module contains the vendor crawler for **PPP BACP Configuration Option Types**,
which is automatically generating :class:`pcapkit.const.ppp.bacp_option.BACPOption`.

The crawler reads :data:`DATA` rather than a URL, as IANA keeps no registry of
these values. A value is the Type of a Configuration Option of the Bandwidth Allocation
Control Protocol (:rfc:`2125#section-4`), or type 0, the Vendor-Specific option
:rfc:`2153#section-2.1` gives every control protocol.

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['BACPOption']

#: Configuration Option Types of :rfc:`2125#section-4`, and the Vendor-Specific
#: option of :rfc:`2153#section-2.1`.
#:
#: Maps a value to the enumeration name it takes and the comment rendered
#: above it.
#:
#: .. versionchanged:: 1.13.0
#:
#:    Lists type 0, the Vendor-Specific option (:issue:`3760`).
DATA = {
    0: ('Vendor_Specific', 'Vendor-Specific [:rfc:`2153#section-2.1`]'),
    1: ('Favored_Peer', 'Favored-Peer [:rfc:`2125#section-4.1`]'),
}  # type: dict[int, tuple[str, str]]


class BACPOption(Vendor):
    """PPP BACP Configuration Option Types [:rfc:`2125`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'

    def request(self) -> dict[int, tuple[str, str]]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.ppp.bacp_option.DATA`).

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
    BACPOption()
