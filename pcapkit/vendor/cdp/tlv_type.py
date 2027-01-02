# -*- coding: utf-8 -*-
"""CDP TLV Types
===================

.. module:: pcapkit.vendor.cdp.tlv_type

This module contains the vendor crawler for **CDP TLV Types**,
which is automatically generating :class:`pcapkit.const.cdp.tlv_type.TLVType`.

The crawler reads :data:`DATA` rather than a URL, for the reason
:mod:`pcapkit.vendor.cdp` gives. A value is the Type of a type/length/value
field.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['TLVType']

#: Type/length/value types of Cisco's *LAN Products Frame Formats*, CDP Packet
#: Format section.
#:
#: Maps a type to the enumeration name it takes and the comment rendered
#: above it.
DATA = {
    0x0001: ('Device_ID', 'Device ID'),
    0x0002: ('Address', 'Address'),
    0x0003: ('Port_ID', 'Port ID'),
    0x0004: ('Capabilities', 'Capabilities'),
    0x0005: ('Version', 'Version'),
    0x0006: ('Platform', 'Platform'),
    0x0007: ('IP_Prefix', 'IP Prefix'),
}  # type: dict[int, tuple[str, str]]


class TLVType(Vendor):
    """CDP TLV Types"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0x0000 <= value <= 0xFFFF'

    def request(self) -> dict[int, tuple[str, str]]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.cdp.tlv_type.DATA`).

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
            Enumeration fields and missing fields.

        """
        enum = []  # type: list[str]
        miss = [
            "return cls._unregistered_member(value, 'Unassigned')",
        ]

        for code, (name, desc) in data.items():
            pval = f'0x{code:04X}'
            renm = self.rename(name, pval)

            enum.append(f'#: {self.wrap_comment(desc)}\n    {renm} = {pval}')
        return enum, miss


if __name__ == '__main__':
    TLVType()
