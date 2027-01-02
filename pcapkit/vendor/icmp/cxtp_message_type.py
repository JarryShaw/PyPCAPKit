# -*- coding: utf-8 -*-
"""CXTP Message Types
========================

.. module:: pcapkit.vendor.icmp.cxtp_message_type

This module contains the vendor crawler for **CXTP Message Types**,
which is automatically generating :class:`pcapkit.const.icmp.cxtp_message_type.CXTPMessageType`.

The crawler reads :data:`DATA` rather than a URL: :rfc:`4067` fixes the values and
requests no IANA registry for them. A value is the five-bit Type after the version of
a CXTP message (:rfc:`4067#section-2.2`), of which ICMP carries the CTAR and the CTAA
(:rfc:`4067#section-3.2`).

.. versionadded:: 1.13.0

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['CXTPMessageType']

#: Message types of :rfc:`4067#section-2.5`.
#:
#: Maps a value to the enumeration name it takes and the comment rendered
#: above it.
DATA = {
    1: ('CTAR', 'Context Transfer Activate Request [:rfc:`4067#section-2.5.1`]'),
    2: ('CTAA', 'Context Transfer Activate Acknowledge [:rfc:`4067#section-2.5.2`]'),
    3: ('CTD', 'Context Transfer Data [:rfc:`4067#section-2.5.3`]'),
    4: ('PCTD', 'Predictive Context Transfer Data [:rfc:`4067#section-2.5.3`]'),
    5: ('CTDR', 'Context Transfer Data Reply [:rfc:`4067#section-2.5.4`]'),
    6: ('CTC', 'Context Transfer Cancel [:rfc:`4067#section-2.5.5`]'),
    7: ('CTREQ', 'Context Transfer Request [:rfc:`4067#section-2.5.6`]'),
}  # type: dict[int, tuple[str, str]]


class CXTPMessageType(Vendor):
    """CXTP Message Types [:rfc:`4067`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 0x1F'

    def request(self) -> dict[int, tuple[str, str]]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.icmp.cxtp_message_type.DATA`).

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
            Enumeration fields and missing fields, the latter resolving the values
            :rfc:`4067` defines no message for.

        """
        enum = []  # type: list[str]
        for code, (name, desc) in data.items():
            renm = self.rename(name, str(code))
            enum.append(f'#: {self.wrap_comment(desc)}\n    {renm} = {code}')
        miss = [
            "return cls._unregistered_member(value, 'Unassigned')",
        ]
        return enum, miss


if __name__ == '__main__':
    CXTPMessageType()
