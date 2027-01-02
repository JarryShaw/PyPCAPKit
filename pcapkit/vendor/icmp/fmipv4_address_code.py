# -*- coding: utf-8 -*-
"""FMIPv4 New IPv4 Address Option Codes
==========================================

.. module:: pcapkit.vendor.icmp.fmipv4_address_code

This module contains the vendor crawler for **FMIPv4 New IPv4 Address Option Codes**,
which is automatically generating :class:`pcapkit.const.icmp.fmipv4_address_code.FMIPv4AddressCode`.

The crawler reads :data:`DATA` rather than a URL: the Option-Codes of
:rfc:`4988#section-6` are those of :rfc:`4068` and "do not require any assignment from
IANA". A value is the Option-Code of a New IPv4 Address option, which names the
address it carries (:rfc:`4988#section-6.2`).

.. versionadded:: 1.13.0

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['FMIPv4AddressCode']

#: Option-Codes of :rfc:`4988#section-6.2`.
#:
#: Maps a value to the enumeration name it takes and the comment rendered
#: above it.
DATA = {
    1: ('Previous_CoA', 'Previous CoA [:rfc:`4988#section-6.2`]'),
    2: ('New_CoA', 'New CoA [:rfc:`4988#section-6.2`]'),
    3: ('NAR_IP_Address', "NAR's IP Address [:rfc:`4988#section-6.2`]"),
}  # type: dict[int, tuple[str, str]]


class FMIPv4AddressCode(Vendor):
    """FMIPv4 New IPv4 Address Option Codes [:rfc:`4988#section-6.2`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 0xFF'

    def request(self) -> dict[int, tuple[str, str]]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.icmp.fmipv4_address_code.DATA`).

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
            :rfc:`4988` defines no address for.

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
    FMIPv4AddressCode()
