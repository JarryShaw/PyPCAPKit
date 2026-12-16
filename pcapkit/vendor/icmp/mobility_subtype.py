# -*- coding: utf-8 -*-
"""Experimental Mobility Protocol Subtypes
=============================================

.. module:: pcapkit.vendor.icmp.mobility_subtype

This module contains the vendor crawler for **Experimental Mobility Protocol Subtypes**,
which is automatically generating :class:`pcapkit.const.icmp.mobility_subtype.MobilitySubtype`.

The crawler reads :data:`DATA` rather than a URL: :rfc:`4065#section-8` asks IANA for
the registry, but IANA's table for ICMP type 41 lists no code, and ICMPv6 type 150 has
none. A value is the octet after the checksum of an ICMP Experimental Mobility message.

:rfc:`4068#section-9` takes subtypes 2 to 5 from that registry for its Fast Handovers
messages. They stay, as superseded registrations do (:issue:`2805`), though
:rfc:`5268`, which obsoletes :rfc:`4068`, moves the messages to ICMPv6 type 154.

.. versionadded:: 1.13.0

"""

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['MobilitySubtype']

#: Initial allocations of :rfc:`4065#section-8`, and those of :rfc:`4068#section-9`.
#:
#: Maps a value to the enumeration name it takes and the comment rendered
#: above it.
DATA = {
    0: ('CARD', 'Candidate Access Router Discovery [:rfc:`4066#section-5.1.1`]'),
    1: ('CXTP', 'Context Transfer Protocol [:rfc:`4067#section-3.2`]'),
    2: ('RtSolPr', 'Router Solicitation for Proxy Advertisement [:rfc:`4068#section-6.1.1`]'),
    3: ('PrRtAdv', 'Proxy Router Advertisement [:rfc:`4068#section-6.1.2`]'),
    4: ('HI', 'Handover Initiate [:rfc:`4068#section-6.2.1`]'),
    5: ('HAck', 'Handover Acknowledge [:rfc:`4068#section-6.2.2`]'),
}  # type: dict[int, tuple[str, str]]


class MobilitySubtype(Vendor):
    """Experimental Mobility Protocol Subtypes [:rfc:`4065`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'

    def request(self) -> 'dict[int, tuple[str, str]]':  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.icmp.mobility_subtype.DATA`).

        """
        return DATA

    def count(self, data: 'dict[int, tuple[str, str]]') -> 'Counter[str]':  # type: ignore[override]
        """Count field records.

        Args:
            data: Registry data.

        Returns:
            Field recordings.

        """
        return collections.Counter(self.safe_name(name) for name, _ in data.values())

    def process(self, data: 'dict[int, tuple[str, str]]') -> 'tuple[list[str], list[str]]':  # type: ignore[override]
        """Process registry data.

        Args:
            data: Registry data.

        Returns:
            Enumeration fields and missing fields, the latter resolving the values
            no allocation has taken.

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
    MobilitySubtype()
