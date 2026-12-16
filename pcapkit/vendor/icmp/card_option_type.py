# -*- coding: utf-8 -*-
"""CARD Option Types
=======================

.. module:: pcapkit.vendor.icmp.card_option_type

This module contains the vendor crawler for **CARD Option Types**,
which is automatically generating :class:`pcapkit.const.icmp.card_option_type.CARDOptionType`.

The crawler reads :data:`DATA` rather than a URL: IANA keeps no registry of CARD
option types. :rfc:`4065` takes them from two it does keep, the Mobile IPv4
extensions of ICMP Router Discovery for IPv4 (section 3) and the Neighbor Discovery
options for IPv6 (section 4, :class:`~pcapkit.const.icmpv6.nd_option.NDOption`),
whose other codes are no CARD option (:rfc:`4066#section-5.1.1`). A value is the
first octet of an option of a CARD message (:rfc:`4066#section-5.1.2`).

.. versionadded:: 1.13.0

"""

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['CARDOptionType']

#: Allocations of :rfc:`4065#section-3`, of which section 4 makes the last two
#: for IPv6 too.
#:
#: Maps a value to the enumeration name it takes and the comment rendered
#: above it.
DATA = {
    # NOTE: RFC 4065 s3 cites RFC 4066 s6.4 for it, but s6.3 has the option; IPv6
    # carries it as SEND's RSA Signature option, ND option 12.
    137: ('CARD MN-AR signature option', 'CARD MN-AR signature option [:rfc:`4065#section-3`]'
                                         '[:rfc:`4066#section-6.3`]'),
    138: ('CARD Request option', 'CARD Request option [:rfc:`4065#section-3`][:rfc:`4066#section-5.1.2.1`]'),
    139: ('CARD Reply option', 'CARD Reply option [:rfc:`4065#section-3`][:rfc:`4066#section-5.1.2.2`]'),
}  # type: dict[int, tuple[str, str]]


class CARDOptionType(Vendor):
    """CARD Option Types [:rfc:`4066`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'

    def request(self) -> 'dict[int, tuple[str, str]]':  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.icmp.card_option_type.DATA`).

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
            :rfc:`4065` allocates to no CARD option.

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
    CARDOptionType()
