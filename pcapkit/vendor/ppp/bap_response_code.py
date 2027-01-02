# -*- coding: utf-8 -*-
"""PPP BAP Response Codes
============================

.. module:: pcapkit.vendor.ppp.bap_response_code

This module contains the vendor crawler for **PPP BAP Response Codes**,
which is automatically generating :class:`pcapkit.const.ppp.bap_response_code.BAPResponseCode`.

The crawler reads :data:`DATA` rather than a URL, as IANA keeps no registry of
these values. A value is the Response Code of a Bandwidth Allocation Protocol Response
datagram (:rfc:`2125#section-5.5`).

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['BAPResponseCode']

#: Response Codes of :rfc:`2125#section-5.5`.
#:
#: Maps a value to the enumeration name it takes and the comment rendered
#: above it.
DATA = {
    0: ('Request_Ack', 'Request-Ack [:rfc:`2125#section-5.5`]'),
    1: ('Request_Nak', 'Request-Nak [:rfc:`2125#section-5.5`]'),
    2: ('Request_Rej', 'Request-Rej [:rfc:`2125#section-5.5`]'),
    3: ('Request_Full_Nak', 'Request-Full-Nak [:rfc:`2125#section-5.5`]'),
}  # type: dict[int, tuple[str, str]]


class BAPResponseCode(Vendor):
    """PPP BAP Response Codes [:rfc:`2125`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'

    def request(self) -> dict[int, tuple[str, str]]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.ppp.bap_response_code.DATA`).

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
    BAPResponseCode()
