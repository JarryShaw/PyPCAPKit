# -*- coding: utf-8 -*-
"""BGP ORIGIN Attribute Values
=================================

.. module:: pcapkit.vendor.bgp.origin

This module contains the vendor crawler for **BGP ORIGIN Attribute Values**,
which is automatically generating :class:`pcapkit.const.bgp.origin.Origin`.

The crawler reads :data:`DATA` rather than a URL: the values are fixed by
:rfc:`4271#section-4.3`, which requests no IANA registry for them. A value is
the one octet of an ORIGIN path attribute.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['Origin']

#: ORIGIN values of RFC 4271, section 4.3.
#:
#: Maps a value to the enumeration name it takes and the comment rendered
#: above it.
DATA = {
    0: ('IGP', 'IGP, Network Layer Reachability Information is interior to the originating AS [:rfc:`4271`]'),
    1: ('EGP', 'EGP, Network Layer Reachability Information learned via the EGP protocol [:rfc:`904`] [:rfc:`4271`]'),
    2: ('INCOMPLETE', 'INCOMPLETE, Network Layer Reachability Information learned by some other means [:rfc:`4271`]'),
}  # type: dict[int, tuple[str, str]]


class Origin(Vendor):
    """BGP ORIGIN Attribute Values [RFC 4271]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'

    def request(self) -> dict[int, tuple[str, str]]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.bgp.origin.DATA`).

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
            other value, which no RFC defines.

        """
        enum = []  # type: list[str]
        for code, (name, desc) in data.items():
            renm = self.rename(name, str(code))
            enum.append(f'#: {self.wrap_comment(desc)}\n    {renm} = {code}')
        miss = [
            '#: undefined, which makes the attribute malformed [:rfc:`7606`]',
            "return cls._unregistered_member(value, 'Unassigned')",
        ]
        return enum, miss


if __name__ == '__main__':
    Origin()
