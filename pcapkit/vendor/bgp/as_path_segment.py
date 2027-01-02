# -*- coding: utf-8 -*-
"""BGP AS_PATH Segment Types
===============================

.. module:: pcapkit.vendor.bgp.as_path_segment

This module contains the vendor crawler for **BGP AS_PATH Segment Types**,
which is automatically generating :class:`pcapkit.const.bgp.as_path_segment.ASPathSegment`.

The crawler reads :data:`DATA` rather than a URL: the segment types are fixed by
:rfc:`4271#section-4.3` and :rfc:`5065#section-3`, which request no IANA registry
for them. A value is the one octet of the type of an AS_PATH or AS4_PATH
segment.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['ASPathSegment']

#: AS_PATH segment types of RFC 4271, section 4.3, and RFC 5065, section 3.
#:
#: Maps a value to the enumeration name it takes and the comment rendered
#: above it.
DATA = {
    1: ('AS_SET', 'AS_SET, an unordered set of ASes a route in the UPDATE message has traversed [:rfc:`4271`]'),
    2: ('AS_SEQUENCE', 'AS_SEQUENCE, an ordered set of ASes a route in the UPDATE message has traversed [:rfc:`4271`]'),
    3: ('AS_CONFED_SEQUENCE', 'AS_CONFED_SEQUENCE, an ordered set of Member AS Numbers in the local '
                              'confederation that the UPDATE message has traversed [:rfc:`5065`]'),
    4: ('AS_CONFED_SET', 'AS_CONFED_SET, an unordered set of Member AS Numbers in the local '
                         'confederation that the UPDATE message has traversed [:rfc:`5065`]'),
}  # type: dict[int, tuple[str, str]]


class ASPathSegment(Vendor):
    """BGP AS_PATH Segment Types [RFC 4271; RFC 5065]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'

    def request(self) -> dict[int, tuple[str, str]]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.bgp.as_path_segment.DATA`).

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
            '#: unrecognized, which makes the AS_PATH malformed [:rfc:`7606`]',
            "return cls._unregistered_member(value, 'Unassigned')",
        ]
        return enum, miss


if __name__ == '__main__':
    ASPathSegment()
