# -*- coding: utf-8 -*-
"""BGP-2 Path Attributes
===========================

.. module:: pcapkit.vendor.bgpv2.path_attribute

This module contains the vendor crawler for **BGP-2 Path Attributes**,
which is automatically generating :class:`pcapkit.const.bgpv2.path_attribute.PathAttribute`.

The crawler reads :data:`DATA` rather than a URL: :rfc:`1163#section-5`
defines Attribute Type Codes 1 to 5 alone, which BGP-3 keeps
(:rfc:`1267#section-5`); the IANA registry
:class:`~pcapkit.const.bgp.path_attribute.PathAttribute` is BGP-4's, where 4 and
5 are MULTI_EXIT_DISC and LOCAL_PREF.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['PathAttribute']

#: Attribute Type Codes of RFC 1163, section 5, and RFC 1267, section 5.
#:
#: Maps an Attribute Type Code to the enumeration name it takes and the comment
#: rendered above it.
DATA = {
    1: ('ORIGIN', 'ORIGIN [:rfc:`1163`] [:rfc:`1267`]'),
    2: ('AS_PATH', 'AS_PATH [:rfc:`1163`] [:rfc:`1267`]'),
    3: ('NEXT_HOP', 'NEXT_HOP [:rfc:`1163`] [:rfc:`1267`]'),
    4: ('UNREACHABLE', 'UNREACHABLE [:rfc:`1163`] [:rfc:`1267`]'),
    5: ('INTER-AS METRIC', 'INTER-AS METRIC [:rfc:`1163`] [:rfc:`1267`]'),
}  # type: dict[int, tuple[str, str]]


class PathAttribute(Vendor):
    """BGP-2 Path Attributes [RFC 1163]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'

    def request(self) -> dict[int, tuple[str, str]]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.bgpv2.path_attribute.DATA`).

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
            other Code, which no RFC defines.

        """
        enum = []  # type: list[str]
        for code, (name, desc) in data.items():
            renm = self.rename(name, str(code))
            enum.append(f'#: {self.wrap_comment(desc)}\n    {renm} = {code}')
        miss = [
            '#: undefined, which an UPDATE may carry as an optional attribute [:rfc:`1163#section-5`]',
            "return cls._unregistered_member(value, 'Unassigned')",
        ]
        return enum, miss


if __name__ == '__main__':
    PathAttribute()
