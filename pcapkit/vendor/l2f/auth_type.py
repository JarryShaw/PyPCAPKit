# -*- coding: utf-8 -*-
"""L2F Authentication Types
==============================

.. module:: pcapkit.vendor.l2f.auth_type

This module contains the vendor crawler for **L2F Authentication Types**,
which is automatically generating :class:`pcapkit.const.l2f.auth_type.AuthType`.

The crawler reads :data:`DATA` rather than a URL: :rfc:`2341` fixes the values and
requests no IANA registry for them. A value is the octet of the ``L2F_OPEN_TYPE``
sub-option of an ``L2F_OPEN`` message (:rfc:`2341#section-4.4.4`).

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['AuthType']

#: Authentication types of :rfc:`2341#section-4.4.4`.
#:
#: Maps a value to the enumeration name it takes and the comment rendered
#: above it.
DATA = {
    0x01: ('SLIP_Text', 'Textual username/password exchange for SLIP [:rfc:`2341`]'),
    0x02: ('PPP_CHAP', 'PPP CHAP [:rfc:`2341`]'),
    0x03: ('PPP_PAP', 'PPP PAP [:rfc:`2341`]'),
    0x04: ('PPP_None', 'PPP no authentication [:rfc:`2341`]'),
    0x05: ('SLIP_None', 'SLIP no authentication [:rfc:`2341`]'),
}  # type: dict[int, tuple[str, str]]


class AuthType(Vendor):
    """L2F Authentication Types [:rfc:`2341`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 0xFF'

    def request(self) -> dict[int, tuple[str, str]]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.l2f.auth_type.DATA`).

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
            Enumeration fields and missing fields, the latter resolving the values the
            octet carries that :rfc:`2341#section-4.4.4` defines no type for.

        """
        enum = []  # type: list[str]
        for code, (name, desc) in data.items():
            renm = self.rename(name, str(code))
            enum.append(f'#: {self.wrap_comment(desc)}\n    {renm} = 0x{code:02X}')
        miss = [
            "return cls._unregistered_member(value, 'Unassigned')",
        ]
        return enum, miss


if __name__ == '__main__':
    AuthType()
