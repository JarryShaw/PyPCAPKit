# -*- coding: utf-8 -*-
"""L2F Management Message Types
==================================

.. module:: pcapkit.vendor.l2f.message_type

This module contains the vendor crawler for **L2F Management Message Types**,
which is automatically generating :class:`pcapkit.const.l2f.message_type.MessageType`.

The crawler reads :data:`DATA` rather than a URL: :rfc:`2341` fixes the values and
requests no IANA registry for them. A value is the octet opening the body of an
``L2F_PROTO`` packet (:rfc:`2341#section-4.4`).

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['MessageType']

#: Message types of :rfc:`2341#section-4.4`.
#:
#: Maps a value to the enumeration name it takes and the comment rendered
#: above it.
DATA = {
    0x00: ('Invalid', 'Invalid message [:rfc:`2341`]'),
    0x01: ('L2F_CONF', 'Request configuration [:rfc:`2341`]'),
    0x02: ('L2F_OPEN', 'Accept configuration [:rfc:`2341`]'),
    0x03: ('L2F_CLOSE', 'Request disconnect [:rfc:`2341`]'),
    0x04: ('L2F_ECHO', 'Verify presence of peer [:rfc:`2341`]'),
    0x05: ('L2F_ECHO_RESP', 'Respond to L2F_ECHO [:rfc:`2341`]'),
}  # type: dict[int, tuple[str, str]]


class MessageType(Vendor):
    """L2F Management Message Types [:rfc:`2341`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 0xFF'

    def request(self) -> dict[int, tuple[str, str]]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.l2f.message_type.DATA`).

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
            Enumeration fields and missing fields, the latter resolving the values past
            the last recognised one, which :rfc:`2341#section-4.4.1` makes invalid.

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
    MessageType()
