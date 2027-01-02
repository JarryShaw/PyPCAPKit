# -*- coding: utf-8 -*-
"""SNMPv1 Error Status Codes
===============================

.. module:: pcapkit.vendor.snmpv1.error_status

This module contains the vendor crawler for **SNMPv1 Error Status Codes**,
which is automatically generating :class:`pcapkit.const.snmpv1.error_status.ErrorStatus`.

The crawler reads :data:`DATA` rather than a URL: the codes are the named numbers of
``ErrorStatus`` in :rfc:`1157#section-4.1.1`, for which no IANA registry exists. The
type is an ``INTEGER``, so any other value is unassigned, those :rfc:`3416#section-3`
names for SNMPv2 included. As a registry holds no negative value (:issue:`647`), it
spans the non-negative values of a 32-bit ``INTEGER``, ``0`` to ``0x7FFFFFFF``, and
:class:`~pcapkit.protocols.application.snmpv1.protocol.SNMPv1` keeps any other as an
:obj:`int`.

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['ErrorStatus']

#: Error status codes of RFC 1157, section 4.1.1.
#:
#: Maps a code to the enumeration name it takes, its ASN.1 identifier, and the
#: comment rendered above it.
DATA = {
    0: ('noError', 'noError [RFC 1157]'),
    1: ('tooBig', 'tooBig [RFC 1157]'),
    2: ('noSuchName', 'noSuchName [RFC 1157]'),
    3: ('badValue', 'badValue [RFC 1157]'),
    4: ('readOnly', 'readOnly [RFC 1157]'),
    5: ('genErr', 'genErr [RFC 1157]'),
}  # type: dict[int, tuple[str, str]]


class ErrorStatus(Vendor):
    """SNMPv1 Error Status Codes [RFC 1157]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 0x7FFFFFFF'

    def request(self) -> dict[int, tuple[str, str]]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.snmpv1.error_status.DATA`).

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
            Enumeration fields and missing fields, the latter resolving any other
            code as unassigned.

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
    ErrorStatus()
