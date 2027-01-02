# -*- coding: utf-8 -*-
"""SNMPv2 Error Status Codes
===============================

.. module:: pcapkit.vendor.snmpv2.error_status

This module contains the vendor crawler for **SNMPv2 Error Status Codes**,
which is automatically generating :class:`pcapkit.const.snmpv2.error_status.ErrorStatus`.

The crawler reads :data:`DATA` rather than a URL: the codes are the named numbers of
``error-status`` in :rfc:`3416#section-3`, for which no IANA registry exists. The
type is an ``INTEGER``, so any other value is unassigned. As a registry holds no
negative value (:issue:`647`), it spans the non-negative values of a 32-bit
``INTEGER``, ``0`` to ``0x7FFFFFFF``, and the SNMPv2c and SNMPv3 dissectors keep any
other as an :obj:`int`.

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['ErrorStatus']

#: Error status codes of RFC 3416, section 3.
#:
#: Maps a code to the enumeration name it takes, its ASN.1 identifier, and the
#: comment rendered above it.
DATA = {
    0: ('noError', 'noError [RFC 3416]'),
    1: ('tooBig', 'tooBig [RFC 3416]'),
    2: ('noSuchName', 'noSuchName [RFC 3416]'),
    3: ('badValue', 'badValue [RFC 3416]'),
    4: ('readOnly', 'readOnly [RFC 3416]'),
    5: ('genErr', 'genErr [RFC 3416]'),
    6: ('noAccess', 'noAccess [RFC 3416]'),
    7: ('wrongType', 'wrongType [RFC 3416]'),
    8: ('wrongLength', 'wrongLength [RFC 3416]'),
    9: ('wrongEncoding', 'wrongEncoding [RFC 3416]'),
    10: ('wrongValue', 'wrongValue [RFC 3416]'),
    11: ('noCreation', 'noCreation [RFC 3416]'),
    12: ('inconsistentValue', 'inconsistentValue [RFC 3416]'),
    13: ('resourceUnavailable', 'resourceUnavailable [RFC 3416]'),
    14: ('commitFailed', 'commitFailed [RFC 3416]'),
    15: ('undoFailed', 'undoFailed [RFC 3416]'),
    16: ('authorizationError', 'authorizationError [RFC 3416]'),
    17: ('notWritable', 'notWritable [RFC 3416]'),
    18: ('inconsistentName', 'inconsistentName [RFC 3416]'),
}  # type: dict[int, tuple[str, str]]


class ErrorStatus(Vendor):
    """SNMPv2 Error Status Codes [RFC 3416]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 0x7FFFFFFF'

    def request(self) -> dict[int, tuple[str, str]]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.snmpv2.error_status.DATA`).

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
