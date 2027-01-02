# -*- coding: utf-8 -*-
"""SNMPv2 PDU Types
======================

.. module:: pcapkit.vendor.snmpv2.pdu_type

This module contains the vendor crawler for **SNMPv2 PDU Types**,
which is automatically generating :class:`pcapkit.const.snmpv2.pdu_type.PDUType`.

The crawler reads :data:`DATA` rather than a URL: the types are the context-specific
tags of the ``PDUs`` ``CHOICE`` of :rfc:`3416#section-3`, which SNMPv2c and SNMPv3
carry alike, and for which no IANA registry exists. A tag no RFC 3416 PDU takes,
``4`` among them, which it marks obsolete, is unassigned here, up to ``30``, the last
a single identifier octet holds (ITU-T X.690, section 8.1.2.2).

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['PDUType']

#: PDU types of RFC 3416, section 3.
#:
#: Maps a context-specific tag to the enumeration name it takes, the ASN.1 type,
#: and the comment rendered above it.
DATA = {
    0: ('GetRequest_PDU', 'GetRequest-PDU [RFC 3416]'),
    1: ('GetNextRequest_PDU', 'GetNextRequest-PDU [RFC 3416]'),
    2: ('Response_PDU', 'Response-PDU [RFC 3416]'),
    3: ('SetRequest_PDU', 'SetRequest-PDU [RFC 3416]'),
    5: ('GetBulkRequest_PDU', 'GetBulkRequest-PDU [RFC 3416]'),
    6: ('InformRequest_PDU', 'InformRequest-PDU [RFC 3416]'),
    7: ('SNMPv2_Trap_PDU', 'SNMPv2-Trap-PDU [RFC 3416]'),
    8: ('Report_PDU', 'Report-PDU [RFC 3416]'),
}  # type: dict[int, tuple[str, str]]


class PDUType(Vendor):
    """SNMPv2 PDU Types [RFC 3416]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 30'

    def request(self) -> dict[int, tuple[str, str]]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.snmpv2.pdu_type.DATA`).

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
            tag as unassigned.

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
    PDUType()
