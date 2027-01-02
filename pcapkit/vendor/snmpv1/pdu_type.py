# -*- coding: utf-8 -*-
"""SNMPv1 PDU Types
======================

.. module:: pcapkit.vendor.snmpv1.pdu_type

This module contains the vendor crawler for **SNMPv1 PDU Types**,
which is automatically generating :class:`pcapkit.const.snmpv1.pdu_type.PDUType`.

The crawler reads :data:`DATA` rather than a URL: the types are the context-specific
tags of the ``PDUs`` ``CHOICE`` of :rfc:`1157#section-4.1`, for which no IANA
registry exists. A tag no RFC 1157 PDU takes, such as those :rfc:`3416#section-3`
adds for SNMPv2, is unassigned here, up to ``30``, the last a single identifier octet
holds (ITU-T X.690, section 8.1.2.2).

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['PDUType']

#: PDU types of RFC 1157, section 4.1.
#:
#: Maps a context-specific tag to the enumeration name it takes, the ASN.1 type,
#: and the comment rendered above it.
DATA = {
    0: ('GetRequest_PDU', 'GetRequest-PDU [RFC 1157]'),
    1: ('GetNextRequest_PDU', 'GetNextRequest-PDU [RFC 1157]'),
    2: ('GetResponse_PDU', 'GetResponse-PDU [RFC 1157]'),
    3: ('SetRequest_PDU', 'SetRequest-PDU [RFC 1157]'),
    4: ('Trap_PDU', 'Trap-PDU [RFC 1157]'),
}  # type: dict[int, tuple[str, str]]


class PDUType(Vendor):
    """SNMPv1 PDU Types [RFC 1157]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 30'

    def request(self) -> dict[int, tuple[str, str]]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.snmpv1.pdu_type.DATA`).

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
