# -*- coding: utf-8 -*-
"""EAPOL Packet Types
========================

.. module:: pcapkit.vendor.eapol.packet_type

This module contains the vendor crawler for **EAPOL Packet Types**,
which is automatically generating :class:`pcapkit.const.eapol.packet_type.PacketType`.

The crawler reads :data:`DATA` rather than a URL, for the reason
:mod:`pcapkit.vendor.eapol` gives. A value is the second octet of an EAPOL PDU,
its Packet Type, which names what its Packet Body carries.

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['PacketType']

#: Packet Types of :ieee:`802.1X-2020` clause 11.3.
#:
#: Maps a type to the enumeration name it takes and the comment rendered above it.
DATA = {
    0x00: ('EAPOL_EAP', 'EAPOL-EAP, an EAP packet [:ieee:`802.1X-2020`]'),
    0x01: ('EAPOL_Start', 'EAPOL-Start [:ieee:`802.1X-2020`]'),
    0x02: ('EAPOL_Logoff', 'EAPOL-Logoff [:ieee:`802.1X-2020`]'),
    0x03: ('EAPOL_Key', 'EAPOL-Key [:ieee:`802.1X-2020`]'),
    0x04: ('EAPOL_Encapsulated_ASF_Alert', 'EAPOL-Encapsulated-ASF-Alert [:ieee:`802.1X-2020`]'),
    0x05: ('EAPOL_MKA', 'EAPOL-MKA, a MACsec Key Agreement PDU [:ieee:`802.1X-2020`]'),
    0x06: ('EAPOL_Announcement_Generic', 'EAPOL-Announcement (Generic) [:ieee:`802.1X-2020`]'),
    0x07: ('EAPOL_Announcement_Specific', 'EAPOL-Announcement (Specific) [:ieee:`802.1X-2020`]'),
    0x08: ('EAPOL_Announcement_Req', 'EAPOL-Announcement-Req [:ieee:`802.1X-2020`]'),
}  # type: dict[int, tuple[str, str]]


class PacketType(Vendor):
    """EAPOL Packet Types [:ieee:`802.1X-2020`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0x00 <= value <= 0xFF'

    #: Destination of a bare ``PacketType`` member; see
    #: :attr:`~pcapkit.vendor.default.Vendor.PROTO_DEST`.
    PROTO_DEST = (ModuleDescriptor('pcapkit.protocols.link.eapol.protocol', 'EAPOL'),)

    def request(self) -> dict[int, tuple[str, str]]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data (:data:`~pcapkit.vendor.eapol.packet_type.DATA`).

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

        The standard reserves every type its table does not assign.

        Args:
            data: Registry data.

        Returns:
            Enumeration fields and missing fields.

        """
        enum = []  # type: list[str]
        miss = [
            "return cls._unregistered_member(value, 'Reserved')",
        ]

        for code, (name, desc) in data.items():
            pval = f'0x{code:02X}'
            renm = self.rename(name, pval)

            enum.append(f'#: {self.wrap_comment(desc)}\n    {renm} = {pval}')
        return enum, miss


if __name__ == '__main__':
    PacketType()
