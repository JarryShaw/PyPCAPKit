# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""EAPOL Packet Types
========================

.. module:: pcapkit.const.eapol.packet_type

This module contains the constant enumeration for **EAPOL Packet Types**,
which is automatically generated from :class:`pcapkit.vendor.eapol.packet_type.PacketType`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['PacketType']


class PacketType(EnumRegistry, IntEnum):
    """[PacketType] EAPOL Packet Types [:ieee:`802.1X-2020`]"""

    #: Protocol class(es) owning the ``__proto__`` dispatch registry keyed by
    #: this enumeration, read by
    #: :func:`~pcapkit.foundation.registry.protocols.protocol.register_protocol_code`
    #: to resolve a bare member of it into its destination(s). The classes are
    #: named as lazy :class:`~pcapkit.corekit.module.ModuleDescriptor`
    #: references rather than imported, because :mod:`pcapkit.const` sits below
    #: :mod:`pcapkit.protocols` and importing one from here would be circular.
    __proto_dest__ = (
        ModuleDescriptor('pcapkit.protocols.link.eapol.protocol', 'EAPOL'),
    )

    #: EAPOL-EAP, an EAP packet [:ieee:`802.1X-2020`]
    EAPOL_EAP = 0x00

    #: EAPOL-Start [:ieee:`802.1X-2020`]
    EAPOL_Start = 0x01

    #: EAPOL-Logoff [:ieee:`802.1X-2020`]
    EAPOL_Logoff = 0x02

    #: EAPOL-Key [:ieee:`802.1X-2020`]
    EAPOL_Key = 0x03

    #: EAPOL-Encapsulated-ASF-Alert [:ieee:`802.1X-2020`]
    EAPOL_Encapsulated_ASF_Alert = 0x04

    #: EAPOL-MKA, a MACsec Key Agreement PDU [:ieee:`802.1X-2020`]
    EAPOL_MKA = 0x05

    #: EAPOL-Announcement (Generic) [:ieee:`802.1X-2020`]
    EAPOL_Announcement_Generic = 0x06

    #: EAPOL-Announcement (Specific) [:ieee:`802.1X-2020`]
    EAPOL_Announcement_Specific = 0x07

    #: EAPOL-Announcement-Req [:ieee:`802.1X-2020`]
    EAPOL_Announcement_Req = 0x08

    @classmethod
    def _validate_value(cls, value: Any) -> None:
        """Reject ``value`` unless it passes the range check :meth:`_missing_` makes.

        Overrides :meth:`~pcapkit.corekit.enum.EnumLookup._validate_value`
        with that check and the message it raises, so
        :meth:`~pcapkit.corekit.enum.EnumRegistry.register` and
        :meth:`~pcapkit.corekit.enum.EnumLookup.get` refuse a value failing it
        in the same words (:issue:`1816`). Where :meth:`_missing_` leaves an
        in-range value unresolved, ``register`` may still mint one ``get``
        cannot find.

        Args:
            value: Value about to be looked up or minted.

        Raises:
            EnumValueError: If ``value`` fails that check. A
                :exc:`ValueError`, so an ``except ValueError`` caller is
                unaffected.

        """
        if not (isinstance(value, int) and 0x00 <= value <= 0xFF):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> PacketType:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0x00 <= value <= 0xFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Reserved')
