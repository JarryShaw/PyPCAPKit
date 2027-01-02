# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""PPP Bridging Configuration Option Types
=============================================

.. module:: pcapkit.const.ppp.bcp_option

This module contains the constant enumeration for **PPP Bridging Configuration Option Types**,
which is automatically generated from :class:`pcapkit.vendor.ppp.bcp_option.BCPOption`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['BCPOption']


class BCPOption(EnumRegistry, IntEnum):
    """[BCPOption] PPP Bridging Configuration Option Types"""

    #: Vendor-Specific [:rfc:`2153#section-2.1`]
    Vendor_Specific = 0

    #: Bridge-Identification [:rfc:`3518`]
    Bridge_Identification = 1

    #: Line-Identification [:rfc:`3518`]
    Line_Identification = 2

    #: MAC-Support [:rfc:`3518`]
    MAC_Support = 3

    #: Tinygram-Compression [:rfc:`3518`]
    Tinygram_Compression = 4

    #: LAN-Identification (obsoleted) [:rfc:`3518`]
    LAN_Identification = 5

    #: MAC-Address [:rfc:`3518`]
    MAC_Address = 6

    #: Spanning-Tree-Protocol (old formatted) [:rfc:`3518`]
    Spanning_Tree_Protocol = 7

    #: IEEE-802-Tagged-Frame [:rfc:`3518`]
    IEEE_802_Tagged_Frame = 8

    #: Management-Inline [:rfc:`3518`]
    Management_Inline = 9

    #: Bridge-Control-Packet-Indicator [:rfc:`3518`]
    Bridge_Control_Packet_Indicator = 10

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
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> BCPOption:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
