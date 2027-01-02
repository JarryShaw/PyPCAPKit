# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""PPP SDCP Configuration Options
====================================

.. module:: pcapkit.const.ppp.sdcp_option

This module contains the constant enumeration for **PPP SDCP Configuration Options**,
which is automatically generated from :class:`pcapkit.vendor.ppp.sdcp_option.SDCPOption`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['SDCPOption']


class SDCPOption(EnumRegistry, IntEnum):
    """[SDCPOption] PPP SDCP Configuration Options"""

    #: Vendor-Specific [:rfc:`2153#section-2.1`]
    Vendor_Specific = 0

    #: Packet-Format [:rfc:`1963`]
    Packet_Format = 1

    #: Header-Type [:rfc:`1963`]
    Header_Type = 2

    #: Length-Field-Present [:rfc:`1963`]
    Length_Field_Present = 3

    #: Multi-Port [:rfc:`1963`]
    Multi_Port = 4

    #: Transport-Mode [:rfc:`1963`]
    Transport_Mode = 5

    #: Maximum-Frame-Size [:rfc:`1963`]
    Maximum_Frame_Size = 6

    #: Allow-Odd-Frames [:rfc:`1963`]
    Allow_Odd_Frames = 7

    #: FCS-Type [:rfc:`1963`]
    FCS_Type = 8

    #: Flow-Expiration-Time [:rfc:`1963`]
    Flow_Expiration_Time = 9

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
    def _missing_(cls, value: int) -> SDCPOption:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
