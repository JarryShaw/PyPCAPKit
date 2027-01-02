# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""NetBIOS Frames Control Protocol (NBFCP) Configuration Options
===================================================================

.. module:: pcapkit.const.ppp.nbfcp_option

This module contains the constant enumeration for **NetBIOS Frames Control Protocol (NBFCP) Configuration Options**,
which is automatically generated from :class:`pcapkit.vendor.ppp.nbfcp_option.NBFCPOption`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['NBFCPOption']


class NBFCPOption(EnumRegistry, IntEnum):
    """[NBFCPOption] NetBIOS Frames Control Protocol (NBFCP) Configuration Options"""

    #: Vendor-Specific [:rfc:`2153#section-2.1`]
    Vendor_Specific = 0

    #: Name-Projection [:rfc:`2097`]
    Name_Projection = 1

    #: Peer-Information [:rfc:`2097`]
    Peer_Information = 2

    #: Multicast-Filtering [:rfc:`2097`]
    Multicast_Filtering = 3

    #: IEEE-MAC-Address-Required [:rfc:`2097`]
    IEEE_MAC_Address_Required = 4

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
    def _missing_(cls, value: int) -> NBFCPOption:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 5 <= value <= 255:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        return super()._missing_(value)
