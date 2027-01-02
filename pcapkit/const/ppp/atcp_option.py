# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""PPP ATCP Configuration Option Types
=========================================

.. module:: pcapkit.const.ppp.atcp_option

This module contains the constant enumeration for **PPP ATCP Configuration Option Types**,
which is automatically generated from :class:`pcapkit.vendor.ppp.atcp_option.ATCPOption`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['ATCPOption']


class ATCPOption(EnumRegistry, IntEnum):
    """[ATCPOption] PPP ATCP Configuration Option Types"""

    #: Vendor-Specific [:rfc:`2153#section-2.1`]
    Vendor_Specific = 0

    #: AppleTalk-Address [:rfc:`1378`]
    AppleTalk_Address = 1

    #: Routing-Protocol [:rfc:`1378`]
    Routing_Protocol = 2

    #: Suppress-Broadcasts [:rfc:`1378`]
    Suppress_Broadcasts = 3

    #: AT-Compression-Protocol [:rfc:`1378`]
    AT_Compression_Protocol = 4

    #: Reserved [:rfc:`1378`]
    Reserved_5 = 5

    #: Server-information [:rfc:`1378`]
    Server_information = 6

    #: Zone-information [:rfc:`1378`]
    Zone_information = 7

    #: Default-Router-Address [:rfc:`1378`]
    Default_Router_Address = 8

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
    def _missing_(cls, value: int) -> ATCPOption:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
