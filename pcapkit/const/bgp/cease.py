# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""BGP Cease NOTIFICATION Message Subcodes
=============================================

.. module:: pcapkit.const.bgp.cease

This module contains the constant enumeration for **BGP Cease NOTIFICATION Message Subcodes**,
which is automatically generated from :class:`pcapkit.vendor.bgp.cease.Cease`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['Cease']


class Cease(EnumRegistry, IntEnum):
    """[Cease] BGP Cease NOTIFICATION Message Subcodes"""

    #: Reserved
    Reserved_0 = 0

    #: Maximum Number of Prefixes Reached [:rfc:`4486`]
    Maximum_Number_of_Prefixes_Reached = 1

    #: Administrative Shutdown [:rfc:`4486`][:rfc:`9003`]
    Administrative_Shutdown = 2

    #: Peer De-configured [:rfc:`4486`]
    Peer_De_configured = 3

    #: Administrative Reset [:rfc:`4486`][:rfc:`9003`]
    Administrative_Reset = 4

    #: Connection Rejected [:rfc:`4486`]
    Connection_Rejected = 5

    #: Other Configuration Change [:rfc:`4486`]
    Other_Configuration_Change = 6

    #: Connection Collision Resolution [:rfc:`4486`]
    Connection_Collision_Resolution = 7

    #: Out of Resources [:rfc:`4486`]
    Out_of_Resources = 8

    #: Hard Reset [:rfc:`8538`]
    Hard_Reset = 9

    #: BFD Down [:rfc:`9384`]
    BFD_Down = 10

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
    def _missing_(cls, value: int) -> Cease:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 11 <= value <= 255:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        return super()._missing_(value)
