# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""Values for RADIUS Attribute 40, Acct-Status-Type
======================================================

.. module:: pcapkit.const.radius.acct_status_type

This module contains the constant enumeration for **Values for RADIUS Attribute 40, Acct-Status-Type**,
which is automatically generated from :class:`pcapkit.vendor.radius.acct_status_type.AcctStatusType`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['AcctStatusType']


class AcctStatusType(EnumRegistry, IntEnum):
    """[AcctStatusType] Values for RADIUS Attribute 40, Acct-Status-Type"""

    #: Start [:rfc:`2866`]
    Start = 1

    #: Stop [:rfc:`2866`]
    Stop = 2

    #: Interim-Update [:rfc:`2866`]
    Interim_Update = 3

    #: Reserved
    Reserved_4 = 4

    #: Reserved
    Reserved_5 = 5

    #: Reserved
    Reserved_6 = 6

    #: Accounting-On [:rfc:`2866`]
    Accounting_On = 7

    #: Accounting-Off [:rfc:`2866`]
    Accounting_Off = 8

    #: Tunnel-Start [:rfc:`2867`]
    Tunnel_Start = 9

    #: Tunnel-Stop [:rfc:`2867`]
    Tunnel_Stop = 10

    #: Tunnel-Reject [:rfc:`2867`]
    Tunnel_Reject = 11

    #: Tunnel-Link-Start [:rfc:`2867`]
    Tunnel_Link_Start = 12

    #: Tunnel-Link-Stop [:rfc:`2867`]
    Tunnel_Link_Stop = 13

    #: Tunnel-Link-Reject [:rfc:`2867`]
    Tunnel_Link_Reject = 14

    #: Failed [:rfc:`2866`]
    Failed = 15

    #: Unassigned
    Unassigned_16 = 16

    #: Reserved
    Reserved_17 = 17

    #: Subsystem-On [https://freeradius.org/rfc/acct status type
    #: subsystem.html][Alan DeKok]
    Subsystem_On = 18

    #: Subsystem-Off [https://freeradius.org/rfc/acct status type
    #: subsystem.html][Alan DeKok]
    Subsystem_Off = 19

    #: Reserved
    Reserved_217 = 217

    #: Reserved
    Reserved_218 = 218

    #: Reserved
    Reserved_219 = 219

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
        if not (isinstance(value, int) and 0 <= value <= 0xFFFFFFFF):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> AcctStatusType:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 0xFFFFFFFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 20 <= value <= 216:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        return cls._unregistered_member(value, 'Unassigned')
