# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""Operation Codes
=====================

.. module:: pcapkit.const.arp.operation

This module contains the constant enumeration for **Operation Codes**,
which is automatically generated from :class:`pcapkit.vendor.arp.operation.Operation`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['Operation']


class Operation(EnumRegistry, IntEnum):
    """[Operation] Operation Codes [:rfc:`826`][:rfc:`5494`]"""

    #: Reserved [:rfc:`5494`]
    Reserved_0 = 0

    #: REQUEST [:rfc:`826`][:rfc:`5227`]
    REQUEST = 1

    #: REPLY [:rfc:`826`][:rfc:`5227`]
    REPLY = 2

    #: request Reverse [:rfc:`903`]
    request_Reverse = 3

    #: reply Reverse [:rfc:`903`]
    reply_Reverse = 4

    #: DRARP-Request [:rfc:`1931`]
    DRARP_Request = 5

    #: DRARP-Reply [:rfc:`1931`]
    DRARP_Reply = 6

    #: DRARP-Error [:rfc:`1931`]
    DRARP_Error = 7

    #: InARP-Request [:rfc:`2390`]
    InARP_Request = 8

    #: InARP-Reply [:rfc:`2390`]
    InARP_Reply = 9

    #: ARP-NAK [:rfc:`1577`]
    ARP_NAK = 10

    #: MARS-Request [Grenville Armitage]
    MARS_Request = 11

    #: MARS-Multi [Grenville Armitage]
    MARS_Multi = 12

    #: MARS-MServ [Grenville Armitage]
    MARS_MServ = 13

    #: MARS-Join [Grenville Armitage]
    MARS_Join = 14

    #: MARS-Leave [Grenville Armitage]
    MARS_Leave = 15

    #: MARS-NAK [Grenville Armitage]
    MARS_NAK = 16

    #: MARS-Unserv [Grenville Armitage]
    MARS_Unserv = 17

    #: MARS-SJoin [Grenville Armitage]
    MARS_SJoin = 18

    #: MARS-SLeave [Grenville Armitage]
    MARS_SLeave = 19

    #: MARS-Grouplist-Request [Grenville Armitage]
    MARS_Grouplist_Request = 20

    #: MARS-Grouplist-Reply [Grenville Armitage]
    MARS_Grouplist_Reply = 21

    #: MARS-Redirect-Map [Grenville Armitage]
    MARS_Redirect_Map = 22

    #: MAPOS-UNARP [Mitsuru Maruyama][:rfc:`2176`]
    MAPOS_UNARP = 23

    #: OP_EXP1 [:rfc:`5494`]
    OP_EXP1 = 24

    #: OP_EXP2 [:rfc:`5494`]
    OP_EXP2 = 25

    #: Reserved [:rfc:`5494`]
    Reserved_65535 = 65535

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
        if not (isinstance(value, int) and 0 <= value <= 65535):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> Operation:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 65535):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 26 <= value <= 65534:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        return super()._missing_(value)
