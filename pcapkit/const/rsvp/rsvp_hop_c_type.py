# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""RSVP Class Types or C-Types - 3 RSVP_HOP
==============================================

.. module:: pcapkit.const.rsvp.rsvp_hop_c_type

This module contains the constant enumeration for **RSVP Class Types or C-Types - 3 RSVP_HOP**,
which is automatically generated from :class:`pcapkit.vendor.rsvp.rsvp_hop_c_type.RSVPHopCType`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['RSVPHopCType']


class RSVPHopCType(EnumRegistry, IntEnum):
    """[RSVPHopCType] RSVP Class Types or C-Types - 3 RSVP_HOP"""

    #: IPv4 [:rfc:`2205`]
    IPv4 = 1

    #: IPv6 [:rfc:`2205`]
    IPv6 = 2

    #: IPv4 IF_ID RSVP_HOP [:rfc:`3473`]
    IPv4_IF_ID_RSVP_HOP = 3

    #: IPv6 IF_ID RSVP_HOP [:rfc:`3473`]
    IPv6_IF_ID_RSVP_HOP = 4

    #: VPN-IPv4 [:rfc:`6016`]
    VPN_IPv4 = 5

    #: VPN-IPv6 [:rfc:`6016`]
    VPN_IPv6 = 6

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
    def _missing_(cls, value: int) -> RSVPHopCType:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
