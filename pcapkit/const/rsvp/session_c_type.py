# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""RSVP Class Types or C-Types - 1 SESSION
=============================================

.. module:: pcapkit.const.rsvp.session_c_type

This module contains the constant enumeration for **RSVP Class Types or C-Types - 1 SESSION**,
which is automatically generated from :class:`pcapkit.vendor.rsvp.session_c_type.SessionCType`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['SessionCType']


class SessionCType(EnumRegistry, IntEnum):
    """[SessionCType] RSVP Class Types or C-Types - 1 SESSION"""

    #: IPv4 [:rfc:`2205`]
    IPv4 = 1

    #: IPv6 [:rfc:`2205`]
    IPv6 = 2

    #: IPv4/GPI [:rfc:`2207`]
    IPv4_GPI = 3

    #: IPv6/GPI [:rfc:`2207`]
    IPv6_GPI = 4

    #: unassigned [Internet Assigned Nu]
    unassigned_5 = 5

    #: tagged_tunnel_IPv4 [Fred Baker]
    tagged_tunnel_IPv4 = 6

    #: LSP Tunnel IPv4 [:rfc:`3209`]
    LSP_Tunnel_IPv4 = 7

    #: LSP Tunnel IPv6 [:rfc:`3209`]
    LSP_Tunnel_IPv6 = 8

    #: RSVP-Aggregate-IP4 [:rfc:`3175`]
    RSVP_Aggregate_IP4 = 9

    #: RSVP-Aggregate-IP6 [:rfc:`3175`]
    RSVP_Aggregate_IP6 = 10

    #: UNI_IPv4_Session object [:rfc:`3476`]
    UNI_IPv4_Session_object = 11

    #: UNI_IPv6 SESSION object (ASON) [:rfc:`3474`]
    UNI_IPv6_SESSION_object = 12

    #: P2MP_LSP_TUNNEL_IPv4 [:rfc:`4875`]
    P2MP_LSP_TUNNEL_IPv4 = 13

    #: P2MP_LSP_TUNNEL_IPv6 [:rfc:`4875`]
    P2MP_LSP_TUNNEL_IPv6 = 14

    #: ENNI_IPv4 SESSION object (ASON) [:rfc:`3474`]
    ENNI_IPv4_SESSION_object = 15

    #: ENNI_IPv6 SESSION object (ASON) [:rfc:`3474`]
    ENNI_IPv6_SESSION_object = 16

    #: GENERIC-AGGREGATE-IP4 [:rfc:`4860`]
    GENERIC_AGGREGATE_IP4 = 17

    #: GENERIC-AGGREGATE-IP6 [:rfc:`4860`]
    GENERIC_AGGREGATE_IP6 = 18

    #: VPN-IPv4 [:rfc:`6016`]
    VPN_IPv4 = 19

    #: VPN-IPv6 [:rfc:`6016`]
    VPN_IPv6 = 20

    #: AGGREGATE-VPN-IPv4 [:rfc:`6016`]
    AGGREGATE_VPN_IPv4 = 21

    #: AGGREGATE-VPN-IPv6 [:rfc:`6016`]
    AGGREGATE_VPN_IPv6 = 22

    #: GENERIC-AGGREGATE-VPN-IPv4 [:rfc:`6016`]
    GENERIC_AGGREGATE_VPN_IPv4 = 23

    #: GENERIC-AGGREGATE-VPN-IPv6 [:rfc:`6016`]
    GENERIC_AGGREGATE_VPN_IPv6 = 24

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
    def _missing_(cls, value: int) -> SessionCType:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
