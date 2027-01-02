# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""RSVP Class Types or C-Types - 11 SENDER_TEMPLATE
======================================================

.. module:: pcapkit.const.rsvp.sender_template_c_type

This module contains the constant enumeration for **RSVP Class Types or C-Types - 11 SENDER_TEMPLATE**,
which is automatically generated from :class:`pcapkit.vendor.rsvp.sender_template_c_type.SenderTemplateCType`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['SenderTemplateCType']


class SenderTemplateCType(EnumRegistry, IntEnum):
    """[SenderTemplateCType] RSVP Class Types or C-Types - 11 SENDER_TEMPLATE"""

    #: IPv4 [:rfc:`2205`]
    IPv4 = 1

    #: IPv6 [:rfc:`2205`]
    IPv6 = 2

    #: IPv6 Flow Label [:rfc:`2205`]
    IPv6_Flow_Label = 3

    #: IPv4/GPI [:rfc:`2207`]
    IPv4_GPI = 4

    #: IPv6/GPI [:rfc:`2207`]
    IPv6_GPI = 5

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

    #: P2MP_LSP_TUNNEL_IPv4 [:rfc:`4875`]
    P2MP_LSP_TUNNEL_IPv4 = 12

    #: P2MP_LSP_TUNNEL_IPv6 [:rfc:`4875`]
    P2MP_LSP_TUNNEL_IPv6 = 13

    #: VPN-IPv4 [:rfc:`6016`]
    VPN_IPv4 = 14

    #: VPN-IPv6 [:rfc:`6016`]
    VPN_IPv6 = 15

    #: AGGREGATE-VPN-IPv4 [:rfc:`6016`]
    AGGREGATE_VPN_IPv4 = 16

    #: AGGREGATE-VPN-IPv6 [:rfc:`6016`]
    AGGREGATE_VPN_IPv6 = 17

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
    def _missing_(cls, value: int) -> SenderTemplateCType:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
