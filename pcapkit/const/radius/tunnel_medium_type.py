# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""Values for RADIUS Attribute 65, Tunnel-Medium-Type
========================================================

.. module:: pcapkit.const.radius.tunnel_medium_type

This module contains the constant enumeration for **Values for RADIUS Attribute 65, Tunnel-Medium-Type**,
which is automatically generated from :class:`pcapkit.vendor.radius.tunnel_medium_type.TunnelMediumType`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['TunnelMediumType']


class TunnelMediumType(EnumRegistry, IntEnum):
    """[TunnelMediumType] Values for RADIUS Attribute 65, Tunnel-Medium-Type"""

    #: IPv4 (IP version 4) [:rfc:`2868`]
    IPv4 = 1

    #: IPv6 (IP version 6) [:rfc:`2868`]
    IPv6 = 2

    #: NSAP [:rfc:`2868`]
    NSAP = 3

    #: HDLC (8-bit multidrop) [:rfc:`2868`]
    HDLC = 4

    #: BBN 1822 [:rfc:`2868`]
    BBN_1822 = 5

    #: 802 (includes all 802 media plus Ethernet "canonical format") [:rfc:`2868`]
    TunnelMediumType_802 = 6

    #: E.163 (POTS) [:rfc:`2868`]
    E_163 = 7

    #: E.164 (SMDS, Frame Relay, ATM) [:rfc:`2868`]
    E_164 = 8

    #: F.69 (Telex) [:rfc:`2868`]
    F_69 = 9

    #: X.121 (X.25, Frame Relay) [:rfc:`2868`]
    X_121 = 10

    #: IPX [:rfc:`2868`]
    IPX = 11

    #: Appletalk [:rfc:`2868`]
    Appletalk = 12

    #: Decnet IV [:rfc:`2868`]
    Decnet_IV = 13

    #: Banyan Vines [:rfc:`2868`]
    Banyan_Vines = 14

    #: E.164 with NSAP format subaddress [:rfc:`2868`]
    E_164_with_NSAP_format_subaddress = 15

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
    def _missing_(cls, value: int) -> TunnelMediumType:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 0xFFFFFFFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
