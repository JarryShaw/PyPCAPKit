# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""Values for RADIUS Attribute 64, Tunnel-Type
=================================================

.. module:: pcapkit.const.radius.tunnel_type

This module contains the constant enumeration for **Values for RADIUS Attribute 64, Tunnel-Type**,
which is automatically generated from :class:`pcapkit.vendor.radius.tunnel_type.TunnelType`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['TunnelType']


class TunnelType(EnumRegistry, IntEnum):
    """[TunnelType] Values for RADIUS Attribute 64, Tunnel-Type"""

    #: Point-to-Point Tunneling Protocol (PPTP) [:rfc:`2868`]
    Point_to_Point_Tunneling_Protocol = 1

    #: Layer Two Forwarding (L2F) [:rfc:`2868`]
    Layer_Two_Forwarding = 2

    #: Layer Two Tunneling Protocol (L2TP) [:rfc:`2868`]
    Layer_Two_Tunneling_Protocol = 3

    #: Ascend Tunnel Management Protocol (ATMP) [:rfc:`2868`]
    Ascend_Tunnel_Management_Protocol = 4

    #: Virtual Tunneling Protocol (VTP) [:rfc:`2868`]
    Virtual_Tunneling_Protocol = 5

    #: IP Authentication Header in the Tunnel-mode (AH) [:rfc:`2868`]
    IP_Authentication_Header_in_the_Tunnel_mode = 6

    #: IP-in-IP Encapsulation (IP-IP) [:rfc:`2868`]
    IP_in_IP_Encapsulation = 7

    #: Minimal IP-in-IP Encapsulation (MIN-IP-IP) [:rfc:`2868`]
    Minimal_IP_in_IP_Encapsulation = 8

    #: IP Encapsulating Security Payload in the Tunnel-mode (ESP) [:rfc:`2868`]
    IP_Encapsulating_Security_Payload_in_the_Tunnel_mode = 9

    #: Generic Route Encapsulation (GRE) [:rfc:`2868`]
    Generic_Route_Encapsulation = 10

    #: Bay Dial Virtual Services (DVS) [:rfc:`2868`]
    Bay_Dial_Virtual_Services = 11

    #: IP-in-IP Tunneling [:rfc:`2868`]
    IP_in_IP_Tunneling = 12

    #: Virtual LANs (VLAN) [:rfc:`3580`]
    Virtual_LANs = 13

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
    def _missing_(cls, value: int) -> TunnelType:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 0xFFFFFFFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
