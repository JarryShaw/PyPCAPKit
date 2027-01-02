# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""RADIUS Extended Attribute Types
=====================================

.. module:: pcapkit.const.radius.extended_attribute

This module contains the constant enumeration for **RADIUS Extended Attribute Types**,
which is automatically generated from :class:`pcapkit.vendor.radius.extended_attribute.ExtendedAttribute`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['ExtendedAttribute']


class ExtendedAttribute(EnumRegistry, IntEnum):
    """[ExtendedAttribute] RADIUS Extended Attribute Types"""

    #: Frag-Status (241.1, integer) [:rfc:`7499`]
    Frag_Status = 0xF101

    #: Proxy-State-Length (241.2, integer) [:rfc:`7499`]
    Proxy_State_Length = 0xF102

    #: Response-Length (241.3, integer) [:rfc:`7930`]
    Response_Length = 0xF103

    #: Original-Packet-Code (241.4, integer) [:rfc:`7930`]
    Original_Packet_Code = 0xF104

    #: IP-Port-Limit-Info (241.5, tlv) [:rfc:`8045#section-3.1.1`]
    IP_Port_Limit_Info = 0xF105

    #: IP-Port-Range (241.6, tlv) [:rfc:`8045#section-3.1.2`]
    IP_Port_Range = 0xF106

    #: IP-Port-Forwarding-Map (241.7, tlv) [:rfc:`8045#section-3.1.3`]
    IP_Port_Forwarding_Map = 0xF107

    #: Operator-NAS-Identifier (241.8, string) [:rfc:`8559`]
    Operator_NAS_Identifier = 0xF108

    #: Softwire46-Configuration (241.9, tlv) [:rfc:`8658#section-3.1`]
    Softwire46_Configuration = 0xF109

    #: Softwire46-Priority (241.10, tlv) [:rfc:`8658#section-3.2`]
    Softwire46_Priority = 0xF10A

    #: Softwire46-Multicast (241.11, tlv) [:rfc:`8658#section-3.3`]
    Softwire46_Multicast = 0xF10B

    #: User-Access-Group-ID (241.12, string) [:rfc:`10065`]
    User_Access_Group_ID = 0xF10C

    #: Extended-Vendor-Specific-1 (241.26, evs) [:rfc:`6929`]
    Extended_Vendor_Specific_1 = 0xF11A

    #: Extended-Vendor-Specific-2 (242.26, evs) [:rfc:`6929`]
    Extended_Vendor_Specific_2 = 0xF21A

    #: Extended-Vendor-Specific-3 (243.26, evs) [:rfc:`6929`]
    Extended_Vendor_Specific_3 = 0xF31A

    #: Extended-Vendor-Specific-4 (244.26, evs) [:rfc:`6929`]
    Extended_Vendor_Specific_4 = 0xF41A

    #: SAML-Assertion (245.1, text) [:rfc:`7833`]
    SAML_Assertion = 0xF501

    #: SAML-Protocol (245.2, text) [:rfc:`7833`]
    SAML_Protocol = 0xF502

    #: DHCPv6-Options (245.3, string) [:rfc:`9445`]
    DHCPv6_Options = 0xF503

    #: DHCPv4-Options (245.4, string) [:rfc:`9445`]
    DHCPv4_Options = 0xF504

    #: Extended-Vendor-Specific-5 (245.26, evs) [:rfc:`6929`]
    Extended_Vendor_Specific_5 = 0xF51A

    #: Extended-Vendor-Specific-6 (246.26, evs) [:rfc:`6929`]
    Extended_Vendor_Specific_6 = 0xF61A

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
        if not (isinstance(value, int) and 0xF100 <= value <= 0xF6FF):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> ExtendedAttribute:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0xF100 <= value <= 0xF6FF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 0xF10D <= value <= 0xF119:
            #: Unassigned (241.{13-25})
            return cls._unregistered_member(value, 'Unassigned')
        if 0xF11B <= value <= 0xF1F0:
            #: Unassigned (241.{27-240})
            return cls._unregistered_member(value, 'Unassigned')
        if 0xF1F1 <= value <= 0xF1FF:
            #: Reserved (241.{241-255}) [:rfc:`6929`]
            return cls._unregistered_member(value, 'Reserved')
        if 0xF201 <= value <= 0xF219:
            #: Unassigned (242.{1-25})
            return cls._unregistered_member(value, 'Unassigned')
        if 0xF21B <= value <= 0xF2F0:
            #: Unassigned (242.{27-240})
            return cls._unregistered_member(value, 'Unassigned')
        if 0xF2F1 <= value <= 0xF2FF:
            #: Reserved (242.{241-255}) [:rfc:`6929`]
            return cls._unregistered_member(value, 'Reserved')
        if 0xF301 <= value <= 0xF319:
            #: Unassigned (243.{1-25})
            return cls._unregistered_member(value, 'Unassigned')
        if 0xF31B <= value <= 0xF3F0:
            #: Unassigned (243.{27-240})
            return cls._unregistered_member(value, 'Unassigned')
        if 0xF3F1 <= value <= 0xF3FF:
            #: Reserved (243.{241-255}) [:rfc:`6929`]
            return cls._unregistered_member(value, 'Reserved')
        if 0xF401 <= value <= 0xF419:
            #: Unassigned (244.{1-25})
            return cls._unregistered_member(value, 'Unassigned')
        if 0xF41B <= value <= 0xF4F0:
            #: Unassigned (244.{27-240})
            return cls._unregistered_member(value, 'Unassigned')
        if 0xF4F1 <= value <= 0xF4FF:
            #: Reserved (244.{241-255}) [:rfc:`6929`]
            return cls._unregistered_member(value, 'Reserved')
        if 0xF505 <= value <= 0xF519:
            #: Unassigned (245.{5-25})
            return cls._unregistered_member(value, 'Unassigned')
        if 0xF51B <= value <= 0xF5F0:
            #: Unassigned (245.{27-240})
            return cls._unregistered_member(value, 'Unassigned')
        if 0xF5F1 <= value <= 0xF5FF:
            #: Reserved (245.{241-255}) [:rfc:`6929`]
            return cls._unregistered_member(value, 'Reserved')
        if 0xF601 <= value <= 0xF619:
            #: Unassigned (246.{1-25})
            return cls._unregistered_member(value, 'Unassigned')
        if 0xF61B <= value <= 0xF6F0:
            #: Unassigned (246.{27-240})
            return cls._unregistered_member(value, 'Unassigned')
        if 0xF6F1 <= value <= 0xF6FF:
            #: Reserved (246.{241-255}) [:rfc:`6929`]
            return cls._unregistered_member(value, 'Reserved')
        return cls._unregistered_member(value, 'Unassigned')
