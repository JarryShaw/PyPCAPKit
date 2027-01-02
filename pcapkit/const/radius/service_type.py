# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""Values for RADIUS Attribute 6, Service-Type
=================================================

.. module:: pcapkit.const.radius.service_type

This module contains the constant enumeration for **Values for RADIUS Attribute 6, Service-Type**,
which is automatically generated from :class:`pcapkit.vendor.radius.service_type.ServiceType`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['ServiceType']


class ServiceType(EnumRegistry, IntEnum):
    """[ServiceType] Values for RADIUS Attribute 6, Service-Type"""

    #: Login
    Login = 1

    #: Framed
    Framed = 2

    #: Callback Login
    Callback_Login = 3

    #: Callback Framed
    Callback_Framed = 4

    #: Outbound
    Outbound = 5

    #: Administrative
    Administrative = 6

    #: NAS Prompt
    NAS_Prompt = 7

    #: Authenticate Only
    Authenticate_Only = 8

    #: Callback NAS Prompt
    Callback_NAS_Prompt = 9

    #: Call Check
    Call_Check = 10

    #: Callback Administrative
    Callback_Administrative = 11

    #: Voice [Murtaza Chiba]
    Voice = 12

    #: Fax [Murtaza Chiba]
    Fax = 13

    #: Modem Relay [Murtaza Chiba]
    Modem_Relay = 14

    #: IAPP-Register ["IEEE Trial-Use Recommended Practice for Multi-Vendor Access
    #: Point Interoperability via an Inter-Access Point Protocol Across
    #: Distribution Systems Supporting IEEE 802.11 Operation", IEEE 802.11F, June
    #: 2003.][Stuart Kerry]
    IAPP_Register = 15

    #: IAPP-AP-Check ["IEEE Trial-Use Recommended Practice for Multi-Vendor Access
    #: Point Interoperability via an Inter-Access Point Protocol Across
    #: Distribution Systems Supporting IEEE 802.11 Operation", IEEE 802.11F, June
    #: 2003.][Stuart Kerry]
    IAPP_AP_Check = 16

    #: Authorize Only [:rfc:`3576`]
    Authorize_Only = 17

    #: Framed-Management [:rfc:`5607`]
    Framed_Management = 18

    #: Additional-Authorization [:rfc:`7499`]
    Additional_Authorization = 19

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
    def _missing_(cls, value: int) -> ServiceType:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 0xFFFFFFFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
