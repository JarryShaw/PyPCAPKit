# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""ASAP Message Types
========================

.. module:: pcapkit.const.rserpool.asap_message_type

This module contains the constant enumeration for **ASAP Message Types**,
which is automatically generated from :class:`pcapkit.vendor.rserpool.asap_message_type.ASAPMessageType`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['ASAPMessageType']


class ASAPMessageType(EnumRegistry, IntEnum):
    """[ASAPMessageType] ASAP Message Types"""

    #: Reserved [:rfc:`5352`]
    Reserved_0x00 = 0x00

    #: ASAP_REGISTRATION [:rfc:`5352`]
    ASAP_REGISTRATION = 0x01

    #: ASAP_DEREGISTRATION [:rfc:`5352`]
    ASAP_DEREGISTRATION = 0x02

    #: ASAP_REGISTRATION_RESPONSE [:rfc:`5352`]
    ASAP_REGISTRATION_RESPONSE = 0x03

    #: ASAP_DEREGISTRATION_RESPONSE [:rfc:`5352`]
    ASAP_DEREGISTRATION_RESPONSE = 0x04

    #: ASAP_HANDLE_RESOLUTION [:rfc:`5352`]
    ASAP_HANDLE_RESOLUTION = 0x05

    #: ASAP_HANDLE_RESOLUTION_RESPONSE [:rfc:`5352`]
    ASAP_HANDLE_RESOLUTION_RESPONSE = 0x06

    #: ASAP_ENDPOINT_KEEP_ALIVE [:rfc:`5352`]
    ASAP_ENDPOINT_KEEP_ALIVE = 0x07

    #: ASAP_ENDPOINT_KEEP_ALIVE_ACK [:rfc:`5352`]
    ASAP_ENDPOINT_KEEP_ALIVE_ACK = 0x08

    #: ASAP_ENDPOINT_UNREACHABLE [:rfc:`5352`]
    ASAP_ENDPOINT_UNREACHABLE = 0x09

    #: ASAP_SERVER_ANNOUNCE [:rfc:`5352`]
    ASAP_SERVER_ANNOUNCE = 0x0A

    #: ASAP_COOKIE [:rfc:`5352`]
    ASAP_COOKIE = 0x0B

    #: ASAP_COOKIE_ECHO [:rfc:`5352`]
    ASAP_COOKIE_ECHO = 0x0C

    #: ASAP_BUSINESS_CARD [:rfc:`5352`]
    ASAP_BUSINESS_CARD = 0x0D

    #: ASAP_ERROR [:rfc:`5352`]
    ASAP_ERROR = 0x0E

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
        if not (isinstance(value, int) and 0x00 <= value <= 0xFF):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> ASAPMessageType:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0x00 <= value <= 0xFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 0x0F <= value <= 0xFF:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        return super()._missing_(value)
