# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""ENRP Message Types
========================

.. module:: pcapkit.const.rserpool.enrp_message_type

This module contains the constant enumeration for **ENRP Message Types**,
which is automatically generated from :class:`pcapkit.vendor.rserpool.enrp_message_type.ENRPMessageType`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['ENRPMessageType']


class ENRPMessageType(EnumRegistry, IntEnum):
    """[ENRPMessageType] ENRP Message Types"""

    #: Reserved [:rfc:`5353`]
    Reserved_0x00 = 0x00

    #: ENRP_PRESENCE [:rfc:`5353`]
    ENRP_PRESENCE = 0x01

    #: ENRP_HANDLE_TABLE_REQUEST [:rfc:`5353`]
    ENRP_HANDLE_TABLE_REQUEST = 0x02

    #: ENRP_HANDLE_TABLE_RESPONSE [:rfc:`5353`]
    ENRP_HANDLE_TABLE_RESPONSE = 0x03

    #: ENRP_HANDLE_UPDATE [:rfc:`5353`]
    ENRP_HANDLE_UPDATE = 0x04

    #: ENRP_LIST_REQUEST [:rfc:`5353`]
    ENRP_LIST_REQUEST = 0x05

    #: ENRP_LIST_RESPONSE [:rfc:`5353`]
    ENRP_LIST_RESPONSE = 0x06

    #: ENRP_INIT_TAKEOVER [:rfc:`5353`]
    ENRP_INIT_TAKEOVER = 0x07

    #: ENRP_INIT_TAKEOVER_ACK [:rfc:`5353`]
    ENRP_INIT_TAKEOVER_ACK = 0x08

    #: ENRP_TAKEOVER_SERVER [:rfc:`5353`]
    ENRP_TAKEOVER_SERVER = 0x09

    #: ENRP_ERROR [:rfc:`5353`]
    ENRP_ERROR = 0x0A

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
    def _missing_(cls, value: int) -> ENRPMessageType:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0x00 <= value <= 0xFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 0x0B <= value <= 0xFF:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        return super()._missing_(value)
