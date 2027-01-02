# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""ForCES Message Types
==========================

.. module:: pcapkit.const.forces.message_type

This module contains the constant enumeration for **ForCES Message Types**,
which is automatically generated from :class:`pcapkit.vendor.forces.message_type.MessageType`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['MessageType']


class MessageType(EnumRegistry, IntEnum):
    """[MessageType] ForCES Message Types"""

    #: Reserved [:rfc:`5810`]
    Reserved_0x00 = 0x00

    #: AssociationSetup [:rfc:`5810`]
    AssociationSetup = 0x01

    #: AssociationTeardown [:rfc:`5810`]
    AssociationTeardown = 0x02

    #: Config [:rfc:`5810`]
    Config = 0x03

    #: Query [:rfc:`5810`]
    Query = 0x04

    #: EventNotification [:rfc:`5810`]
    EventNotification = 0x05

    #: PacketRedirect [:rfc:`5810`]
    PacketRedirect = 0x06

    #: Heartbeat [:rfc:`5810`]
    Heartbeat = 0x0F

    #: AssociationSetupResponse [:rfc:`5810`]
    AssociationSetupResponse = 0x11

    #: Reserved [:rfc:`5810`]
    Reserved_0x12 = 0x12

    #: ConfigResponse [:rfc:`5810`]
    ConfigResponse = 0x13

    #: QueryResponse [:rfc:`5810`]
    QueryResponse = 0x14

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
    def _missing_(cls, value: int) -> MessageType:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0x00 <= value <= 0xFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 0x07 <= value <= 0x0E:
            #: Reserved [:rfc:`5810`]
            return cls._unregistered_member(value, 'Reserved')
        if 0x15 <= value <= 0x7F:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 0x80 <= value <= 0xFF:
            #: Reserved for Private Use [:rfc:`5810`]
            return cls._unregistered_member(value, 'Reserved_for_Private_Use')
        return cls._unregistered_member(value, 'Unassigned')
