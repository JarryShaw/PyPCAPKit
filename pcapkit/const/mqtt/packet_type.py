# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""MQTT Control Packet Types
===============================

.. module:: pcapkit.const.mqtt.packet_type

This module contains the constant enumeration for **MQTT Control Packet Types**,
which is automatically generated from :class:`pcapkit.vendor.mqtt.packet_type.PacketType`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['PacketType']


class PacketType(EnumRegistry, IntEnum):
    """[PacketType] MQTT Control Packet Types [MQTT 3.1.1; MQTT 5.0]"""

    #: forbidden [MQTT 3.1.1; MQTT 5.0]
    Reserved_0 = 0

    #: client request to connect to server [MQTT 3.1.1; MQTT 5.0]
    CONNECT = 1

    #: connect acknowledgment [MQTT 3.1.1; MQTT 5.0]
    CONNACK = 2

    #: publish message [MQTT 3.1.1; MQTT 5.0]
    PUBLISH = 3

    #: publish acknowledgment [MQTT 3.1.1; MQTT 5.0]
    PUBACK = 4

    #: publish received, assured delivery part 1 [MQTT 3.1.1; MQTT 5.0]
    PUBREC = 5

    #: publish release, assured delivery part 2 [MQTT 3.1.1; MQTT 5.0]
    PUBREL = 6

    #: publish complete, assured delivery part 3 [MQTT 3.1.1; MQTT 5.0]
    PUBCOMP = 7

    #: client subscribe request [MQTT 3.1.1; MQTT 5.0]
    SUBSCRIBE = 8

    #: subscribe acknowledgment [MQTT 3.1.1; MQTT 5.0]
    SUBACK = 9

    #: unsubscribe request [MQTT 3.1.1; MQTT 5.0]
    UNSUBSCRIBE = 10

    #: unsubscribe acknowledgment [MQTT 3.1.1; MQTT 5.0]
    UNSUBACK = 11

    #: PING request [MQTT 3.1.1; MQTT 5.0]
    PINGREQ = 12

    #: PING response [MQTT 3.1.1; MQTT 5.0]
    PINGRESP = 13

    #: disconnect notification [MQTT 3.1.1; MQTT 5.0]
    DISCONNECT = 14

    #: authentication exchange [MQTT 5.0]; reserved [MQTT 3.1.1]
    AUTH = 15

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
        if not (isinstance(value, int) and 0 <= value <= 15):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> PacketType:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 15):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return super()._missing_(value)
