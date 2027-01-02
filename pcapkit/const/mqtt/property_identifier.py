# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""MQTT Property Identifiers
===============================

.. module:: pcapkit.const.mqtt.property_identifier

This module contains the constant enumeration for **MQTT Property Identifiers**,
which is automatically generated from :class:`pcapkit.vendor.mqtt.property_identifier.PropertyIdentifier`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['PropertyIdentifier']


class PropertyIdentifier(EnumRegistry, IntEnum):
    """[PropertyIdentifier] MQTT Property Identifiers [MQTT 5.0]"""

    #: Payload Format Indicator, Byte (PUBLISH, Will Properties) [MQTT 5.0]
    Payload_Format_Indicator = 0x01

    #: Message Expiry Interval, Four Byte Integer (PUBLISH, Will Properties) [MQTT
    #: 5.0]
    Message_Expiry_Interval = 0x02

    #: Content Type, UTF-8 Encoded String (PUBLISH, Will Properties) [MQTT 5.0]
    Content_Type = 0x03

    #: Response Topic, UTF-8 Encoded String (PUBLISH, Will Properties) [MQTT 5.0]
    Response_Topic = 0x08

    #: Correlation Data, Binary Data (PUBLISH, Will Properties) [MQTT 5.0]
    Correlation_Data = 0x09

    #: Subscription Identifier, Variable Byte Integer (PUBLISH, SUBSCRIBE) [MQTT
    #: 5.0]
    Subscription_Identifier = 0x0B

    #: Session Expiry Interval, Four Byte Integer (CONNECT, CONNACK, DISCONNECT)
    #: [MQTT 5.0]
    Session_Expiry_Interval = 0x11

    #: Assigned Client Identifier, UTF-8 Encoded String (CONNACK) [MQTT 5.0]
    Assigned_Client_Identifier = 0x12

    #: Server Keep Alive, Two Byte Integer (CONNACK) [MQTT 5.0]
    Server_Keep_Alive = 0x13

    #: Authentication Method, UTF-8 Encoded String (CONNECT, CONNACK, AUTH) [MQTT
    #: 5.0]
    Authentication_Method = 0x15

    #: Authentication Data, Binary Data (CONNECT, CONNACK, AUTH) [MQTT 5.0]
    Authentication_Data = 0x16

    #: Request Problem Information, Byte (CONNECT) [MQTT 5.0]
    Request_Problem_Information = 0x17

    #: Will Delay Interval, Four Byte Integer (Will Properties) [MQTT 5.0]
    Will_Delay_Interval = 0x18

    #: Request Response Information, Byte (CONNECT) [MQTT 5.0]
    Request_Response_Information = 0x19

    #: Response Information, UTF-8 Encoded String (CONNACK) [MQTT 5.0]
    Response_Information = 0x1A

    #: Server Reference, UTF-8 Encoded String (CONNACK, DISCONNECT) [MQTT 5.0]
    Server_Reference = 0x1C

    #: Reason String, UTF-8 Encoded String (CONNACK, PUBACK, PUBREC, PUBREL,
    #: PUBCOMP, SUBACK, UNSUBACK, DISCONNECT, AUTH) [MQTT 5.0]
    Reason_String = 0x1F

    #: Receive Maximum, Two Byte Integer (CONNECT, CONNACK) [MQTT 5.0]
    Receive_Maximum = 0x21

    #: Topic Alias Maximum, Two Byte Integer (CONNECT, CONNACK) [MQTT 5.0]
    Topic_Alias_Maximum = 0x22

    #: Topic Alias, Two Byte Integer (PUBLISH) [MQTT 5.0]
    Topic_Alias = 0x23

    #: Maximum QoS, Byte (CONNACK) [MQTT 5.0]
    Maximum_QoS = 0x24

    #: Retain Available, Byte (CONNACK) [MQTT 5.0]
    Retain_Available = 0x25

    #: User Property, UTF-8 String Pair (CONNECT, CONNACK, PUBLISH, Will
    #: Properties, PUBACK, PUBREC, PUBREL, PUBCOMP, SUBSCRIBE, SUBACK, UNSUBSCRIBE,
    #: UNSUBACK, DISCONNECT, AUTH) [MQTT 5.0]
    User_Property = 0x26

    #: Maximum Packet Size, Four Byte Integer (CONNECT, CONNACK) [MQTT 5.0]
    Maximum_Packet_Size = 0x27

    #: Wildcard Subscription Available, Byte (CONNACK) [MQTT 5.0]
    Wildcard_Subscription_Available = 0x28

    #: Subscription Identifier Available, Byte (CONNACK) [MQTT 5.0]
    Subscription_Identifier_Available = 0x29

    #: Shared Subscription Available, Byte (CONNACK) [MQTT 5.0]
    Shared_Subscription_Available = 0x2A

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
        if not (isinstance(value, int) and 0 <= value <= 0x0FFFFFFF):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> PropertyIdentifier:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 0x0FFFFFFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
