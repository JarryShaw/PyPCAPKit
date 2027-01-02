# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""MQTT Reason Codes
=======================

.. module:: pcapkit.const.mqtt.reason_code

This module contains the constant enumeration for **MQTT Reason Codes**,
which is automatically generated from :class:`pcapkit.vendor.mqtt.reason_code.ReasonCode`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['ReasonCode']


class ReasonCode(EnumRegistry, IntEnum):
    """[ReasonCode] MQTT Reason Codes [MQTT 5.0]"""

    #: success (CONNACK, PUBACK, PUBREC, PUBREL, PUBCOMP, UNSUBACK, AUTH) [MQTT
    #: 5.0]
    Success = 0x00

    #: normal disconnection (DISCONNECT) [MQTT 5.0]
    Normal_disconnection = 0x00

    #: granted QoS 0 (SUBACK) [MQTT 5.0]
    Granted_QoS_0 = 0x00

    #: granted QoS 1 (SUBACK) [MQTT 5.0]
    Granted_QoS_1 = 0x01

    #: granted QoS 2 (SUBACK) [MQTT 5.0]
    Granted_QoS_2 = 0x02

    #: disconnect with Will Message (DISCONNECT) [MQTT 5.0]
    Disconnect_with_Will_Message = 0x04

    #: no matching subscribers (PUBACK, PUBREC) [MQTT 5.0]
    No_matching_subscribers = 0x10

    #: no subscription existed (UNSUBACK) [MQTT 5.0]
    No_subscription_existed = 0x11

    #: continue authentication (AUTH) [MQTT 5.0]
    Continue_authentication = 0x18

    #: re-authenticate (AUTH) [MQTT 5.0]
    Re_authenticate = 0x19

    #: unspecified error (CONNACK, PUBACK, PUBREC, SUBACK, UNSUBACK, DISCONNECT)
    #: [MQTT 5.0]
    Unspecified_error = 0x80

    #: malformed packet (CONNACK, DISCONNECT) [MQTT 5.0]
    Malformed_Packet = 0x81

    #: protocol error (CONNACK, DISCONNECT) [MQTT 5.0]
    Protocol_Error = 0x82

    #: implementation specific error (CONNACK, PUBACK, PUBREC, SUBACK, UNSUBACK,
    #: DISCONNECT) [MQTT 5.0]
    Implementation_specific_error = 0x83

    #: unsupported protocol version (CONNACK) [MQTT 5.0]
    Unsupported_Protocol_Version = 0x84

    #: client identifier not valid (CONNACK) [MQTT 5.0]
    Client_Identifier_not_valid = 0x85

    #: bad user name or password (CONNACK) [MQTT 5.0]
    Bad_User_Name_or_Password = 0x86

    #: not authorized (CONNACK, PUBACK, PUBREC, SUBACK, UNSUBACK, DISCONNECT) [MQTT
    #: 5.0]
    Not_authorized = 0x87

    #: server unavailable (CONNACK) [MQTT 5.0]
    Server_unavailable = 0x88

    #: server busy (CONNACK, DISCONNECT) [MQTT 5.0]
    Server_busy = 0x89

    #: banned (CONNACK) [MQTT 5.0]
    Banned = 0x8A

    #: server shutting down (DISCONNECT) [MQTT 5.0]
    Server_shutting_down = 0x8B

    #: bad authentication method (CONNACK, DISCONNECT) [MQTT 5.0]
    Bad_authentication_method = 0x8C

    #: Keep Alive timeout (DISCONNECT) [MQTT 5.0]
    Keep_Alive_timeout = 0x8D

    #: session taken over (DISCONNECT) [MQTT 5.0]
    Session_taken_over = 0x8E

    #: topic filter invalid (SUBACK, UNSUBACK, DISCONNECT) [MQTT 5.0]
    Topic_Filter_invalid = 0x8F

    #: topic name invalid (CONNACK, PUBACK, PUBREC, DISCONNECT) [MQTT 5.0]
    Topic_Name_invalid = 0x90

    #: packet identifier in use (PUBACK, PUBREC, SUBACK, UNSUBACK) [MQTT 5.0]
    Packet_Identifier_in_use = 0x91

    #: packet identifier not found (PUBREL, PUBCOMP) [MQTT 5.0]
    Packet_Identifier_not_found = 0x92

    #: Receive Maximum exceeded (DISCONNECT) [MQTT 5.0]
    Receive_Maximum_exceeded = 0x93

    #: Topic Alias invalid (DISCONNECT) [MQTT 5.0]
    Topic_Alias_invalid = 0x94

    #: packet too large (CONNACK, DISCONNECT) [MQTT 5.0]
    Packet_too_large = 0x95

    #: message rate too high (DISCONNECT) [MQTT 5.0]
    Message_rate_too_high = 0x96

    #: quota exceeded (CONNACK, PUBACK, PUBREC, SUBACK, DISCONNECT) [MQTT 5.0]
    Quota_exceeded = 0x97

    #: administrative action (DISCONNECT) [MQTT 5.0]
    Administrative_action = 0x98

    #: payload format invalid (CONNACK, PUBACK, PUBREC, DISCONNECT) [MQTT 5.0]
    Payload_format_invalid = 0x99

    #: retain not supported (CONNACK, DISCONNECT) [MQTT 5.0]
    Retain_not_supported = 0x9A

    #: QoS not supported (CONNACK, DISCONNECT) [MQTT 5.0]
    QoS_not_supported = 0x9B

    #: use another server (CONNACK, DISCONNECT) [MQTT 5.0]
    Use_another_server = 0x9C

    #: server moved (CONNACK, DISCONNECT) [MQTT 5.0]
    Server_moved = 0x9D

    #: shared subscriptions not supported (SUBACK, DISCONNECT) [MQTT 5.0]
    Shared_Subscriptions_not_supported = 0x9E

    #: connection rate exceeded (CONNACK, DISCONNECT) [MQTT 5.0]
    Connection_rate_exceeded = 0x9F

    #: maximum connect time (DISCONNECT) [MQTT 5.0]
    Maximum_connect_time = 0xA0

    #: subscription identifiers not supported (SUBACK, DISCONNECT) [MQTT 5.0]
    Subscription_Identifiers_not_supported = 0xA1

    #: wildcard subscriptions not supported (SUBACK, DISCONNECT) [MQTT 5.0]
    Wildcard_Subscriptions_not_supported = 0xA2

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
    def _missing_(cls, value: int) -> ReasonCode:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0x00 <= value <= 0xFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
