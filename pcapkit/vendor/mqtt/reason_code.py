# -*- coding: utf-8 -*-
"""MQTT Reason Codes
=======================

.. module:: pcapkit.vendor.mqtt.reason_code

This module contains the vendor crawler for **MQTT Reason Codes**,
which is automatically generating :class:`pcapkit.const.mqtt.reason_code.ReasonCode`.

The crawler reads :data:`DATA` rather than a URL: the codes are fixed by Table 2-6
of `MQTT Version 5.0`_, an OASIS standard that requests no IANA registry for
them. The table names code ``0x00`` once for each packet that carries it, so it
takes each name, the first being its canonical one.

.. _MQTT Version 5.0: https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['ReasonCode']

#: Reason Codes of Table 2-6 of MQTT 5.0, in its order.
#:
#: Each row is a code, the enumeration name it takes, and the comment rendered
#: above it, which names the packets that carry it.
DATA = (
    (0x00, 'Success', 'success (CONNACK, PUBACK, PUBREC, PUBREL, PUBCOMP, UNSUBACK, AUTH) [MQTT 5.0]'),
    (0x00, 'Normal disconnection', 'normal disconnection (DISCONNECT) [MQTT 5.0]'),
    (0x00, 'Granted QoS 0', 'granted QoS 0 (SUBACK) [MQTT 5.0]'),
    (0x01, 'Granted QoS 1', 'granted QoS 1 (SUBACK) [MQTT 5.0]'),
    (0x02, 'Granted QoS 2', 'granted QoS 2 (SUBACK) [MQTT 5.0]'),
    (0x04, 'Disconnect with Will Message', 'disconnect with Will Message (DISCONNECT) [MQTT 5.0]'),
    (0x10, 'No matching subscribers', 'no matching subscribers (PUBACK, PUBREC) [MQTT 5.0]'),
    (0x11, 'No subscription existed', 'no subscription existed (UNSUBACK) [MQTT 5.0]'),
    (0x18, 'Continue authentication', 'continue authentication (AUTH) [MQTT 5.0]'),
    (0x19, 'Re-authenticate', 're-authenticate (AUTH) [MQTT 5.0]'),
    (0x80, 'Unspecified error',
     'unspecified error (CONNACK, PUBACK, PUBREC, SUBACK, UNSUBACK, DISCONNECT) [MQTT 5.0]'),
    (0x81, 'Malformed Packet', 'malformed packet (CONNACK, DISCONNECT) [MQTT 5.0]'),
    (0x82, 'Protocol Error', 'protocol error (CONNACK, DISCONNECT) [MQTT 5.0]'),
    (0x83, 'Implementation specific error',
     'implementation specific error (CONNACK, PUBACK, PUBREC, SUBACK, UNSUBACK, DISCONNECT) [MQTT 5.0]'),
    (0x84, 'Unsupported Protocol Version', 'unsupported protocol version (CONNACK) [MQTT 5.0]'),
    (0x85, 'Client Identifier not valid', 'client identifier not valid (CONNACK) [MQTT 5.0]'),
    (0x86, 'Bad User Name or Password', 'bad user name or password (CONNACK) [MQTT 5.0]'),
    (0x87, 'Not authorized', 'not authorized (CONNACK, PUBACK, PUBREC, SUBACK, UNSUBACK, DISCONNECT) [MQTT 5.0]'),
    (0x88, 'Server unavailable', 'server unavailable (CONNACK) [MQTT 5.0]'),
    (0x89, 'Server busy', 'server busy (CONNACK, DISCONNECT) [MQTT 5.0]'),
    (0x8A, 'Banned', 'banned (CONNACK) [MQTT 5.0]'),
    (0x8B, 'Server shutting down', 'server shutting down (DISCONNECT) [MQTT 5.0]'),
    (0x8C, 'Bad authentication method', 'bad authentication method (CONNACK, DISCONNECT) [MQTT 5.0]'),
    (0x8D, 'Keep Alive timeout', 'Keep Alive timeout (DISCONNECT) [MQTT 5.0]'),
    (0x8E, 'Session taken over', 'session taken over (DISCONNECT) [MQTT 5.0]'),
    (0x8F, 'Topic Filter invalid', 'topic filter invalid (SUBACK, UNSUBACK, DISCONNECT) [MQTT 5.0]'),
    (0x90, 'Topic Name invalid', 'topic name invalid (CONNACK, PUBACK, PUBREC, DISCONNECT) [MQTT 5.0]'),
    (0x91, 'Packet Identifier in use', 'packet identifier in use (PUBACK, PUBREC, SUBACK, UNSUBACK) [MQTT 5.0]'),
    (0x92, 'Packet Identifier not found', 'packet identifier not found (PUBREL, PUBCOMP) [MQTT 5.0]'),
    (0x93, 'Receive Maximum exceeded', 'Receive Maximum exceeded (DISCONNECT) [MQTT 5.0]'),
    (0x94, 'Topic Alias invalid', 'Topic Alias invalid (DISCONNECT) [MQTT 5.0]'),
    (0x95, 'Packet too large', 'packet too large (CONNACK, DISCONNECT) [MQTT 5.0]'),
    (0x96, 'Message rate too high', 'message rate too high (DISCONNECT) [MQTT 5.0]'),
    (0x97, 'Quota exceeded', 'quota exceeded (CONNACK, PUBACK, PUBREC, SUBACK, DISCONNECT) [MQTT 5.0]'),
    (0x98, 'Administrative action', 'administrative action (DISCONNECT) [MQTT 5.0]'),
    (0x99, 'Payload format invalid', 'payload format invalid (CONNACK, PUBACK, PUBREC, DISCONNECT) [MQTT 5.0]'),
    (0x9A, 'Retain not supported', 'retain not supported (CONNACK, DISCONNECT) [MQTT 5.0]'),
    (0x9B, 'QoS not supported', 'QoS not supported (CONNACK, DISCONNECT) [MQTT 5.0]'),
    (0x9C, 'Use another server', 'use another server (CONNACK, DISCONNECT) [MQTT 5.0]'),
    (0x9D, 'Server moved', 'server moved (CONNACK, DISCONNECT) [MQTT 5.0]'),
    (0x9E, 'Shared Subscriptions not supported',
     'shared subscriptions not supported (SUBACK, DISCONNECT) [MQTT 5.0]'),
    (0x9F, 'Connection rate exceeded', 'connection rate exceeded (CONNACK, DISCONNECT) [MQTT 5.0]'),
    (0xA0, 'Maximum connect time', 'maximum connect time (DISCONNECT) [MQTT 5.0]'),
    (0xA1, 'Subscription Identifiers not supported',
     'subscription identifiers not supported (SUBACK, DISCONNECT) [MQTT 5.0]'),
    (0xA2, 'Wildcard Subscriptions not supported',
     'wildcard subscriptions not supported (SUBACK, DISCONNECT) [MQTT 5.0]'),
)  # type: tuple[tuple[int, str, str], ...]


class ReasonCode(Vendor):
    """MQTT Reason Codes [MQTT 5.0]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0x00 <= value <= 0xFF'

    def request(self) -> tuple[tuple[int, str, str], ...]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.mqtt.reason_code.DATA`).

        """
        return DATA

    def count(self, data: tuple[tuple[int, str, str], ...]) -> Counter[str]:  # type: ignore[override]
        """Count field records.

        Args:
            data: Registry data.

        Returns:
            Field recordings.

        """
        return collections.Counter(self.safe_name(name) for _, name, _ in data)

    def process(self, data: tuple[tuple[int, str, str], ...]) -> tuple[list[str], list[str]]:  # type: ignore[override]
        """Process registry data.

        Args:
            data: Registry data.

        Returns:
            Enumeration fields and missing fields, the latter resolving the
            codes Table 2-6 does not define.

        """
        enum = []  # type: list[str]
        for code, name, desc in data:
            renm = self.rename(name, f'0x{code:02X}')
            enum.append(f'#: {self.wrap_comment(desc)}\n    {renm} = 0x{code:02X}')
        miss = ["return cls._unregistered_member(value, 'Unassigned')"]
        return enum, miss


if __name__ == '__main__':
    ReasonCode()
