# -*- coding: utf-8 -*-
"""MQTT Property Identifiers
===============================

.. module:: pcapkit.vendor.mqtt.property_identifier

This module contains the vendor crawler for **MQTT Property Identifiers**,
which is automatically generating :class:`pcapkit.const.mqtt.property_identifier.PropertyIdentifier`.

The crawler reads :data:`DATA` rather than a URL: the identifiers are fixed by
Table 2-4 of `MQTT Version 5.0`_, an OASIS standard that requests no IANA
registry for them. A value is the Variable Byte Integer opening a property.

.. _MQTT Version 5.0: https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['PropertyIdentifier']

#: Property identifiers of Table 2-4 of MQTT 5.0.
#:
#: Maps an identifier to the enumeration name it takes and the comment rendered
#: above it, which gives its data type and the packets that carry it.
DATA = {
    0x01: ('Payload Format Indicator', 'Payload Format Indicator, Byte (PUBLISH, Will Properties) [MQTT 5.0]'),
    0x02: ('Message Expiry Interval',
           'Message Expiry Interval, Four Byte Integer (PUBLISH, Will Properties) [MQTT 5.0]'),
    0x03: ('Content Type', 'Content Type, UTF-8 Encoded String (PUBLISH, Will Properties) [MQTT 5.0]'),
    0x08: ('Response Topic', 'Response Topic, UTF-8 Encoded String (PUBLISH, Will Properties) [MQTT 5.0]'),
    0x09: ('Correlation Data', 'Correlation Data, Binary Data (PUBLISH, Will Properties) [MQTT 5.0]'),
    0x0B: ('Subscription Identifier',
           'Subscription Identifier, Variable Byte Integer (PUBLISH, SUBSCRIBE) [MQTT 5.0]'),
    0x11: ('Session Expiry Interval',
           'Session Expiry Interval, Four Byte Integer (CONNECT, CONNACK, DISCONNECT) [MQTT 5.0]'),
    0x12: ('Assigned Client Identifier', 'Assigned Client Identifier, UTF-8 Encoded String (CONNACK) [MQTT 5.0]'),
    0x13: ('Server Keep Alive', 'Server Keep Alive, Two Byte Integer (CONNACK) [MQTT 5.0]'),
    0x15: ('Authentication Method',
           'Authentication Method, UTF-8 Encoded String (CONNECT, CONNACK, AUTH) [MQTT 5.0]'),
    0x16: ('Authentication Data', 'Authentication Data, Binary Data (CONNECT, CONNACK, AUTH) [MQTT 5.0]'),
    0x17: ('Request Problem Information', 'Request Problem Information, Byte (CONNECT) [MQTT 5.0]'),
    0x18: ('Will Delay Interval', 'Will Delay Interval, Four Byte Integer (Will Properties) [MQTT 5.0]'),
    0x19: ('Request Response Information', 'Request Response Information, Byte (CONNECT) [MQTT 5.0]'),
    0x1A: ('Response Information', 'Response Information, UTF-8 Encoded String (CONNACK) [MQTT 5.0]'),
    0x1C: ('Server Reference', 'Server Reference, UTF-8 Encoded String (CONNACK, DISCONNECT) [MQTT 5.0]'),
    0x1F: ('Reason String', 'Reason String, UTF-8 Encoded String (CONNACK, PUBACK, PUBREC, PUBREL, PUBCOMP, '
                            'SUBACK, UNSUBACK, DISCONNECT, AUTH) [MQTT 5.0]'),
    0x21: ('Receive Maximum', 'Receive Maximum, Two Byte Integer (CONNECT, CONNACK) [MQTT 5.0]'),
    0x22: ('Topic Alias Maximum', 'Topic Alias Maximum, Two Byte Integer (CONNECT, CONNACK) [MQTT 5.0]'),
    0x23: ('Topic Alias', 'Topic Alias, Two Byte Integer (PUBLISH) [MQTT 5.0]'),
    0x24: ('Maximum QoS', 'Maximum QoS, Byte (CONNACK) [MQTT 5.0]'),
    0x25: ('Retain Available', 'Retain Available, Byte (CONNACK) [MQTT 5.0]'),
    0x26: ('User Property', 'User Property, UTF-8 String Pair (CONNECT, CONNACK, PUBLISH, Will Properties, '
                            'PUBACK, PUBREC, PUBREL, PUBCOMP, SUBSCRIBE, SUBACK, UNSUBSCRIBE, UNSUBACK, '
                            'DISCONNECT, AUTH) [MQTT 5.0]'),
    0x27: ('Maximum Packet Size', 'Maximum Packet Size, Four Byte Integer (CONNECT, CONNACK) [MQTT 5.0]'),
    0x28: ('Wildcard Subscription Available', 'Wildcard Subscription Available, Byte (CONNACK) [MQTT 5.0]'),
    0x29: ('Subscription Identifier Available', 'Subscription Identifier Available, Byte (CONNACK) [MQTT 5.0]'),
    0x2A: ('Shared Subscription Available', 'Shared Subscription Available, Byte (CONNACK) [MQTT 5.0]'),
}  # type: dict[int, tuple[str, str]]


class PropertyIdentifier(Vendor):
    """MQTT Property Identifiers [MQTT 5.0]"""

    #: Value limit checker, as an identifier is a Variable Byte Integer.
    FLAG = 'isinstance(value, int) and 0 <= value <= 0x0FFFFFFF'

    def request(self) -> dict[int, tuple[str, str]]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.mqtt.property_identifier.DATA`).

        """
        return DATA

    def count(self, data: dict[int, tuple[str, str]]) -> Counter[str]:  # type: ignore[override]
        """Count field records.

        Args:
            data: Registry data.

        Returns:
            Field recordings.

        """
        return collections.Counter(self.safe_name(name) for name, _ in data.values())

    def process(self, data: dict[int, tuple[str, str]]) -> tuple[list[str], list[str]]:  # type: ignore[override]
        """Process registry data.

        Args:
            data: Registry data.

        Returns:
            Enumeration fields and missing fields, the latter resolving the
            identifiers Table 2-4 does not define.

        """
        enum = []  # type: list[str]
        for code, (name, desc) in data.items():
            renm = self.rename(name, f'0x{code:02X}')
            enum.append(f'#: {self.wrap_comment(desc)}\n    {renm} = 0x{code:02X}')
        miss = ["return cls._unregistered_member(value, 'Unassigned')"]
        return enum, miss


if __name__ == '__main__':
    PropertyIdentifier()
