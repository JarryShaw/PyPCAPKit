# -*- coding: utf-8 -*-
"""constants for MQTT protocol family

.. versionadded:: 1.12.0

"""
from __future__ import annotations

from pcapkit.const.mqtt.packet_type import PacketType as Enum_PacketType

__all__ = [
    'MQTT_PROTOCOL_NAME', 'MQTT_LEVELS', 'MQTT_HEADER_MIN', 'MQTT_HEAD_MAX',
    'MQTT_VARIABLE_INTEGER_MAX', 'MQTT_VARIABLE_INTEGER_OCTETS', 'MQTT_STRING_MAX',
    'MQTT_FLAGS_0010', 'MQTT_PACKET_IDENTIFIED', 'MQTT_WILDCARDS',
]

#: The Protocol Name of a CONNECT packet, as its octets (section 3.1.2.1 of MQTT
#: 3.1.1 and of MQTT 5.0). Another name, such as MQTT 3.1's ``MQIsdp``, names
#: another protocol's layout.
MQTT_PROTOCOL_NAME = b'MQTT'
#: The Protocol Levels a member reads, 4 for MQTT 3.1.1 and 5 for MQTT 5.0, as
#: section 3.1.2.2 of each gives them.
MQTT_LEVELS = (4, 5)
#: The fewest octets a Control Packet holds, its first octet and a one-octet
#: Remaining Length.
MQTT_HEADER_MIN = 2
#: The octets of a CONNECT packet through its Protocol Level, with a Remaining
#: Length of four octets: what the family base peeks at to pick a member.
MQTT_HEAD_MAX = 12
#: The largest Variable Byte Integer, 268,435,455, of four octets (section 2.2.3 of
#: MQTT 3.1.1, section 1.5.5 of MQTT 5.0).
MQTT_VARIABLE_INTEGER_MAX = 268_435_455
#: The most octets a Variable Byte Integer takes.
MQTT_VARIABLE_INTEGER_OCTETS = 4
#: The most octets of a UTF-8 Encoded String or Binary Data, whose length is two
#: octets (section 1.5.3 of MQTT 3.1.1, sections 1.5.4 and 1.5.6 of MQTT 5.0).
MQTT_STRING_MAX = 0xFFFF
#: The packet types whose fixed-header flags are ``0010`` rather than ``0000``
#: (Table 2.2 of MQTT 3.1.1, Table 2-2 of MQTT 5.0); PUBLISH's carry DUP, QoS and
#: RETAIN.
MQTT_FLAGS_0010 = frozenset({Enum_PacketType.PUBREL, Enum_PacketType.SUBSCRIBE, Enum_PacketType.UNSUBSCRIBE})
#: The packet types whose Packet Identifier must be non-zero, PUBLISH's where its
#: QoS is above 0 (section 2.3.1 of MQTT 3.1.1, section 2.2.1 of MQTT 5.0).
MQTT_PACKET_IDENTIFIED = frozenset({Enum_PacketType.SUBSCRIBE, Enum_PacketType.UNSUBSCRIBE})
#: The octets of the wildcard characters a Topic Filter may hold and a Topic Name
#: may not (section 4.7.1 of MQTT 3.1.1 and of MQTT 5.0).
MQTT_WILDCARDS = frozenset(b'#+')
