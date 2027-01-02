# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for MQTT protocol family

.. versionadded:: 1.12.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.corekit.fields.misc import ForwardMatchField, PayloadField
from pcapkit.corekit.fields.strings import BytesField
from pcapkit.protocols.application.mqtt.const import MQTT_HEADER_MIN, MQTT_VARIABLE_INTEGER_OCTETS
from pcapkit.protocols.schema import Schema, schema_final

__all__ = ['MQTT']

if TYPE_CHECKING:
    from typing import Any, Optional

    from pcapkit.protocols.protocol import ProtocolBase


def mqtt_variable_integer(data: bytes, offset: int) -> Optional[tuple[int, int]]:
    """Decode the Variable Byte Integer at ``offset`` of ``data``.

    Each octet carries seven bits of the value, least significant first, and its
    high bit says whether another follows, up to four octets (section 2.2.3 of
    MQTT 3.1.1, section 1.5.5 of MQTT 5.0).

    Args:
        data: Octets holding the integer.
        offset: Where it starts.

    Returns:
        The value and the offset after its last octet, or :obj:`None` where
        ``data`` ends before it does or its fourth octet still says another
        follows.

    """
    value = 0
    for index in range(MQTT_VARIABLE_INTEGER_OCTETS):
        if offset + index >= len(data):
            return None
        octet = data[offset + index]
        value |= (octet & 0x7F) << (7 * index)
        if not octet & 0x80:
            return value, offset + index + 1
    return None


def mqtt_packet_length(data: bytes) -> Optional[int]:
    """The octets of the Control Packet ``data`` opens with.

    That is its first octet, its Remaining Length, and the octets the Remaining
    Length counts.

    Args:
        data: Octets of the segment from the packet on.

    Returns:
        The octets of the packet, or :obj:`None` if its Remaining Length does not
        decode or the packet does not end inside ``data``.

    """
    if len(data) < MQTT_HEADER_MIN:
        return None
    decoded = mqtt_variable_integer(data, 1)
    if decoded is None:
        return None
    remaining, offset = decoded
    return offset + remaining if offset + remaining <= len(data) else None


def mqtt_layer_length(packet: dict[str, Any]) -> int:
    """Compute :attr:`MQTT.data`'s length.

    Args:
        packet: Packet data, with :attr:`MQTT.test` already matched.

    Returns:
        The octets of the Control Packet :attr:`MQTT.test` opens with, else all
        of them; ``-1``, the length of the value packed, where :attr:`MQTT.test`
        was not given.

    """
    test = packet.get('test')
    if not isinstance(test, bytes):
        return -1
    length = mqtt_packet_length(test)
    return len(test) if length is None else length


@schema_final
class MQTT(Schema):
    """Header schema for an MQTT Control Packet, of either member."""

    #: The octets from here on, matched forward, which :attr:`data` takes its
    #: length from.
    test: bytes = ForwardMatchField(BytesField(length=lambda pkt: pkt['__length__']))
    #: The Control Packet, its fixed header, variable header and payload.
    data: bytes = BytesField(length=mqtt_layer_length)
    #: Payload, the octets after :attr:`data`.
    payload: bytes = PayloadField()

    if TYPE_CHECKING:
        def __init__(self, data: bytes, payload: bytes | ProtocolBase | Schema) -> None: ...
