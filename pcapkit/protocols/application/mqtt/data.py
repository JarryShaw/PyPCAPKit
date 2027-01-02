# -*- coding: utf-8 -*-
"""data models for MQTT protocol family

.. versionadded:: 1.12.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.protocols.data import Protocol

if TYPE_CHECKING:
    from pcapkit.const.mqtt.packet_type import PacketType as Enum_PacketType

__all__ = ['MQTT']


class MQTT(Protocol):
    """Data model for an MQTT Control Packet, which each member's models extend."""

    #: Protocol Level of the member that read it, 4 for MQTT 3.1.1 and 5 for MQTT
    #: 5.0.
    version: int
    #: MQTT Control Packet type.
    type: Enum_PacketType
    #: Remaining Length, the octets of the variable header and the payload.
    length: int
    #: Octets of the Remaining Length, more than the fewest its value takes where
    #: the packet holds them so.
    length_width: int
