# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for BGPv4 protocol

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.const.bgp.message_type import MessageType as Enum_MessageType
from pcapkit.corekit.fields.misc import PayloadField
from pcapkit.corekit.fields.numbers import EnumField, UInt16Field
from pcapkit.corekit.fields.strings import BytesField
from pcapkit.protocols.application.bgp.const import BGP_HEADER_LENGTH
from pcapkit.protocols.schema import Schema, schema_final

__all__ = ['BGPv4']

if TYPE_CHECKING:
    from typing import Any

    from pcapkit.protocols.protocol import ProtocolBase


def bgp_message_length(pkt: dict[str, Any]) -> int:
    """Length of the :attr:`BGPv4.message` field.

    Args:
        pkt: Packet data.

    Returns:
        What the Length field leaves past the header; ``0`` for a Length short
        of it.

    """
    return max(pkt['length'] - BGP_HEADER_LENGTH, 0)


@schema_final
class BGPv4(Schema):
    """Header schema for BGP-4 messages."""

    #: Marker.
    marker: bytes = BytesField(length=16)
    #: Length of the message, the header included.
    length: int = UInt16Field()
    #: Type.
    type: Enum_MessageType = EnumField(length=1, namespace=Enum_MessageType)
    #: Octets of the message past its header.
    message: bytes = BytesField(length=bgp_message_length)
    #: Octets after the message, e.g. the next one.
    payload: bytes = PayloadField()

    if TYPE_CHECKING:
        def __init__(self, marker: bytes, length: int, type: Enum_MessageType | int, message: bytes,
                     payload: bytes | ProtocolBase | Schema = b'') -> None: ...
