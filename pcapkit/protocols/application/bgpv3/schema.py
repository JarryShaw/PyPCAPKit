# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for BGPv3 protocol

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.const.bgpv2.message_type import MessageType as Enum_MessageType
from pcapkit.corekit.fields.misc import PayloadField
from pcapkit.corekit.fields.numbers import EnumField, UInt16Field
from pcapkit.corekit.fields.strings import BytesField
from pcapkit.protocols.application.bgp.const import BGP_HEADER_LENGTH
from pcapkit.protocols.schema import Schema, schema_final

__all__ = ['BGPv3']

if TYPE_CHECKING:
    from pcapkit.protocols.protocol import ProtocolBase


@schema_final
class BGPv3(Schema):
    """Header schema for BGP-3 messages."""

    #: Marker.
    marker: bytes = BytesField(length=16)
    #: Length of the message, the header included.
    length: int = UInt16Field()
    #: Type.
    type: Enum_MessageType = EnumField(length=1, namespace=Enum_MessageType)
    #: Octets of the message past its header, those its Length leaves.
    message: bytes = BytesField(length=lambda pkt: max(pkt['length'] - BGP_HEADER_LENGTH, 0))
    #: Octets after the message, e.g. the next one.
    payload: bytes = PayloadField()

    if TYPE_CHECKING:
        def __init__(self, marker: bytes, length: int, type: Enum_MessageType | int, message: bytes,
                     payload: bytes | ProtocolBase | Schema = b'') -> None: ...
