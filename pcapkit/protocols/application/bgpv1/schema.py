# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for BGPv1 protocol

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.const.bgpv1.message_type import MessageType as Enum_MessageType
from pcapkit.corekit.fields.misc import PayloadField
from pcapkit.corekit.fields.numbers import EnumField, UInt8Field, UInt16Field
from pcapkit.corekit.fields.strings import BytesField
from pcapkit.protocols.application.bgp.const import BGPV1_HEADER_LENGTH
from pcapkit.protocols.schema import Schema, schema_final

__all__ = ['BGPv1']

if TYPE_CHECKING:
    from pcapkit.protocols.protocol import ProtocolBase


@schema_final
class BGPv1(Schema):
    """Header schema for BGP-1 messages."""

    #: Marker.
    marker: bytes = BytesField(length=2)
    #: Length of the message, the header included.
    length: int = UInt16Field()
    #: Version.
    version: int = UInt8Field()
    #: Type.
    type: Enum_MessageType = EnumField(length=1, namespace=Enum_MessageType)
    #: Hold Time, in seconds.
    hold_time: int = UInt16Field()
    #: Octets of the message past its header, those its Length leaves.
    message: bytes = BytesField(length=lambda pkt: max(pkt['length'] - BGPV1_HEADER_LENGTH, 0))
    #: Octets after the message, e.g. the next one.
    payload: bytes = PayloadField()

    if TYPE_CHECKING:
        def __init__(self, marker: bytes, length: int, version: int, type: Enum_MessageType | int,
                     hold_time: int, message: bytes, payload: bytes | ProtocolBase | Schema = b'') -> None: ...
