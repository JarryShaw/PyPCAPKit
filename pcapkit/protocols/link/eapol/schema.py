# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for EAP over LANs

.. versionadded:: 1.12.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.const.eapol.packet_type import PacketType as Enum_PacketType
from pcapkit.corekit.fields.extent import Covers, Extent
from pcapkit.corekit.fields.misc import PayloadField
from pcapkit.corekit.fields.numbers import EnumField, UInt8Field, UInt16Field
from pcapkit.protocols.schema import Schema, schema_final

__all__ = ['EAPOL']

if TYPE_CHECKING:
    from pcapkit.protocols.protocol import ProtocolBase


@schema_final
class EAPOL(Schema):
    """Header schema for EAPOL PDUs."""

    #: Protocol Version.
    version: int = UInt8Field()
    #: Packet Type.
    type: Enum_PacketType = EnumField(length=1, namespace=Enum_PacketType)
    #: Packet Body Length.
    length: int = UInt16Field()
    #: Packet Body.
    payload: bytes = PayloadField(length=lambda pkt: pkt['length'])
    #: Octets captured past the Packet Body, see
    #: :attr:`L2TP.trailer <pcapkit.protocols.link.l2tp.schema.L2TP.trailer>`.
    trailer: bytes = Extent('length', Covers.PAYLOAD, 0)

    if TYPE_CHECKING:
        def __init__(self, version: int, type: Enum_PacketType | int, length: int,  # pylint: disable=redefined-builtin
                     payload: bytes | ProtocolBase | Schema, trailer: bytes = b'') -> None: ...
