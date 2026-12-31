# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for OSPFv3 protocol"""

from typing import TYPE_CHECKING

from pcapkit.const.ospf.packet import Packet as Enum_Packet
from pcapkit.const.ospf.v3_instance_id import V3InstanceID as Enum_V3InstanceID
from pcapkit.corekit.fields.extent import Covers, Extent, TrailerBlock
from pcapkit.corekit.fields.ipaddress import IPv4AddressField
from pcapkit.corekit.fields.misc import PayloadField
from pcapkit.corekit.fields.numbers import EnumField, UInt8Field, UInt16Field
from pcapkit.corekit.fields.strings import BytesField, PaddingField
from pcapkit.protocols.application.ospfv3.const import (OSPFV3_AT_BIT, OSPFV3_LLS_BIT,
                                                        OSPFV3_OPTIONS_OFFSET)
from pcapkit.protocols.schema import Schema, schema_final
from pcapkit.utilities import config

__all__ = ['OSPFv3']

if TYPE_CHECKING:
    from ipaddress import IPv4Address
    from typing import Callable

    from pcapkit.protocols.protocol import ProtocolBase


def _ospfv3_option(pkt: 'OSPFv3', bit: 'int') -> 'bool':
    """Whether a Hello or DD packet sets ``bit`` of its Options (:rfc:`5340#appendix-A.3.2`,
    :rfc:`5340#appendix-A.3.3`)."""
    # NOTE: A rebuild holds the body as its next layer, a parse as octets.
    offset = OSPFV3_OPTIONS_OFFSET.get(pkt.type)
    body = bytes(pkt.payload)
    return (offset is not None and len(body) >= offset + 3
            and bool(int.from_bytes(body[offset:offset + 3], 'big') & bit))


def _ospfv3_at(pkt: 'OSPFv3') -> 'bool':
    """Whether an Authentication Trailer follows: as the AT-bit says in a Hello or DD
    packet (:rfc:`7166#section-2.1`), and in any other as
    :data:`~pcapkit.utilities.config.OSPFV3_EXPECT_AT` says."""
    if pkt.type in (Enum_Packet.Hello, Enum_Packet.Database_Description):
        return _ospfv3_option(pkt, OSPFV3_AT_BIT)
    return config.OSPFV3_EXPECT_AT


def _block_size(offset: 'int', unit: 'int') -> 'Callable[[Schema, bytes], int]':
    """Size a block by the 16-bit length at ``offset``, counted in ``unit`` octets."""
    def size(pkt: 'Schema', block: 'bytes') -> 'int':  # pylint: disable=unused-argument
        return int.from_bytes(block[offset:offset + 2], 'big') * unit if len(block) >= offset + 2 else len(block)
    return size


#: The LLS data block, sized by its LLS Data Length in
#: 32-bit words, as the L-bit says (:rfc:`5613#section-2.1`, :rfc:`5613#section-2.2`).
LLS = TrailerBlock('lls', lambda pkt: _ospfv3_option(pkt, OSPFV3_LLS_BIT), _block_size(2, 4))
#: The Authentication Trailer after it, sized by its Auth Data Len (:rfc:`7166#section-4.1`).
AT = TrailerBlock('at', _ospfv3_at, _block_size(2, 1))


@schema_final
class OSPFv3(Schema):
    """Header schema for OSPFv3 packet: the 16-octet header of
    :rfc:`5340#appendix-A.3.1`, whose Instance ID sits at the octet OSPFv2's does
    (:rfc:`6549#section-2`) but takes a registry of its own (:rfc:`5838#section-2.1`),
    then a reserved octet in place of OSPFv2's AuType, and no Authentication field.

    .. versionadded:: 1.8.1

    .. versionchanged:: 1.13.0

       Reads the Instance ID as a
       :class:`~pcapkit.const.ospf.v3_instance_id.V3InstanceID` member, where it read an
       :class:`int` (:issue:`4450`).

    """

    #: Version.
    version: 'int' = UInt8Field()
    #: Type.
    type: 'Enum_Packet' = EnumField(length=1, namespace=Enum_Packet)
    #: Length.
    length: 'int' = UInt16Field()
    #: Router ID.
    router_id: 'IPv4Address' = IPv4AddressField()
    #: Area ID.
    area_id: 'IPv4Address' = IPv4AddressField()
    #: Checksum.
    checksum: 'bytes' = BytesField(length=2)
    #: Instance ID.
    instance_id: 'Enum_V3InstanceID' = EnumField(length=1, namespace=Enum_V3InstanceID)
    #: Reserved octet.
    reserved: 'bytes' = PaddingField(length=1)
    #: Payload.
    payload: 'bytes' = PayloadField(length=lambda pkt: pkt['length'] - 16)
    #: Octets captured past the Packet Length; compare
    #: :attr:`OSPFv2.trailer <pcapkit.protocols.application.ospfv2.schema.OSPFv2.trailer>`.
    trailer: 'bytes' = Extent('length', Covers.PACKET, 16, trailing=(LLS, AT))

    if TYPE_CHECKING:
        def __init__(self, version: 'int', type: 'Enum_Packet', length: 'int',
                     router_id: 'IPv4Address | bytes | str | int',
                     area_id: 'IPv4Address | bytes | str | int',
                     checksum: 'bytes', instance_id: 'Enum_V3InstanceID', reserved: 'bytes',
                     payload: 'bytes | ProtocolBase | Schema',
                     trailer: 'bytes' = b'') -> 'None': ...
