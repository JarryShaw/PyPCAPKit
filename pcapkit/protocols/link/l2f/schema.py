# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for L2F protocol

.. versionadded:: 1.12.0

"""

from typing import TYPE_CHECKING

from pcapkit.const.l2f.protocol import Protocol as Enum_Protocol
from pcapkit.corekit.fields.extent import Covers, Extent
from pcapkit.corekit.fields.misc import ConditionalField, PayloadField
from pcapkit.corekit.fields.numbers import UInt8Field, UInt16Field, UInt32Field
from pcapkit.corekit.fields.strings import BitField, BytesField, PaddingField
from pcapkit.protocols.schema import Schema, schema_final
from pcapkit.utilities.logging import SPHINX_TYPE_CHECKING

__all__ = ['L2F']

if TYPE_CHECKING:
    from typing import Any, Optional

    from pcapkit.protocols.protocol import ProtocolBase

if SPHINX_TYPE_CHECKING:  # pragma: no cover
    from typing import TypedDict

    class FlagsType(TypedDict):
        """Flags of an L2F header."""

        #: Offset bit (``F``).
        offset: int
        #: Key bit (``K``).
        key: int
        #: Priority bit (``P``).
        prio: int
        #: Sequence bit (``S``).
        seq: int
        #: Bits 4 to 11, zero.
        reserved: int
        #: Checksum bit (``C``).
        checksum: int
        #: Version (``Ver``).
        version: int


def l2f_header_length(pkt: 'dict[str, Any]') -> 'int':
    """Octets of the L2F header, its fields present included and the offset's not.

    Args:
        pkt: Packet data.

    Returns:
        Nine, the Sequence, Offset and Key adding one, two and four where ``S``,
        ``F`` and ``K`` say they are present (:rfc:`2341#section-4.2.2`).

    """
    flags = pkt['flags']
    return 9 + flags['seq'] + 2 * flags['offset'] + 4 * flags['key']


def l2f_body_length(pkt: 'dict[str, Any]') -> 'int':
    """Octets of the payload, or the management message of an ``L2F_PROTO`` packet.

    Args:
        pkt: Packet data.

    Returns:
        The Length, less the header and the octets its Offset skips
        (:rfc:`2341#section-4.2.8`, :rfc:`2341#section-4.2.10`); ``0`` where it
        is shorter than those.

    """
    skipped = pkt['offset'] if pkt['flags']['offset'] else 0
    return max(pkt['length'] - l2f_header_length(pkt) - skipped, 0)


def l2f_management(pkt: 'dict[str, Any]') -> 'bool':
    """Whether the packet carries a management message.

    Args:
        pkt: Packet data.

    Returns:
        Whether its Protocol is ``L2F_PROTO`` (:rfc:`2341#section-4.2.4`).

    """
    return pkt['protocol'] == Enum_Protocol.L2F_PROTO


@schema_final
class L2F(Schema):
    """Header schema for L2F packet."""

    #: Flags and version.
    flags: 'FlagsType' = BitField(length=2, namespace={
        'offset': (0, 1),
        'key': (1, 1),
        'prio': (2, 1),
        'seq': (3, 1),
        'reserved': (4, 8),
        'checksum': (12, 1),
        'version': (13, 3),
    })
    #: Protocol.
    protocol: 'int' = UInt8Field()
    #: Sequence number, where ``S`` is set.
    sequence: 'Optional[int]' = ConditionalField(
        UInt8Field(),
        lambda pkt: pkt['flags']['seq'],
    )
    #: Multiplex ID.
    mid: 'int' = UInt16Field()
    #: Client ID.
    clid: 'int' = UInt16Field()
    #: Length, of the packet with no checksum.
    length: 'int' = UInt16Field()
    #: Payload offset, where ``F`` is set.
    offset: 'Optional[int]' = ConditionalField(
        UInt16Field(),
        lambda pkt: pkt['flags']['offset'],
    )
    #: Packet key, where ``K`` is set.
    key: 'Optional[int]' = ConditionalField(
        UInt32Field(),
        lambda pkt: pkt['flags']['key'],
    )
    #: Octets the payload offset skips, where ``F`` is set.
    padding: 'Optional[bytes]' = ConditionalField(
        PaddingField(length=lambda pkt: pkt['offset']),
        lambda pkt: pkt['flags']['offset'],
    )
    #: Management message of an ``L2F_PROTO`` packet.
    message: 'Optional[bytes]' = ConditionalField(
        BytesField(length=l2f_body_length),
        l2f_management,
    )
    #: Payload, a tunnelled frame; empty for an ``L2F_PROTO`` packet.
    payload: 'bytes' = PayloadField(length=lambda pkt: 0 if l2f_management(pkt) else l2f_body_length(pkt))
    #: Checksum, where ``C`` is set, least significant octet first as for the FCS
    #: of :rfc:`1662` Appendix C.2.
    checksum: 'Optional[int]' = ConditionalField(
        UInt16Field(byteorder='little'),
        lambda pkt: pkt['flags']['checksum'],
    )
    #: Octets captured past the packet and its checksum, see
    #: :attr:`IPv4.trailer <pcapkit.protocols.internet.ipv4.schema.IPv4.trailer>`.
    trailer: 'bytes' = Extent('length', Covers.PACKET, 9)

    if TYPE_CHECKING:
        def __init__(self, flags: 'FlagsType', protocol: 'int', sequence: 'Optional[int]', mid: 'int',
                     clid: 'int', length: 'int', offset: 'Optional[int]', key: 'Optional[int]',
                     padding: 'Optional[bytes]', message: 'Optional[bytes]',
                     payload: 'bytes | ProtocolBase | Schema', checksum: 'Optional[int]',
                     trailer: 'bytes' = b'') -> 'None': ...
