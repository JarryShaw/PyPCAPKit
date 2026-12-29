# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for L2TPv3 protocol

.. versionadded:: 1.12.0

"""

from typing import TYPE_CHECKING

from pcapkit.corekit.fields.extent import Covers, Extent
from pcapkit.corekit.fields.misc import ConditionalField, PayloadField
from pcapkit.corekit.fields.numbers import UInt16Field, UInt32Field
from pcapkit.corekit.fields.strings import BitField, BytesField
from pcapkit.protocols.link.l2tpv3.const import CONTROL_HEADER_LENGTH, LENGTH_BIT, SEQUENCE_BIT
from pcapkit.protocols.schema import Schema, schema_final
from pcapkit.utilities.logging import SPHINX_TYPE_CHECKING

__all__ = ['L2TPv3']

if TYPE_CHECKING:
    from typing import Any, Optional

    from pcapkit.protocols.protocol import ProtocolBase

if SPHINX_TYPE_CHECKING:  # pragma: no cover
    from typing import TypedDict

    class FlagsType(TypedDict):
        """First word of an L2TPv3 control message or UDP data message."""

        #: Type bit (``T``).
        type: int
        #: Bits 1 to 11, ``L`` and ``S`` in a control message, else reserved.
        bits: int
        #: Version (``Ver``).
        version: int

    class SublayerType(TypedDict):
        """Default L2-Specific Sublayer of an L2TPv3 data message."""

        #: Bit 0, undecoded.
        bit_0: int
        #: Sequence bit (``S``).
        seq: int
        #: Bits 2 to 7, undecoded.
        bits_2_7: int
        #: Sequence Number.
        number: int


def l2tpv3_has_word(pkt: 'dict[str, Any]') -> 'bool':
    """Whether the message opens with the word carrying ``T`` and ``Ver``.

    Args:
        pkt: Packet data.

    Returns:
        Over UDP, always (:rfc:`3931#section-4.1.2.1`); over IP, for a control
        message, which the zero Session ID marks (:rfc:`3931#section-4.1.1.2`).

    """
    return bool(pkt['__udp__']) or pkt['ip_session_id'] == 0


def l2tpv3_control(pkt: 'dict[str, Any]') -> 'bool':
    """Whether the message is a control message.

    Args:
        pkt: Packet data.

    Returns:
        Over UDP, where its ``T`` bit is set; over IP, where its Session ID is
        zero (:rfc:`3931#section-4.1.1.2`).

    """
    if pkt['__udp__']:
        return bool(pkt['flags']['type'])
    return pkt['ip_session_id'] == 0


def l2tpv3_has_length(pkt: 'dict[str, Any]') -> 'bool':
    """Whether the message is a control message carrying its Length.

    Args:
        pkt: Packet data.

    Returns:
        Whether it is a control message with its ``L`` bit set
        (:rfc:`3931#section-3.2.1`).

    """
    return l2tpv3_control(pkt) and bool(pkt['flags']['bits'] & LENGTH_BIT)


def l2tpv3_has_sequence(pkt: 'dict[str, Any]') -> 'bool':
    """Whether the message is a control message carrying its Ns and Nr.

    Args:
        pkt: Packet data.

    Returns:
        Whether it is a control message with its ``S`` bit set
        (:rfc:`3931#section-3.2.1`).

    """
    return l2tpv3_control(pkt) and bool(pkt['flags']['bits'] & SEQUENCE_BIT)


def l2tpv3_udp_data(pkt: 'dict[str, Any]') -> 'bool':
    """Whether the message is a data message over UDP.

    Args:
        pkt: Packet data.

    Returns:
        Whether it is over UDP with its ``T`` bit clear.

    """
    return bool(pkt['__udp__']) and not pkt['flags']['type']


def l2tpv3_payload_length(pkt: 'dict[str, Any]') -> 'int':
    """Length of the :attr:`L2TPv3.payload` field.

    Args:
        pkt: Packet data.

    Returns:
        For a control message carrying its Length, that less the octets of its
        header, as the Length counts from the ``T`` bit
        (:rfc:`3931#section-3.2.1`): 12, or 8 without its Ns and Nr. Otherwise
        ``-1``, so that the payload takes the rest of the message.

    """
    if l2tpv3_has_length(pkt):
        return pkt['length'] - CONTROL_HEADER_LENGTH + 4 * (not l2tpv3_has_sequence(pkt))
    return -1


@schema_final
class L2TPv3(Schema):
    """Header schema for L2TPv3 message.

    The form is ``__udp__`` in the packet context, and a data message's cookie
    length and sublayer are ``__cookie_length__`` and ``__sublayer__``, when
    unpacking; packing, the fields given say them.

    """

    #: Session ID over IP, zero for a control message.
    ip_session_id: 'Optional[int]' = ConditionalField(
        UInt32Field(),
        lambda pkt: not pkt['__udp__'],
    )
    #: Type, bits 1 to 11 and version of a control message or a UDP data message.
    flags: 'Optional[FlagsType]' = ConditionalField(
        BitField(length=2, namespace={
            'type': (0, 1),
            'bits': (1, 11),
            'version': (12, 4),
        }),
        l2tpv3_has_word,
    )
    #: Length of a control message, where its ``L`` bit is set.
    length: 'Optional[int]' = ConditionalField(
        UInt16Field(),
        l2tpv3_has_length,
    )
    #: Reserved field of a UDP data message.
    reserved: 'Optional[int]' = ConditionalField(
        UInt16Field(),
        l2tpv3_udp_data,
    )
    #: Control Connection ID of a control message.
    ccid: 'Optional[int]' = ConditionalField(
        UInt32Field(),
        l2tpv3_control,
    )
    #: Sequence number of a control message, where its ``S`` bit is set.
    ns: 'Optional[int]' = ConditionalField(
        UInt16Field(),
        l2tpv3_has_sequence,
    )
    #: Next sequence number of a control message, where its ``S`` bit is set.
    nr: 'Optional[int]' = ConditionalField(
        UInt16Field(),
        l2tpv3_has_sequence,
    )
    #: Session ID of a UDP data message.
    session_id: 'Optional[int]' = ConditionalField(
        UInt32Field(),
        l2tpv3_udp_data,
    )
    #: Cookie of a data message.
    cookie: 'Optional[bytes]' = ConditionalField(
        BytesField(length=lambda pkt: pkt['__cookie_length__']),
        lambda pkt: not l2tpv3_control(pkt),
    )
    #: Default L2-Specific Sublayer of a data message.
    sublayer: 'Optional[SublayerType]' = ConditionalField(
        BitField(length=4, namespace={
            'bit_0': (0, 1),
            'seq': (1, 1),
            'bits_2_7': (2, 6),
            'number': (8, 24),
        }),
        lambda pkt: not l2tpv3_control(pkt) and pkt['__sublayer__'] == 1,
    )
    #: Payload, a control message's AVPs or a data message's tunnelled frame.
    payload: 'bytes' = PayloadField(length=l2tpv3_payload_length)
    #: Octets captured past a control message's Length, see
    #: :attr:`IPv4.trailer <pcapkit.protocols.internet.ipv4.schema.IPv4.trailer>`.
    #: Always empty for a message with no Length, whose payload takes the rest.
    trailer: 'bytes' = Extent('length', Covers.PACKET, 8)

    @classmethod
    def pre_unpack(cls, packet: 'dict[str, Any]') -> 'None':
        """Prepare ``packet`` data for unpacking process.

        Args:
            packet: packet data

        """
        packet.setdefault('__udp__', True)
        packet.setdefault('__cookie_length__', 0)
        packet.setdefault('__sublayer__', 0)

    def pre_pack(self, packet: 'dict[str, Any]') -> 'None':
        """Prepare ``packet`` data for packing process.

        Args:
            packet: packet data

        """
        packet['__udp__'] = packet.get('ip_session_id') is None
        packet['__cookie_length__'] = len(packet.get('cookie') or b'')
        packet['__sublayer__'] = int(packet.get('sublayer') is not None)

    if TYPE_CHECKING:
        def __init__(self, ip_session_id: 'Optional[int]', flags: 'Optional[FlagsType]',
                     length: 'Optional[int]', reserved: 'Optional[int]', ccid: 'Optional[int]',
                     ns: 'Optional[int]', nr: 'Optional[int]', session_id: 'Optional[int]',
                     cookie: 'Optional[bytes]', sublayer: 'Optional[SublayerType]',
                     payload: 'bytes | ProtocolBase | Schema', trailer: 'bytes' = b'') -> 'None': ...
