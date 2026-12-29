# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for ethernet protocol"""

from typing import TYPE_CHECKING

from pcapkit.const.reg.ethertype import EtherType as Enum_EtherType
from pcapkit.corekit.const.ethernet_frame import ETHERNET_MIN_PAYLOAD_LEN
from pcapkit.corekit.fields.extent import Covers, Extent, TrailerBlock
from pcapkit.corekit.fields.misc import PayloadField
from pcapkit.corekit.fields.numbers import EnumField
from pcapkit.corekit.fields.strings import BytesField
from pcapkit.protocols.link.ethernet.const import LENGTH_MAX
from pcapkit.protocols.schema import Schema, schema_final

__all__ = ['Ethernet']

if TYPE_CHECKING:
    from typing import Any

    from pcapkit.protocols.protocol import ProtocolBase


def callback_payload(self: 'PayloadField', packet: 'dict[str, Any]') -> 'None':
    """Callback function for :attr:`Ethernet.payload`.

    Args:
        self: Payload field to resolve.
        packet: Packet data, whose ``type`` names the next layer.

    Returns:
        :obj:`None`; the resolved class is assigned to ``self.protocol``:
        :class:`~pcapkit.protocols.link.llc.protocol.LLC` where ``type`` is a
        length, and the class registered for it otherwise.

    Important:
        The lookup goes through :meth:`Protocol._lookup_next_layer
        <pcapkit.protocols.protocol.Protocol._lookup_next_layer>` rather than
        subscripting the registry. :attr:`Ethernet.__proto__
        <pcapkit.protocols.link.link.Link.__proto__>` *is*
        :attr:`Link.__proto__ <pcapkit.protocols.link.link.Link.__proto__>`, a
        class-level :class:`collections.defaultdict`, so subscripting it with a
        missing key would insert that key -- every unregistered EtherType a parse
        saw would be recorded as though somebody had registered it, and
        :meth:`Link.register <pcapkit.protocols.link.link.Link.register>` would
        afterwards report it as an overwrite. The helper reads the fallback
        without recording it, and resolves a
        :class:`~pcapkit.corekit.module.ModuleDescriptor` without writing the
        class back, so the registry is left as registered (:issue:`1559`).

    """
    if packet['type'] <= LENGTH_MAX:
        from pcapkit.protocols.link.llc.protocol import \
            LLC  # pylint: disable=import-outside-toplevel
        self.protocol = LLC
        return

    from pcapkit.protocols.link.ethernet.protocol import \
        Ethernet  # pylint: disable=import-outside-toplevel

    self.protocol = Ethernet._lookup_next_layer(  # pylint: disable=protected-access
        Ethernet.__proto__, packet['type'])


def ethernet_payload_length(pkt: 'dict[str, Any]') -> 'int':
    """Length of the :attr:`Ethernet.payload` field.

    Args:
        pkt: Packet data.

    Returns:
        The Length/Type field where it is a length (:ieee:`802.3-2022`
        §3.2.6), so that the pad after the MAC client data is
        :attr:`Ethernet.trailer`; the rest of the frame otherwise.

    """
    if pkt['type'] <= LENGTH_MAX:
        return pkt['type']
    return pkt['__length__']


#: The pad that brings a frame's MAC client data to its minimum (:ieee:`802.3-2022`
#: §3.2.7), whatever it holds.
PAD = TrailerBlock('pad', lambda pkt: True, lambda pkt, block: ETHERNET_MIN_PAYLOAD_LEN - pkt.type)


@schema_final
class Ethernet(Schema):
    """Header schema for ethernet packet."""

    #: Destination MAC address.
    dst: 'bytes' = BytesField(length=6)
    #: Source MAC address.
    src: 'bytes' = BytesField(length=6)
    #: Length/Type, an EtherType or the length of the payload.
    type: 'Enum_EtherType' = EnumField(length=2, namespace=Enum_EtherType)
    #: Payload.
    payload: 'bytes' = PayloadField(
        length=ethernet_payload_length,
        callback=callback_payload,
    )
    #: Octets captured past the length a Length/Type field gives, the pad
    #: among them.
    trailer: 'bytes' = Extent('type', Covers.PAYLOAD, 0, trailing=(PAD,))

    if TYPE_CHECKING:
        def __init__(self, dst: 'bytes', src: 'bytes', type: 'Enum_EtherType',
                     payload: 'bytes | ProtocolBase | Schema', trailer: 'bytes' = b'') -> 'None': ...
