# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for 802.1Q/802.1ad VLAN tag type protocols

The customer tag (802.1Q, TPID ``0x8100``) and the service tag (802.1ad, TPID
``0x88A8``) carry an identical layout, so
:class:`~pcapkit.protocols.link.c_tag.protocol.C_Tag` and
:class:`~pcapkit.protocols.link.s_tag.protocol.S_Tag` share the schema below. The TPID that
told them apart belongs to the encapsulating header, not to the tag.

"""

from typing import TYPE_CHECKING

from pcapkit.const.reg.ethertype import EtherType as Enum_EtherType
from pcapkit.const.vlan.priority_level import PriorityLevel as Enum_PriorityLevel
from pcapkit.corekit.const.ethernet_frame import ETHERNET_MIN_PAYLOAD_LEN, LENGTH_MAX
from pcapkit.corekit.fields.extent import Covers, Extent, TrailerBlock
from pcapkit.corekit.fields.misc import PayloadField
from pcapkit.corekit.fields.numbers import EnumField, UInt8Field, UInt16Field
from pcapkit.corekit.fields.strings import BitField
from pcapkit.protocols.link.vlan.mimic import MIMIC_RULES
from pcapkit.protocols.schema import Schema, schema_final
from pcapkit.utilities.conformance import engine_verdict
from pcapkit.utilities.logging import SPHINX_TYPE_CHECKING

__all__ = ['VLAN', 'TCI']

if TYPE_CHECKING:
    from typing import Any

    from pcapkit.protocols.protocol import ProtocolBase

if SPHINX_TYPE_CHECKING:  # pragma: no cover
    from typing import TypedDict

    class TCIType(TypedDict):
        """Type of 802.1Q/802.1ad VLAN tag control information."""

        #: Priority code point.
        pcp: int
        #: Drop eligible indicator.
        dei: int
        #: VLAN identifier.
        vid: int


@schema_final
class TCI(Schema):
    """Header schema for 802.1Q/802.1ad VLAN tag control information."""

    #: Priority code point.
    pcp: 'Enum_PriorityLevel' = EnumField(length=1, bit_length=3, namespace=Enum_PriorityLevel)
    #: Drop eligible indicator.
    dei: 'int' = UInt8Field(bit_length=1)
    #: VLAN identifier.
    vid: 'int' = UInt16Field(bit_length=12)

    if TYPE_CHECKING:
        def __init__(self, pcp: 'Enum_PriorityLevel', dei: 'int', vid: 'int') -> 'None': ...


def vlan_payload_length(pkt: 'dict[str, Any]') -> 'int':
    """Length of the :attr:`VLAN.payload` field.

    Args:
        pkt: Packet data, whose ``__tag__`` is the tag's class where the tag
            hands it on (:issue:`4439`).

    Returns:
        The Length/Type field where it is a length (:ieee:`802.3-2022` §3.2.6),
        as Ethernet's is, so that the pad after the MAC client data is
        :attr:`VLAN.trailer`, but where :data:`~pcapkit.protocols.link.vlan.mimic.MIMIC_RULES`
        reads it as an EtherType (:issue:`4424`); the rest of the frame
        otherwise, so a capture cut is recorded on it (:issue:`4124`).

    .. versionadded:: 1.13.0

    """
    if pkt['type'] <= LENGTH_MAX and engine_verdict(MIMIC_RULES.length, pkt.get('__tag__')) is None:
        return pkt['type']
    return pkt['__length__']


#: The pad that brings an 802.3 frame's MAC client data to its minimum
#: (:ieee:`802.3-2022`), whatever it holds: to 46 octets, not 42, as a
#: bridge inserting the tag keeps the untagged frame's pad (:issue:`4323`).
PAD = TrailerBlock('pad', lambda pkt: True, lambda pkt, block: ETHERNET_MIN_PAYLOAD_LEN - pkt.type)


@schema_final
class VLAN(Schema):
    """Header schema for an 802.1Q/802.1ad VLAN tag."""

    #: Tag control information.
    tci: 'TCIType' = BitField(
        length=2,
        namespace={
            'pcp': (0, 3),
            'dei': (3, 1),
            'vid': (4, 12),
        },
    )
    #: Length/Type, an EtherType or the length of the payload.
    type: 'Enum_EtherType' = EnumField(length=2, namespace=Enum_EtherType)
    #: Payload, the MAC client data a length gives, or else the rest of the
    #: frame, so a capture cut is recorded on it (:issue:`4124`).
    payload: 'bytes' = PayloadField(length=vlan_payload_length)
    #: Octets captured past the length a Length/Type field gives, the pad
    #: among them (:issue:`4424`).
    trailer: 'bytes' = Extent('type', Covers.PAYLOAD, 0, trailing=(PAD,))

    if TYPE_CHECKING:
        def __init__(self, tci: 'TCIType', type: 'Enum_EtherType',
                     payload: 'bytes | ProtocolBase | Schema', trailer: 'bytes' = b'') -> 'None': ...
