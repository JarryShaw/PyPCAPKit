# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for Point-to-Point Protocol"""

import collections
from typing import TYPE_CHECKING

from pcapkit.const.ppp.bap_response_code import BAPResponseCode as Enum_BAPResponseCode
from pcapkit.const.ppp.bap_type import BAPType as Enum_BAPType
from pcapkit.const.ppp.cbcp_code import CBCPCode as Enum_CBCPCode
from pcapkit.const.ppp.code import Code as Enum_Code
from pcapkit.const.ppp.protocol import Protocol as Enum_Protocol
from pcapkit.corekit.fields.collections import ListField
from pcapkit.corekit.fields.misc import (ConditionalField, ForwardMatchField, PayloadField,
                                         SchemaField, SwitchField)
from pcapkit.corekit.fields.numbers import EnumField, UInt8Field, UInt16Field, UInt32Field
from pcapkit.corekit.fields.strings import BitField, BytesField
from pcapkit.protocols.link.ppp.const import (PPP_BAP_RESPONSES, PPP_CBCP_CODES,
                                              PPP_CONFIGURE_CODES, PPP_LQR_LENGTH,
                                              PPP_VSNCP_FIXED_LENGTH)
from pcapkit.protocols.schema import EnumSchema, Schema, schema_final
from pcapkit.utilities.logging import SPHINX_TYPE_CHECKING

__all__ = [
    'PPP',
    'ControlPacket', 'ControlHeader', 'LCPFormatPacket', 'VSNCPPacket', 'CBCPPacket', 'BAPPacket',
    'LinkQualityReport',
    'Option', 'OptionListField',
]

if TYPE_CHECKING:
    from typing import Any, ClassVar, DefaultDict, Optional, Type

    from pcapkit.corekit.fields.field import FieldBase as Field
    from pcapkit.protocols.protocol import ProtocolBase

if SPHINX_TYPE_CHECKING:  # pragma: no cover
    from typing_extensions import TypedDict

    class ControlTest(TypedDict):
        """Fixed fields of a control packet, matched forward."""

        #: Code.
        code: int
        #: Identifier.
        identifier: int
        #: Length.
        length: int

    class MultilinkFields(TypedDict):
        """Fields of a Multilink header."""

        #: Beginning fragment bit.
        begin: int
        #: Ending fragment bit.
        end: int
        #: Reserved bits.
        reserved: int
        #: Sequence number.
        sequence: int


def ppp_protocol_selector(pkt: 'dict[str, Any]') -> 'Field':
    """Selector function for :attr:`PPP.protocol` field.

    Args:
        pkt: Packet data.

    Returns:
        A one-octet field where the first octet of the Protocol field is odd,
        as Protocol-Field-Compression leaves it (:rfc:`1661#section-6.5`);
        otherwise a two-octet one.

    """
    if pkt['pfc'] & 0x01:
        return EnumField(length=1, namespace=Enum_Protocol)
    return EnumField(length=2, namespace=Enum_Protocol)


def ppp_is_multilink(pkt: 'dict[str, Any]', short: 'bool') -> 'bool':
    """Whether :attr:`PPP.multilink` or :attr:`PPP.multilink_short` is present.

    Args:
        pkt: Packet data.
        short: Whether the field asked of is :attr:`PPP.multilink_short`.

    Returns:
        Whether the Protocol field names a Multilink fragment
        (:rfc:`1990#section-3`), in the sequence number format the field holds.

    .. versionadded:: 1.12.0

    """
    return pkt['protocol'] == Enum_Protocol.Multi_Link and bool(pkt['__short_sequence__']) is short


def ppp_is_control(pkt: 'dict[str, Any]') -> 'bool':
    """Whether the Protocol field names a control packet :class:`ControlPacket` has a layout for.

    Args:
        pkt: Packet data.

    Returns:
        Whether :attr:`PPP.control_packet` is present.

    """
    return ControlPacket.registry[pkt['protocol']] is not None  # pylint: disable=unsubscriptable-object


def ppp_has_length(pkt: 'dict[str, Any]') -> 'bool':
    """Whether the control packet has a Length field to size it by.

    Args:
        pkt: Packet data.

    Returns:
        Whether :attr:`PPP.cp_test` is present: :attr:`PPP.control_packet` is,
        in a layout whose :attr:`ControlPacket.__fixed__` is :data:`None`.

    .. versionadded:: 1.12.0

    """
    layout = ControlPacket.registry[pkt['protocol']]  # pylint: disable=unsubscriptable-object
    return layout is not None and layout.__fixed__ is None


def ppp_control_selector(pkt: 'dict[str, Any]') -> 'Field':
    """Selector function for :attr:`PPP.control_packet` field.

    Args:
        pkt: Packet data.

    Returns:
        The layout :class:`ControlPacket` registers for the Protocol field, at
        its :attr:`~ControlPacket.__fixed__` size, or else at the control
        packet's own Length, or at its fixed fields where that Length is below
        them, which :meth:`PPP.read <pcapkit.protocols.link.ppp.protocol.PPP.read>`
        then warns of.

    """
    layout = ControlPacket.registry[pkt['protocol']]  # pylint: disable=unsubscriptable-object
    if layout.__fixed__ is not None:
        return SchemaField(length=layout.__fixed__, schema=layout)
    return SchemaField(length=max(pkt['cp_test']['length'], 4), schema=layout)


@schema_final
class PPP(Schema):
    """Header schema for PPP frames."""

    #: First two octets, matched forward, ``0xFF03`` opening the Address and
    #: Control fields of HDLC-like framing (:rfc:`1662#section-3.1`).
    test: 'int' = ForwardMatchField(UInt16Field())
    #: Address field, absent under Address-and-Control-Field-Compression.
    address: 'int' = ConditionalField(
        UInt8Field(default=0xFF),
        lambda pkt: pkt['test'] == 0xFF03,
    )
    #: Control field, absent under Address-and-Control-Field-Compression.
    control: 'int' = ConditionalField(
        UInt8Field(default=0x03),
        lambda pkt: pkt['test'] == 0xFF03,
    )
    #: First octet of the Protocol field, matched forward.
    pfc: 'int' = ForwardMatchField(UInt8Field())
    #: Protocol field.
    protocol: 'Enum_Protocol' = SwitchField(selector=ppp_protocol_selector)
    #: Multilink header, in the long sequence number format (:rfc:`1990#section-3`).
    multilink: 'Optional[MultilinkFields]' = ConditionalField(
        BitField(length=4, namespace={
            'begin': (0, 1),
            'end': (1, 1),
            'reserved': (2, 6),
            'sequence': (8, 24),
        }),
        lambda pkt: ppp_is_multilink(pkt, False),
    )
    #: Multilink header, in the short sequence number format a
    #: :class:`~pcapkit.protocols.link.ppp.protocol.PPPContext` names.
    multilink_short: 'Optional[MultilinkFields]' = ConditionalField(
        BitField(length=2, namespace={
            'begin': (0, 1),
            'end': (1, 1),
            'reserved': (2, 2),
            'sequence': (4, 12),
        }),
        lambda pkt: ppp_is_multilink(pkt, True),
    )
    #: Fixed fields of the control packet, matched forward.
    cp_test: 'ControlTest' = ConditionalField(
        ForwardMatchField(BitField(length=4, namespace={
            'code': (0, 8),
            'identifier': (8, 8),
            'length': (16, 16),
        })),
        ppp_has_length,
    )
    #: Control packet, for a protocol number :class:`ControlPacket` registers.
    control_packet: 'ControlPacket' = ConditionalField(
        SwitchField(selector=ppp_control_selector),
        ppp_is_control,
    )
    #: Payload.
    payload: 'bytes' = PayloadField(length=lambda pkt: pkt['__length__'])

    @classmethod
    def pre_unpack(cls, packet: 'dict[str, Any]') -> 'None':
        """Prepare ``packet`` data for unpacking process.

        Args:
            packet: packet data

        """
        packet.setdefault('__short_sequence__', False)

    def pre_pack(self, packet: 'dict[str, Any]') -> 'None':
        """Prepare ``packet`` data for packing process.

        Args:
            packet: packet data

        """
        packet['__short_sequence__'] = packet.get('multilink_short') is not None

    if TYPE_CHECKING:
        def __init__(self, test: 'int', address: 'Optional[int]', control: 'Optional[int]',
                     pfc: 'int', protocol: 'Enum_Protocol | int', multilink: 'Optional[MultilinkFields]',
                     multilink_short: 'Optional[MultilinkFields]', cp_test: 'Optional[ControlTest]',
                     control_packet: 'Optional[ControlPacket]',
                     payload: 'bytes | ProtocolBase | Schema') -> 'None': ...


class ControlPacket(EnumSchema[Enum_Protocol]):
    """Header schema for the control packets PPP carries, by the protocol number naming them.

    A protocol number with no layout registered here is carried as the next
    layer rather than read as a control packet.

    """

    __additional__ = ['__fixed__']
    __excluded__ = ['__fixed__']

    __enum__: 'DefaultDict[Enum_Protocol, Type[ControlPacket]]' = collections.defaultdict(lambda: None)  # type: ignore[arg-type,return-value]

    #: Size of a layout no Length field sizes, which then has that many octets;
    #: :data:`None` for one opening with Code, Identifier and Length.
    __fixed__: 'ClassVar[Optional[int]]' = None

    if TYPE_CHECKING:
        code: 'int'
        identifier: 'int'
        length: 'int'
        data: 'bytes'


@schema_final
class ControlHeader(ControlPacket, code=[Enum_Protocol.Internet_Protocol_Control_Protocol,
                                         Enum_Protocol.IPv6_Control_Protocol,
                                         Enum_Protocol.Link_Control_Protocol,
                                         Enum_Protocol.Password_Authentication_Protocol,
                                         Enum_Protocol.Vendor_Specific_Authentication_Protocol,
                                         Enum_Protocol.Challenge_Handshake_Authentication_Protocol]):
    """Header schema for a control packet read at header level.

    LCP and the NCPs (:rfc:`1661#section-5`), PAP (:rfc:`1334#section-2.2`),
    VSAP (:rfc:`3772#section-4.2`) and CHAP (:rfc:`1994#section-4`) open their
    packets with the same fixed fields; what follows them is kept as octets.

    """

    #: Code.
    code: 'int' = UInt8Field()
    #: Identifier.
    identifier: 'int' = UInt8Field()
    #: Length, of the fixed fields and the data.
    length: 'int' = UInt16Field()
    #: Data.
    data: 'bytes' = BytesField(length=lambda pkt: max(pkt['length'] - 4, 0))

    if TYPE_CHECKING:
        def __init__(self, code: 'int', identifier: 'int', length: 'int', data: 'bytes') -> 'None': ...


@schema_final
class Option(Schema):
    """Header schema for a Configuration Option, a BAP Datagram Option or a CBCP
    Callback Configuration Option.

    Each has the format :rfc:`1661#section-6` gives a Configuration Option,
    as :rfc:`2125#section-6` has the BAP Datagram Options follow it, and
    [MS-CBCP] section 2.2.3 gives the Callback Configuration Options.

    .. versionadded:: 1.12.0

    """

    #: Type.
    type: 'int' = UInt8Field()
    #: Length, of the Type, Length and Data fields.
    length: 'int' = UInt8Field()
    #: Data.
    data: 'bytes' = BytesField(length=lambda pkt: max(pkt['length'] - 2, 0))

    if TYPE_CHECKING:
        def __init__(self, type: 'int', length: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=redefined-builtin


class OptionListField(ListField[Schema]):
    """The options of a Configure packet, a BAP datagram or a CBCP packet, an
    option running past which :class:`~pcapkit.protocols.link.ppp.protocol.PPP`
    refuses.

    .. versionadded:: 1.12.1

    """

    def _refuses_overrun(self, cut: 'bool') -> 'bool':  # pylint: disable=unused-argument
        """Whether :class:`~pcapkit.protocols.link.ppp.protocol.PPP` refuses an
        option running past the list's octets.

        Args:
            cut: Whether the data ends inside the list's octets.

        Returns:
            :data:`True`, whether or not the data ends inside the list, since a
            cut zero-fills the Lengths it ends in, so such an option runs past
            by a Length captured (:issue:`3791`).

        """
        return True


@schema_final
class LCPFormatPacket(ControlPacket, code=[Enum_Protocol.OSI_Network_Layer_Control_Protocol,
                                           Enum_Protocol.Xerox_NS_IDP_Control_Protocol,
                                           Enum_Protocol.DECnet_Phase_IV_Control_Protocol,
                                           Enum_Protocol.Appletalk_Control_Protocol,
                                           Enum_Protocol.Novell_IPX_Control_Protocol,
                                           Enum_Protocol.Bridging_NCP,
                                           Enum_Protocol.Banyan_Vines_Control_Protocol,
                                           Enum_Protocol.NETBIOS_Framing_Control_Protocol,
                                           Enum_Protocol.Serial_Data_Control_Protocol,
                                           Enum_Protocol.SNA_over_802_2_Control_Protocol,
                                           Enum_Protocol.SNA_Control_Protocol,
                                           Enum_Protocol.Encryption_Control_Protocol,
                                           Enum_Protocol.Individual_Link_Encryption_Control_Protocol,
                                           Enum_Protocol.PPP_Muxing_Control_Protocol,
                                           Enum_Protocol.TRILL_Network_Control_Protocol,
                                           Enum_Protocol.single_link_compression_in_multilink_control,
                                           Enum_Protocol.Compression_Control_Protocol,
                                           Enum_Protocol.MPLSCP,
                                           Enum_Protocol.BACP_Bandwidth_Allocation_Control_Protocol]):
    """Header schema for a packet of a control protocol in LCP's packet format.

    OSINLCP (:rfc:`1377#section-2`), XNSCP (:rfc:`1764#section-2`), DNCP
    (:rfc:`1762#section-3`), ATCP (:rfc:`1378#section-2`), IPXCP
    (:rfc:`1552#section-2`), BCP (:rfc:`3518#section-4`), BVCP
    (:rfc:`1763#section-2`), NBFCP (:rfc:`2097#section-2`), SDCP
    (:rfc:`1963#section-3`), SNACP (:rfc:`2043#section-2`), ECP
    (:rfc:`1968#section-2`), PPPMuxCP (:rfc:`3153#section-2`), TNCP
    (:rfc:`6361#section-2.1`), CCP (:rfc:`1962#section-2`), MPLSCP
    (:rfc:`3032#section-4.2`) and BACP (:rfc:`2125#section-3`) are LCP but for
    their protocol numbers, their Codes and their Configuration Options, so
    their packets have LCP's format (:rfc:`1661#section-5`): the Configure
    packets carry Configuration Options, and any other Code data.

    .. versionadded:: 1.12.0

    """

    #: Code.
    code: 'Enum_Code' = EnumField(length=1, namespace=Enum_Code)
    #: Identifier.
    identifier: 'int' = UInt8Field()
    #: Length, of the fixed fields and the options or data.
    length: 'int' = UInt16Field()
    #: Configuration Options, of a Configure packet.
    options: 'list[Option]' = ConditionalField(
        OptionListField(
            length=lambda pkt: max(pkt['length'] - 4, 0),
            item_type=SchemaField(schema=Option),
        ),
        lambda pkt: pkt['code'] in PPP_CONFIGURE_CODES,
    )
    #: Data, of a packet of any other Code.
    data: 'bytes' = ConditionalField(
        BytesField(length=lambda pkt: max(pkt['length'] - 4, 0)),
        lambda pkt: pkt['code'] not in PPP_CONFIGURE_CODES,
    )

    if TYPE_CHECKING:
        def __init__(self, code: 'Enum_Code | int', identifier: 'int', length: 'int',
                     options: 'Optional[list[Option]]', data: 'Optional[bytes]') -> 'None': ...


@schema_final
class VSNCPPacket(ControlPacket, code=Enum_Protocol.Vendor_Specific_Network_Control_Protocol):
    """Header schema for a Vendor-Specific Network Control Protocol packet (:rfc:`3772#section-2.1`).

    It is in LCP's packet format (:rfc:`1661#section-5`), with the vendor's OUI
    after the Length field.

    .. versionadded:: 1.13.0

    """

    #: Code.
    code: 'Enum_Code' = EnumField(length=1, namespace=Enum_Code)
    #: Identifier.
    identifier: 'int' = UInt8Field()
    #: Length, of the fixed fields, the OUI and the options or data.
    length: 'int' = UInt16Field()
    #: OUI, of the vendor defining the options or data, where the Length holds it.
    oui: 'bytes' = ConditionalField(
        BytesField(length=3),
        # NOTE: The octets past the Length are padding (RFC 1661 Section 5), not an OUI (#3546).
        lambda pkt: pkt['length'] >= PPP_VSNCP_FIXED_LENGTH,
    )
    #: Configuration Options, of a Configure packet.
    options: 'list[Option]' = ConditionalField(
        OptionListField(
            length=lambda pkt: max(pkt['length'] - PPP_VSNCP_FIXED_LENGTH, 0),
            item_type=SchemaField(schema=Option),
        ),
        lambda pkt: pkt['code'] in PPP_CONFIGURE_CODES,
    )
    #: Data, of a packet of any other Code.
    data: 'bytes' = ConditionalField(
        BytesField(length=lambda pkt: max(pkt['length'] - PPP_VSNCP_FIXED_LENGTH, 0)),
        lambda pkt: pkt['code'] not in PPP_CONFIGURE_CODES,
    )

    if TYPE_CHECKING:
        def __init__(self, code: 'Enum_Code | int', identifier: 'int', length: 'int', oui: 'Optional[bytes]',
                     options: 'Optional[list[Option]]', data: 'Optional[bytes]') -> 'None': ...


@schema_final
class CBCPPacket(ControlPacket, code=Enum_Protocol.CallBack_Control_Protocol):
    """Header schema for a Callback Control Protocol packet ([MS-CBCP] section 2.2.4).

    Its Codes carry Callback Configuration Options, which have the format
    :rfc:`1661#section-6` gives a Configuration Option ([MS-CBCP] section
    2.2.3); any other Code's data is kept as octets.

    .. versionadded:: 1.13.0

    """

    #: Code.
    code: 'Enum_CBCPCode' = EnumField(length=1, namespace=Enum_CBCPCode)
    #: Identifier.
    identifier: 'int' = UInt8Field()
    #: Length, of the fixed fields and the options or data.
    length: 'int' = UInt16Field()
    #: Callback Configuration Options, of a packet of a Code CBCP defines.
    options: 'list[Option]' = ConditionalField(
        OptionListField(
            length=lambda pkt: max(pkt['length'] - 4, 0),
            item_type=SchemaField(schema=Option),
        ),
        lambda pkt: pkt['code'] in PPP_CBCP_CODES,
    )
    #: Data, of a packet of any other Code.
    data: 'bytes' = ConditionalField(
        BytesField(length=lambda pkt: max(pkt['length'] - 4, 0)),
        lambda pkt: pkt['code'] not in PPP_CBCP_CODES,
    )

    if TYPE_CHECKING:
        def __init__(self, code: 'Enum_CBCPCode | int', identifier: 'int', length: 'int',
                     options: 'Optional[list[Option]]', data: 'Optional[bytes]') -> 'None': ...


@schema_final
class BAPPacket(ControlPacket, code=Enum_Protocol.BAP):
    """Header schema for a Bandwidth Allocation Protocol datagram (:rfc:`2125#section-5.5`).

    .. versionadded:: 1.12.0

    .. versionchanged:: 1.12.1

       A Response datagram's Response Code is read only where its Length holds
       it (:issue:`3783`).

    """

    #: Type.
    type: 'Enum_BAPType' = EnumField(length=1, namespace=Enum_BAPType)
    #: Identifier.
    identifier: 'int' = UInt8Field()
    #: Length, of the fixed fields, the Response Code and the options.
    length: 'int' = UInt16Field()
    #: Response Code, of a Response datagram whose Length holds it.
    response_code: 'Enum_BAPResponseCode' = ConditionalField(
        EnumField(length=1, namespace=Enum_BAPResponseCode),
        # NOTE: The octets past the Length are padding (RFC 2125 Section 5.5), not a Response Code (#3783).
        lambda pkt: pkt['type'] in PPP_BAP_RESPONSES and pkt['length'] >= 5,
    )
    #: BAP Datagram Options.
    options: 'list[Option]' = OptionListField(
        length=lambda pkt: max(pkt['length'] - (5 if pkt['type'] in PPP_BAP_RESPONSES else 4), 0),
        item_type=SchemaField(schema=Option),
    )

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_BAPType | int', identifier: 'int', length: 'int',  # pylint: disable=redefined-builtin
                     response_code: 'Optional[Enum_BAPResponseCode | int]', options: 'list[Option]') -> 'None': ...


@schema_final
class LinkQualityReport(ControlPacket, code=Enum_Protocol.Link_Quality_Report):
    """Header schema for a Link-Quality-Report packet (:rfc:`1989#section-2.6`).

    It has no Length field: its fields fill 48 octets, and the octets past them
    are padding.

    .. versionadded:: 1.12.0

    """

    __fixed__ = PPP_LQR_LENGTH

    #: Magic-Number.
    magic_number: 'int' = UInt32Field()
    #: LastOutLQRs.
    last_out_lqrs: 'int' = UInt32Field()
    #: LastOutPackets.
    last_out_packets: 'int' = UInt32Field()
    #: LastOutOctets.
    last_out_octets: 'int' = UInt32Field()
    #: PeerInLQRs.
    peer_in_lqrs: 'int' = UInt32Field()
    #: PeerInPackets.
    peer_in_packets: 'int' = UInt32Field()
    #: PeerInDiscards.
    peer_in_discards: 'int' = UInt32Field()
    #: PeerInErrors.
    peer_in_errors: 'int' = UInt32Field()
    #: PeerInOctets.
    peer_in_octets: 'int' = UInt32Field()
    #: PeerOutLQRs.
    peer_out_lqrs: 'int' = UInt32Field()
    #: PeerOutPackets.
    peer_out_packets: 'int' = UInt32Field()
    #: PeerOutOctets.
    peer_out_octets: 'int' = UInt32Field()

    if TYPE_CHECKING:
        def __init__(self, magic_number: 'int', last_out_lqrs: 'int', last_out_packets: 'int',
                     last_out_octets: 'int', peer_in_lqrs: 'int', peer_in_packets: 'int',
                     peer_in_discards: 'int', peer_in_errors: 'int', peer_in_octets: 'int',
                     peer_out_lqrs: 'int', peer_out_packets: 'int', peer_out_octets: 'int') -> 'None': ...
