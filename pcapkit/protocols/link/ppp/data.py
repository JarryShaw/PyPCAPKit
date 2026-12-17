# -*- coding: utf-8 -*-
"""data models for Point-to-Point Protocol"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data, Protocol

if TYPE_CHECKING:
    from typing import Optional, Union

    from pcapkit.const.ppp.atcp_option import ATCPOption as Enum_ATCPOption
    from pcapkit.const.ppp.bacp_option import BACPOption as Enum_BACPOption
    from pcapkit.const.ppp.bap_option import BAPOption as Enum_BAPOption
    from pcapkit.const.ppp.bap_response_code import BAPResponseCode as Enum_BAPResponseCode
    from pcapkit.const.ppp.bap_type import BAPType as Enum_BAPType
    from pcapkit.const.ppp.bcp_option import BCPOption as Enum_BCPOption
    from pcapkit.const.ppp.bvcp_option import BVCPOption as Enum_BVCPOption
    from pcapkit.const.ppp.cbcp_code import CBCPCode as Enum_CBCPCode
    from pcapkit.const.ppp.cbcp_option import CBCPOption as Enum_CBCPOption
    from pcapkit.const.ppp.ccp_option import CCPOption as Enum_CCPOption
    from pcapkit.const.ppp.code import Code as Enum_Code
    from pcapkit.const.ppp.ecp_option import ECPOption as Enum_ECPOption
    from pcapkit.const.ppp.ipxcp_option import IPXCPOption as Enum_IPXCPOption
    from pcapkit.const.ppp.nbfcp_option import NBFCPOption as Enum_NBFCPOption
    from pcapkit.const.ppp.osinlcp_option import OSINLCPOption as Enum_OSINLCPOption
    from pcapkit.const.ppp.pppmuxcp_option import PPPMuxCPOption as Enum_PPPMuxCPOption
    from pcapkit.const.ppp.protocol import Protocol as Enum_Protocol
    from pcapkit.const.ppp.sdcp_option import SDCPOption as Enum_SDCPOption
    from pcapkit.const.ppp.tncp_option import TNCPOption as Enum_TNCPOption

    #: Type of an option, by the enumeration of the protocol carrying it; a plain
    #: :obj:`int` for those of XNSCP, DNCP, SNACP and MPLSCP, which define none,
    #: and of VSNCP, whose vendor does.
    OptionType = Union[Enum_OSINLCPOption, Enum_ATCPOption, Enum_IPXCPOption, Enum_BCPOption,
                       Enum_BVCPOption, Enum_NBFCPOption, Enum_SDCPOption, Enum_PPPMuxCPOption,
                       Enum_TNCPOption, Enum_CCPOption, Enum_ECPOption, Enum_CBCPOption,
                       Enum_BACPOption, Enum_BAPOption, int]

__all__ = [
    'PPP', 'MultilinkHeader',
    'ControlPacket', 'LCPFormatPacket', 'VSNCPPacket', 'CBCPPacket', 'BAPPacket', 'LinkQualityReport',
    'Option',
]


@info_final
class MultilinkHeader(Data):
    """Data model for the Multilink header of a fragment (:rfc:`1990#section-3`).

    .. versionadded:: 1.12.0

    """

    #: Beginning fragment bit.
    begin: 'bool'
    #: Ending fragment bit.
    end: 'bool'
    #: Reserved bits.
    reserved: 'int'
    #: Sequence number.
    sequence: 'int'
    #: Whether the header is in the short sequence number format, as a
    #: :class:`~pcapkit.protocols.link.ppp.protocol.PPPContext` names it.
    short_sequence: 'bool'

    if TYPE_CHECKING:
        def __init__(self, begin: 'bool', end: 'bool', reserved: 'int', sequence: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     short_sequence: 'bool') -> 'None': ...


@info_final
class ControlPacket(Data):
    """Data model for a PPP control packet, read at header level."""

    #: Code.
    code: 'int'
    #: Identifier.
    identifier: 'int'
    #: Length, of the fixed fields and the data.
    length: 'int'
    #: Data, the options or message the code carries.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, code: 'int', identifier: 'int', length: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Option(Data):
    """Data model for a Configuration Option, a BAP Datagram Option or a CBCP
    Callback Configuration Option.

    .. versionadded:: 1.12.0

    """

    #: Type.
    type: 'OptionType'
    #: Length, of the Type, Length and Data fields.
    length: 'int'
    #: Data.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'OptionType', length: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin


@info_final
class LCPFormatPacket(Data):
    """Data model for a packet of a control protocol in LCP's packet format.

    .. versionadded:: 1.12.0

    """

    #: Code.
    code: 'Enum_Code'
    #: Identifier.
    identifier: 'int'
    #: Length, of the fixed fields and the options or data.
    length: 'int'
    #: Configuration Options of a Configure packet; :data:`None` for any other Code.
    options: 'Optional[tuple[Option, ...]]'
    #: Data of a packet of any other Code; :data:`None` for a Configure packet.
    data: 'Optional[bytes]'

    if TYPE_CHECKING:
        def __init__(self, code: 'Enum_Code', identifier: 'int', length: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     options: 'Optional[tuple[Option, ...]]', data: 'Optional[bytes]') -> 'None': ...


@info_final
class VSNCPPacket(Data):
    """Data model for a Vendor-Specific Network Control Protocol packet.

    .. versionadded:: 1.13.0

    """

    #: Code.
    code: 'Enum_Code'
    #: Identifier.
    identifier: 'int'
    #: Length, of the fixed fields, the OUI and the options or data.
    length: 'int'
    #: OUI, of the vendor defining the options or data; :data:`None` where the
    #: Length leaves it out, in a capture cut short.
    oui: 'Optional[int]'
    #: Configuration Options of a Configure packet; :data:`None` for any other Code.
    options: 'Optional[tuple[Option, ...]]'
    #: Data of a packet of any other Code; :data:`None` for a Configure packet.
    data: 'Optional[bytes]'

    if TYPE_CHECKING:
        def __init__(self, code: 'Enum_Code', identifier: 'int', length: 'int', oui: 'Optional[int]',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     options: 'Optional[tuple[Option, ...]]', data: 'Optional[bytes]') -> 'None': ...


@info_final
class CBCPPacket(Data):
    """Data model for a Callback Control Protocol packet.

    .. versionadded:: 1.13.0

    """

    #: Code.
    code: 'Enum_CBCPCode'
    #: Identifier.
    identifier: 'int'
    #: Length, of the fixed fields and the options or data.
    length: 'int'
    #: Callback Configuration Options of a packet of a Code CBCP defines;
    #: :data:`None` for any other Code.
    options: 'Optional[tuple[Option, ...]]'
    #: Data of a packet of any other Code; :data:`None` for one CBCP defines.
    data: 'Optional[bytes]'

    if TYPE_CHECKING:
        def __init__(self, code: 'Enum_CBCPCode', identifier: 'int', length: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     options: 'Optional[tuple[Option, ...]]', data: 'Optional[bytes]') -> 'None': ...


@info_final
class BAPPacket(Data):
    """Data model for a Bandwidth Allocation Protocol datagram.

    .. versionadded:: 1.12.0

    """

    #: Type.
    type: 'Enum_BAPType'
    #: Identifier.
    identifier: 'int'
    #: Length, of the fixed fields, the Response Code and the options.
    length: 'int'
    #: Response Code of a Response datagram; :data:`None` for a Request or an
    #: Indication.
    response_code: 'Optional[Enum_BAPResponseCode]'
    #: BAP Datagram Options.
    options: 'tuple[Option, ...]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_BAPType', identifier: 'int', length: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin
                     response_code: 'Optional[Enum_BAPResponseCode]', options: 'tuple[Option, ...]') -> 'None': ...


@info_final
class LinkQualityReport(Data):
    """Data model for a Link-Quality-Report packet.

    .. versionadded:: 1.12.0

    """

    #: Magic-Number.
    magic_number: 'int'
    #: LastOutLQRs.
    last_out_lqrs: 'int'
    #: LastOutPackets.
    last_out_packets: 'int'
    #: LastOutOctets.
    last_out_octets: 'int'
    #: PeerInLQRs.
    peer_in_lqrs: 'int'
    #: PeerInPackets.
    peer_in_packets: 'int'
    #: PeerInDiscards.
    peer_in_discards: 'int'
    #: PeerInErrors.
    peer_in_errors: 'int'
    #: PeerInOctets.
    peer_in_octets: 'int'
    #: PeerOutLQRs.
    peer_out_lqrs: 'int'
    #: PeerOutPackets.
    peer_out_packets: 'int'
    #: PeerOutOctets.
    peer_out_octets: 'int'

    if TYPE_CHECKING:
        def __init__(self, magic_number: 'int', last_out_lqrs: 'int', last_out_packets: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     last_out_octets: 'int', peer_in_lqrs: 'int', peer_in_packets: 'int',
                     peer_in_discards: 'int', peer_in_errors: 'int', peer_in_octets: 'int',
                     peer_out_lqrs: 'int', peer_out_packets: 'int', peer_out_octets: 'int') -> 'None': ...


@info_final
class PPP(Protocol):
    """Data model for PPP frames."""

    #: Address field, :data:`None` under Address-and-Control-Field-Compression.
    address: 'Optional[int]'
    #: Control field, :data:`None` under Address-and-Control-Field-Compression.
    control: 'Optional[int]'
    #: Protocol field.
    protocol: 'Enum_Protocol'
    #: Whether the Protocol field is one octet, under Protocol-Field-Compression.
    pfc: 'bool'
    #: Multilink header, of a Multilink fragment; :data:`None` otherwise.
    multilink: 'Optional[MultilinkHeader]'
    #: Control packet, for a protocol number whose packets are read as one;
    #: :data:`None` otherwise.
    control_packet: 'Optional[ControlPacket | LCPFormatPacket | VSNCPPacket | CBCPPacket | BAPPacket | LinkQualityReport]'  # pylint: disable=line-too-long

    if TYPE_CHECKING:
        def __init__(self, address: 'Optional[int]', control: 'Optional[int]', protocol: 'Enum_Protocol',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     pfc: 'bool', multilink: 'Optional[MultilinkHeader]',
                     control_packet: 'Optional[ControlPacket | LCPFormatPacket | VSNCPPacket | CBCPPacket | BAPPacket | LinkQualityReport]') -> 'None': ...
