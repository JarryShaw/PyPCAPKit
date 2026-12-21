# -*- coding: utf-8 -*-
"""data model for ICMPv6 protocol"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data, Protocol
from pcapkit.protocols.internet.icmp.data import MobilityMessage

if TYPE_CHECKING:
    from ipaddress import IPv4Address, IPv6Address
    from typing import Optional

    from typing_extensions import Literal

    from pcapkit.const.icmp.mobility_subtype import MobilitySubtype as Enum_MobilitySubtype
    from pcapkit.const.icmpv6.aro_status import AROStatus as Enum_AROStatus
    from pcapkit.const.icmpv6.duplicate_address_confirmation_code_suffix import \
        DuplicateAddressConfirmationCodeSuffix as Enum_DuplicateAddressConfirmationCodeSuffix
    from pcapkit.const.icmpv6.duplicate_address_request_code_suffix import \
        DuplicateAddressRequestCodeSuffix as Enum_DuplicateAddressRequestCodeSuffix
    from pcapkit.const.icmpv6.fmipv6_message_type import FMIPv6MessageType as Enum_FMIPv6MessageType
    from pcapkit.const.icmpv6.nd_option import NDOption as Enum_NDOption
    from pcapkit.const.icmpv6.p_field import PField as Enum_PField
    from pcapkit.const.icmpv6.qtype import Qtype as Enum_Qtype
    from pcapkit.const.icmpv6.router_preference import RouterPreference as Enum_RouterPreference
    from pcapkit.const.icmpv6.type import Type as Enum_Type
    from pcapkit.const.igmp.record_type import RecordType as Enum_RecordType
    from pcapkit.const.ipv6.seed_id import SeedID
    from pcapkit.const.mh.cga_extension import CGAExtension as Enum_CGAExtension
    from pcapkit.corekit.checksum.internet import ChecksumStatus
    from pcapkit.corekit.infoclass import OrderedMultiInfo
    from pcapkit.corekit.multidict import OrderedMultiDict
    from pcapkit.protocols.internet.icmp.data import Extension

__all__ = [
    'ICMPv6',

    'Unknown', 'DestinationUnreachable', 'PacketTooBig', 'TimeExceeded',
    'ParameterProblem', 'Echo', 'MLDv1', 'MLDv2Query', 'MLDv2Report',
    'RouterSolicitation', 'RouterAdvertisement', 'NeighborSolicitation', 'NeighborAdvertisement',
    'Redirect', 'RouterRenumbering', 'NodeInformationQuery', 'NodeInformationResponse',
    'InverseNeighborDiscovery', 'HomeAgentAddressDiscoveryRequest',
    'HomeAgentAddressDiscoveryReply', 'MobilePrefixSolicitation', 'MobilePrefixAdvertisement',
    'CertificationPathSolicitation', 'CertificationPathAdvertisement', 'ExperimentalMobility',
    'MulticastRouterAdvertisement',
    'MulticastRouterDiscovery', 'FMIPv6', 'ILNPv6LocatorUpdate', 'DuplicateAddressRequest',
    'DuplicateAddressConfirmation', 'MPLControlMessage', 'ExtendedEchoRequest', 'ExtendedEchoReply',

    'UsePrefixPart', 'PrefixControlOperation', 'MatchReport',
    'MulticastAddressRecord', 'NodeName', 'NodeAddress', 'FMIPv6Message', 'ILNPLocator', 'MPLSeedInfo',

    'NDOption', 'UnknownOption', 'LinkLayerAddressOption', 'PrefixInformationOption',
    'RedirectedHeaderOption', 'MTUOption', 'AdvertisementIntervalOption',
    'HomeAgentInformationOption', 'AddressListOption', 'CGAOption', 'SignatureOption', 'TimestampOption',
    'NonceOption', 'TrustAnchorOption', 'CertificateOption', 'RouteInformationOption', 'RDNSSOption',
    'RAFlagsExtensionOption', 'DNSSLOption', 'AddressRegistrationOption', 'SixLoWPANContextOption',
    'AuthoritativeBorderRouterOption', 'SixLoWPANCapabilityIndicationOption', 'CaptivePortalOption',
    'PREF64Option', 'CryptoIDParametersOption', 'NDPSignatureOption',

    'CGAExtension', 'CGAParameters', 'CompressedName', 'RawName',
]


class ICMPv6(Protocol):
    """Data model for ICMPv6 protocol.

    The fields below are the only ones every ICMPv6 message shares
    (:rfc:`4443`); what follows them is read entirely differently depending
    on :attr:`type`, which is why each message kind below adds its own
    fields rather than this base class growing a union of them all.

    """

    #: ICMPv6 type.
    type: 'Enum_Type'
    #: ICMPv6 code. Left untyped as a bare :obj:`int` here because its
    #: meaning is entirely :attr:`type`-dependent; each subclass below
    #: documents which registry (if any) its own ``code`` values are drawn
    #: from.
    code: 'int'
    #: Checksum.
    checksum: 'bytes'
    #: Message length, in octets, header included. ICMPv6 messages carry no
    #: length field of their own -- this is simply how many octets
    #: :meth:`ICMPv6.read <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6.read>`
    #: was handed, kept here so the whole message can be told apart from a
    #: truncated capture.
    length: 'int'

    if TYPE_CHECKING:
        #: Outcome of verifying :attr:`checksum`, present only when
        #: the enclosing IPv6 layer verified it
        #: under :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY`.
        checksum_status: 'ChecksumStatus'


@info_final
class Unknown(ICMPv6):
    """Data model for ICMPv6 packet of unknown type.

    ``code`` carries no :mod:`pcapkit.const` registry for a type this
    package does not recognise, so it is read as a bare :obj:`int`.

    """

    #: Message body, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long


@info_final
class DestinationUnreachable(ICMPv6):
    """Data model for ICMPv6 Destination Unreachable message (type 1).

    .. seealso::

       :class:`pcapkit.const.icmpv6.destination_unreachable_code.DestinationUnreachableCode`

    .. versionchanged:: 1.13.0

       ``unused`` holds only the last three octets of the second word, as
       :rfc:`4884#section-4.4` lays the word out. New required fields
       ``datagram_length``, its first octet, and ``extension``, the ICMP
       Extension Structure after the original datagram field (:issue:`3750`).

    """

    #: Length attribute, in 64-bit words, of the original datagram field
    #: (:rfc:`4884#section-4.4`), as captured; a zero says no extension
    #: structure follows (:rfc:`4884#section-5.4`).
    datagram_length: 'int'
    #: Unused, the last three octets of the second word, as captured.
    unused: 'bytes'
    #: Original datagram field, as much of the invoking packet as fits the
    #: minimum IPv6 MTU (:rfc:`4443#section-3.1`), as captured.
    data: 'bytes'
    #: ICMP Extension Structure after the original datagram field.
    extension: 'Optional[Extension]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     datagram_length: 'int', unused: 'bytes', data: 'bytes',  # pylint: disable=unused-argument
                     extension: 'Optional[Extension]') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class PacketTooBig(ICMPv6):
    """Data model for ICMPv6 Packet Too Big message (type 2).

    ``code`` is always ``0`` (:rfc:`4443#section-3.2`), so it is read as a
    bare :obj:`int` rather than typed against a registry of one member.

    """

    #: MTU of the link that could not forward the invoking packet.
    mtu: 'int'
    #: As much of the invoking packet as fits the minimum IPv6 MTU, per
    #: :rfc:`4443#section-3.2`, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     mtu: 'int', data: 'bytes') -> 'None': ...


@info_final
class TimeExceeded(ICMPv6):
    """Data model for ICMPv6 Time Exceeded message (type 3).

    .. seealso::

       :class:`pcapkit.const.icmpv6.time_exceeded_code.TimeExceededCode`

    .. versionchanged:: 1.13.0

       ``unused`` holds only the last three octets of the second word, as
       :rfc:`4884#section-4.5` lays the word out. New required fields
       ``datagram_length``, its first octet, and ``extension``, the ICMP
       Extension Structure after the original datagram field (:issue:`3750`).

    """

    #: Length attribute, in 64-bit words, of the original datagram field
    #: (:rfc:`4884#section-4.5`), as captured; a zero says no extension
    #: structure follows (:rfc:`4884#section-5.4`).
    datagram_length: 'int'
    #: Unused, the last three octets of the second word, as captured.
    unused: 'bytes'
    #: Original datagram field, as much of the invoking packet as fits the
    #: minimum IPv6 MTU (:rfc:`4443#section-3.3`), as captured.
    data: 'bytes'
    #: ICMP Extension Structure after the original datagram field.
    extension: 'Optional[Extension]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     datagram_length: 'int', unused: 'bytes', data: 'bytes',  # pylint: disable=unused-argument
                     extension: 'Optional[Extension]') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class ParameterProblem(ICMPv6):
    """Data model for ICMPv6 Parameter Problem message (type 4).

    .. seealso::

       :class:`pcapkit.const.icmpv6.parameter_problem_code.ParameterProblemCode`

    """

    #: Pointer, identifying the octet offset within the invoking packet
    #: where the error was detected (:rfc:`4443#section-3.4`).
    pointer: 'int'
    #: As much of the invoking packet as fits the minimum IPv6 MTU, per
    #: :rfc:`4443#section-3.4`, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     pointer: 'int', data: 'bytes') -> 'None': ...


@info_final
class Echo(ICMPv6):
    """Data model for ICMPv6 Echo Request/Reply message (types 128 and 129).

    ``code`` is always ``0`` for both types (:rfc:`4443#section-4.1`,
    :rfc:`4443#section-4.2`), so it is read as a bare :obj:`int` rather than
    typed against a registry of one member.

    """

    #: Identifier.
    id: 'int'
    #: Sequence number.
    seq: 'int'
    #: Data, echoed back verbatim by a reply to the same identifier and
    #: sequence number.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     id: 'int', seq: 'int', data: 'bytes') -> 'None': ...


@info_final
class MLDv1(ICMPv6):
    """Data model for an MLDv1 message (:rfc:`2710#section-3`).

    A Multicast Listener Query (type 130) of fewer than 28 octets
    (:rfc:`9777#section-8.1`), a Multicast Listener Report (131) or a Multicast
    Listener Done (132). ``code`` is zero on the wire and ignored
    (:rfc:`2710#section-3.2`).

    .. versionadded:: 1.7.0

    """

    #: MLD version, always ``1``. It is on no octet; it names the version the
    #: message was read as, which a Query is rebuilt by.
    version: 'Literal[1]'
    #: Maximum Response Delay, in milliseconds (:rfc:`2710#section-3.4`); zero
    #: but in a Query.
    max_resp_delay: 'int'
    #: Reserved (:rfc:`2710#section-3.5`), as captured.
    reserved: 'bytes'
    #: Multicast address (:rfc:`2710#section-3.6`), ``::`` on a General Query
    #: and else the address queried, reported or left.
    multicast_address: 'IPv6Address'
    #: Octets past the 24 :rfc:`2710#section-3` defines, as captured; empty for
    #: a conformant sender.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     version: 'Literal[1]', max_resp_delay: 'int', reserved: 'bytes',
                     multicast_address: 'IPv6Address', data: 'bytes') -> 'None': ...


@info_final
class MLDv2Query(ICMPv6):
    """Data model for an MLDv2 Multicast Listener Query (:rfc:`9777#section-5.1`).

    A Query (type 130) of 28 or more octets (:rfc:`9777#section-8.1`). ``code`` is
    zero on the wire and ignored (:rfc:`9777#section-5.1.1`).

    .. versionadded:: 1.7.0

    """

    #: MLD version, always ``2``; see :attr:`MLDv1.version`.
    version: 'Literal[2]'
    #: Maximum Response Code, as on the wire.
    max_resp_code: 'int'
    #: Maximum Response Delay, in milliseconds, decoded from
    #: :attr:`max_resp_code`: literal below 32768, else ``(mant | 0x1000) <<
    #: (exp + 3)`` (:rfc:`9777#section-5.1.3`).
    max_resp_delay: 'int'
    #: Reserved (:rfc:`9777#section-5.1.4`), as captured.
    reserved: 'bytes'
    #: Multicast address, ``::`` on a General Query and else the address
    #: queried (:rfc:`9777#section-5.1.5`).
    multicast_address: 'IPv6Address'
    #: Flags, the 4 high-order bits of the octet holding :attr:`s_flag`
    #: (:rfc:`9777#section-5.1.6`), as captured.
    flags: 'int'
    #: Suppress Router-Side Processing flag (:rfc:`9777#section-5.1.7`).
    s_flag: 'bool'
    #: Querier's Robustness Variable (:rfc:`9777#section-5.1.8`).
    qrv: 'int'
    #: Querier's Query Interval Code, as on the wire.
    qqic: 'int'
    #: Querier's Query Interval, in seconds, decoded from :attr:`qqic`
    #: (:rfc:`9777#section-5.1.9`).
    qqi: 'int'
    #: Number of source addresses, as on the wire (:rfc:`9777#section-5.1.10`);
    #: more than :attr:`sources` holds where the data or the message ends
    #: inside them.
    num_sources: 'int'
    #: Source addresses (:rfc:`9777#section-5.1.11`).
    sources: 'tuple[IPv6Address, ...]'
    #: Additional data (:rfc:`9777#section-5.1.12`), as captured; empty for a
    #: conformant sender, and the octets of a source the message ends inside
    #: where :attr:`num_sources` runs past it (:issue:`3418`).
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     version: 'Literal[2]', max_resp_code: 'int', max_resp_delay: 'int', reserved: 'bytes',
                     multicast_address: 'IPv6Address', flags: 'int', s_flag: 'bool', qrv: 'int',
                     qqic: 'int', qqi: 'int', num_sources: 'int', sources: 'tuple[IPv6Address, ...]',
                     data: 'bytes') -> 'None': ...


@info_final
class MulticastAddressRecord(Data):
    """Data model for an MLDv2 multicast address record (:rfc:`9777#section-5.2`).

    .. versionadded:: 1.7.0

    """

    #: Record type (:rfc:`9777#section-5.2.13`).
    record_type: 'Enum_RecordType'
    #: Auxiliary data length, in 32-bit words (:rfc:`9777#section-5.2.7`), or
    #: in octets under :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'``
    #: (:issue:`3435`).
    aux_data_len: 'int'
    #: Number of source addresses, as on the wire (:rfc:`9777#section-5.2.8`);
    #: more than :attr:`sources` holds where the data or the message ends
    #: inside them.
    num_sources: 'int'
    #: Multicast address the record pertains to.
    multicast_address: 'IPv6Address'
    #: Source addresses (:rfc:`9777#section-5.2.10`).
    sources: 'tuple[IPv6Address, ...]'
    #: Auxiliary data (:rfc:`9777#section-5.2.11`), as captured; empty for an
    #: MLDv2 sender, and where the message ends inside :attr:`sources`, but
    #: under :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'``
    #: (:issue:`3433`).
    aux_data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, record_type: 'Enum_RecordType', aux_data_len: 'int', num_sources: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called
                     multicast_address: 'IPv6Address', sources: 'tuple[IPv6Address, ...]',
                     aux_data: 'bytes') -> 'None': ...


@info_final
class MLDv2Report(ICMPv6):
    """Data model for an MLDv2 Version 2 Multicast Listener Report (:rfc:`9777#section-5.2`).

    A Report is type 143, and its ``code`` the Reserved octet
    (:rfc:`9777#section-5.2.1`).

    .. versionadded:: 1.7.0

    """

    #: MLD version, always ``2``; see :attr:`MLDv1.version`.
    version: 'Literal[2]'
    #: Flags (:rfc:`9777#section-5.2.3`), as captured.
    flags: 'int'
    #: Number of multicast address records, as on the wire.
    num_records: 'int'
    #: Multicast address records (:rfc:`9777#section-5.2.5`), at most
    #: :attr:`num_records`.
    records: 'tuple[MulticastAddressRecord, ...]'
    #: Additional data (:rfc:`9777#section-5.2.12`), the octets past the
    #: records as captured, empty for a conformant sender. Inside a frame they
    #: hold the octets of a record counted whose first 20 octets the message
    #: ends inside (:issue:`3434`), and those of a source the message ends inside
    #: where a record's :attr:`~MulticastAddressRecord.num_sources` runs past
    #: it (:issue:`3433`), under :data:`~pcapkit.utilities.config.MIMIC`
    #: ``'scapy'`` past its Auxiliary Data (:issue:`3414`).
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     version: 'Literal[2]', flags: 'int', num_records: 'int',
                     records: 'tuple[MulticastAddressRecord, ...]', data: 'bytes') -> 'None': ...


@info_final
class RouterSolicitation(ICMPv6):
    """Data model for a Router Solicitation (type 133, :rfc:`4861#section-4.1`).

    .. versionadded:: 1.9.0

    """

    #: Reserved, as captured.
    reserved: 'bytes'
    #: Options (:rfc:`4861#section-4.6`).
    options: 'OrderedMultiInfo[Enum_NDOption, NDOption]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     reserved: 'bytes', options: 'OrderedMultiDict[Enum_NDOption, NDOption]') -> 'None': ...


@info_final
class RouterAdvertisement(ICMPv6):
    """Data model for a Router Advertisement (type 134, :rfc:`4861#section-4.2`).

    Its flags are those IANA's Router Advertisement Flags assigns to the octet
    (:rfc:`5175#section-3`).

    .. versionadded:: 1.9.0

    """

    #: Current hop limit, zero for unspecified.
    cur_hop_limit: 'int'
    #: Managed Address Configuration flag (:rfc:`4861#section-4.2`).
    m_flag: 'bool'
    #: Other Configuration flag (:rfc:`4861#section-4.2`).
    o_flag: 'bool'
    #: Mobile IPv6 Home Agent flag (:rfc:`6275#section-7.1`).
    h_flag: 'bool'
    #: Default Router Preference (:rfc:`4191#section-2.2`).
    prf: 'Enum_RouterPreference'
    #: Neighbor Discovery Proxy flag (:rfc:`4389#section-4.1.3.3`).
    p_flag: 'bool'
    #: SNAC Router flag.
    s_flag: 'bool'
    #: Reserved, the octet's last bit, as captured.
    reserved: 'int'
    #: Router lifetime, in seconds; zero for no default router.
    router_lifetime: 'int'
    #: Reachable time, in milliseconds; zero for unspecified.
    reachable_time: 'int'
    #: Retransmission timer, in milliseconds; zero for unspecified.
    retrans_timer: 'int'
    #: Options (:rfc:`4861#section-4.6`).
    options: 'OrderedMultiInfo[Enum_NDOption, NDOption]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     cur_hop_limit: 'int', m_flag: 'bool', o_flag: 'bool', h_flag: 'bool',
                     prf: 'Enum_RouterPreference', p_flag: 'bool', s_flag: 'bool', reserved: 'int',
                     router_lifetime: 'int', reachable_time: 'int', retrans_timer: 'int',
                     options: 'OrderedMultiDict[Enum_NDOption, NDOption]') -> 'None': ...


@info_final
class NeighborSolicitation(ICMPv6):
    """Data model for a Neighbor Solicitation (type 135, :rfc:`4861#section-4.3`).

    .. versionadded:: 1.9.0

    """

    #: Reserved, as captured.
    reserved: 'bytes'
    #: Target address.
    target_address: 'IPv6Address'
    #: Options (:rfc:`4861#section-4.6`).
    options: 'OrderedMultiInfo[Enum_NDOption, NDOption]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     reserved: 'bytes', target_address: 'IPv6Address',
                     options: 'OrderedMultiDict[Enum_NDOption, NDOption]') -> 'None': ...


@info_final
class NeighborAdvertisement(ICMPv6):
    """Data model for a Neighbor Advertisement (type 136, :rfc:`4861#section-4.4`).

    .. versionadded:: 1.9.0

    """

    #: Router flag.
    r_flag: 'bool'
    #: Solicited flag.
    s_flag: 'bool'
    #: Override flag.
    o_flag: 'bool'
    #: Reserved, the 29 bits after the flags, as captured.
    reserved: 'int'
    #: Target address.
    target_address: 'IPv6Address'
    #: Options (:rfc:`4861#section-4.6`).
    options: 'OrderedMultiInfo[Enum_NDOption, NDOption]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     r_flag: 'bool', s_flag: 'bool', o_flag: 'bool', reserved: 'int',
                     target_address: 'IPv6Address',
                     options: 'OrderedMultiDict[Enum_NDOption, NDOption]') -> 'None': ...


@info_final
class Redirect(ICMPv6):
    """Data model for a Redirect (type 137, :rfc:`4861#section-4.5`).

    .. versionadded:: 1.9.0

    """

    #: Reserved, as captured.
    reserved: 'bytes'
    #: Target address, the better first hop.
    target_address: 'IPv6Address'
    #: Destination address, the one redirected.
    destination_address: 'IPv6Address'
    #: Options (:rfc:`4861#section-4.6`).
    options: 'OrderedMultiInfo[Enum_NDOption, NDOption]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     reserved: 'bytes', target_address: 'IPv6Address', destination_address: 'IPv6Address',
                     options: 'OrderedMultiDict[Enum_NDOption, NDOption]') -> 'None': ...


@info_final
class UsePrefixPart(Data):
    """Data model for a Use-Prefix Part of a Prefix Control Operation (:rfc:`2894#section-3.2.1.2`).

    .. versionadded:: 1.13.0

    """

    #: UseLen, the initial bits of :attr:`use_prefix` the New Prefix takes.
    use_len: 'int'
    #: KeepLen, the bits of the Matched Prefix it keeps after them.
    keep_len: 'int'
    #: FlagMask, the Prefix Information flags :attr:`ra_flags` sets.
    flag_mask: 'int'
    #: RAFlags, the values it sets them to.
    ra_flags: 'int'
    #: Valid Lifetime, in seconds.
    valid_lifetime: 'int'
    #: Preferred Lifetime, in seconds.
    preferred_lifetime: 'int'
    #: V flag, the valid lifetime decremented in real time.
    v_flag: 'bool'
    #: P flag, the preferred lifetime decremented in real time.
    p_flag: 'bool'
    #: reserved, the 30 bits after the flags, as captured.
    reserved: 'int'
    #: UsePrefix.
    use_prefix: 'IPv6Address'

    if TYPE_CHECKING:
        def __init__(self, use_len: 'int', keep_len: 'int', flag_mask: 'int', ra_flags: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,line-too-long
                     valid_lifetime: 'int', preferred_lifetime: 'int', v_flag: 'bool', p_flag: 'bool',  # pylint: disable=unused-argument
                     reserved: 'int', use_prefix: 'IPv6Address') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class PrefixControlOperation(Data):
    """Data model for a Prefix Control Operation of a Router Renumbering message (:rfc:`2894#section-3.2.1`).

    The fields of its Match-Prefix Part (:rfc:`2894#section-3.2.1.1`), then
    its Use-Prefix Parts.

    .. versionadded:: 1.13.0

    """

    #: OpCode, 1 for ADD, 2 for CHANGE and 3 for SET-GLOBAL.
    opcode: 'int'
    #: OpLength, the operation's length in units of 8 octets.
    oplength: 'int'
    #: Ordinal.
    ordinal: 'int'
    #: MatchLen, the initial bits of :attr:`match_prefix` significant in
    #: matching.
    match_len: 'int'
    #: MinLen, the shortest configured prefix eligible for matching.
    min_len: 'int'
    #: MaxLen, the longest configured prefix eligible for matching.
    max_len: 'int'
    #: reserved, as captured.
    reserved: 'bytes'
    #: MatchPrefix.
    match_prefix: 'IPv6Address'
    #: Use-Prefix Parts.
    use_prefixes: 'tuple[UsePrefixPart, ...]'
    #: Octets :attr:`oplength` counts past the whole Use-Prefix Parts, as
    #: captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, opcode: 'int', oplength: 'int', ordinal: 'int', match_len: 'int', min_len: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,line-too-long
                     max_len: 'int', reserved: 'bytes', match_prefix: 'IPv6Address',  # pylint: disable=unused-argument
                     use_prefixes: 'tuple[UsePrefixPart, ...]', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class MatchReport(Data):
    """Data model for a Match Report of a Router Renumbering Result message (:rfc:`2894#section-3.3`).

    .. versionadded:: 1.13.0

    """

    #: reserved, the 14 bits ahead of the flags, as captured.
    reserved: 'int'
    #: B flag, set where a field of the operation was out of bounds.
    b_flag: 'bool'
    #: F flag, set where a Use-Prefix Part of the operation was not honored.
    f_flag: 'bool'
    #: Ordinal, copied from the operation.
    ordinal: 'int'
    #: MatchedLen, the length of :attr:`matched_prefix`.
    matched_len: 'int'
    #: InterfaceIndex, the interface the prefix was configured on.
    interface_index: 'int'
    #: MatchedPrefix.
    matched_prefix: 'IPv6Address'

    if TYPE_CHECKING:
        def __init__(self, reserved: 'int', b_flag: 'bool', f_flag: 'bool', ordinal: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,line-too-long
                     matched_len: 'int', interface_index: 'int', matched_prefix: 'IPv6Address') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class RouterRenumbering(ICMPv6):
    """Data model for ICMPv6 Router Renumbering message (type 138).

    ``code`` is a :class:`~pcapkit.const.icmpv6.router_renumbering_code.RouterRenumberingCode`
    member: 0 for a Command, 1 for a Result and 255 for a Sequence Number Reset
    (:rfc:`2894#section-3.1`).

    .. versionadded:: 1.13.0

    """

    #: SequenceNumber.
    seq: 'int'
    #: SegmentNumber, telling apart the messages of one SequenceNumber.
    segment: 'int'
    #: T flag, a Test command.
    t_flag: 'bool'
    #: R flag, a Result requested.
    r_flag: 'bool'
    #: A flag, for all interfaces.
    a_flag: 'bool'
    #: S flag, site-specific.
    s_flag: 'bool'
    #: P flag, processed previously.
    p_flag: 'bool'
    #: res, the three bits after the flags, as captured.
    res: 'int'
    #: MaxDelay, in milliseconds.
    max_delay: 'int'
    #: reserved, as captured.
    reserved: 'bytes'
    #: Prefix Control Operations of a Command; none where they are not read,
    #: see
    #: :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_router_renumbering`.
    operations: 'tuple[PrefixControlOperation, ...]'
    #: Match Reports of a Result; none where they are not read.
    reports: 'tuple[MatchReport, ...]'
    #: Octets in place of the entries where they are not read, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     seq: 'int', segment: 'int', t_flag: 'bool', r_flag: 'bool', a_flag: 'bool', s_flag: 'bool',  # pylint: disable=unused-argument
                     p_flag: 'bool', res: 'int', max_delay: 'int', reserved: 'bytes',  # pylint: disable=unused-argument
                     operations: 'tuple[PrefixControlOperation, ...]', reports: 'tuple[MatchReport, ...]',  # pylint: disable=unused-argument
                     data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class NodeName(Data):
    """Data model for a name in a Node Information message (:rfc:`4620#section-4`).

    .. versionadded:: 1.13.0

    """

    #: Name in presentation form (:rfc:`1035#section-5.1`), with no trailing
    #: dot where it is single-component; :obj:`None` under
    #: :data:`~pcapkit.utilities.config.MIMIC` ``'wireshark'`` where its
    #: pointers loop or it is too long.
    name: 'Optional[str]'
    #: Every label of the name, the root's left out.
    labels: 'tuple[bytes, ...]'
    #: How many of :attr:`labels` are written in full.
    literal: 'int'
    #: Compression pointer ending the name, an offset from the Data field's
    #: first octet (:rfc:`4620#section-6.2`), or under ``'wireshark'`` from
    #: the name's own; :obj:`None` where the root label ends it.
    pointer: 'Optional[int]'
    #: Whether the name is fully qualified, not a single label followed by two
    #: zero-length labels.
    qualified: 'bool'

    if TYPE_CHECKING:
        def __init__(self, name: 'Optional[str]', labels: 'tuple[bytes, ...]', literal: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,line-too-long
                     pointer: 'Optional[int]', qualified: 'bool') -> 'None': ...


@info_final
class NodeAddress(Data):
    """Data model for an address of a Node Addresses or IPv4 Addresses Reply (:rfc:`4620#section-6.3`).

    .. versionadded:: 1.13.0

    """

    #: TTL, as captured.
    ttl: 'int'
    #: Address.
    address: 'IPv6Address | IPv4Address'

    if TYPE_CHECKING:
        def __init__(self, ttl: 'int', address: 'IPv6Address | IPv4Address') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,line-too-long


@info_final
class NodeInformationQuery(ICMPv6):
    """Data model for an ICMPv6 Node Information Query (type 139, :rfc:`4620#section-4`).

    ``code``, a :class:`~pcapkit.const.icmpv6.node_information_query_code.NodeInformationQueryCode`
    member, declares :attr:`subject`: an IPv6 address (0), a name or none (1),
    or an IPv4 address (2).

    .. versionadded:: 1.13.0

    """

    #: Qtype.
    qtype: 'Enum_Qtype'
    #: G flag (:rfc:`4620#section-6.3`); :obj:`None` where the Qtype defines
    #: none.
    g_flag: 'Optional[bool]'
    #: S flag (:rfc:`4620#section-6.3`), as :attr:`g_flag`.
    s_flag: 'Optional[bool]'
    #: L flag (:rfc:`4620#section-6.3`), as :attr:`g_flag`.
    l_flag: 'Optional[bool]'
    #: C flag (:rfc:`4620#section-6.3`), as :attr:`g_flag`.
    c_flag: 'Optional[bool]'
    #: A flag (:rfc:`4620#section-6.3`, :rfc:`4620#section-6.4`), as
    #: :attr:`g_flag`.
    a_flag: 'Optional[bool]'
    #: Flags the Qtype defines none for, in place, as captured.
    unused: 'int'
    #: Nonce.
    nonce: 'bytes'
    #: Subject, as ``code`` declares it; :obj:`None` where there is none or it
    #: is not decoded.
    subject: 'Optional[IPv6Address | IPv4Address | NodeName]'
    #: Octets past :attr:`subject`, or the Data field where it is
    #: :obj:`None`, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     qtype: 'Enum_Qtype', g_flag: 'Optional[bool]', s_flag: 'Optional[bool]',
                     l_flag: 'Optional[bool]', c_flag: 'Optional[bool]', a_flag: 'Optional[bool]', unused: 'int',
                     nonce: 'bytes', subject: 'Optional[IPv6Address | IPv4Address | NodeName]',
                     data: 'bytes') -> 'None': ...


@info_final
class NodeInformationResponse(ICMPv6):
    """Data model for an ICMPv6 Node Information Reply (type 140, :rfc:`4620#section-4`).

    The Qtype lays out the Data of a ``code`` 0 Reply, a successful one; that
    of a refusal (1) or of an unknown Qtype (2) is empty. ``code`` is a
    :class:`~pcapkit.const.icmpv6.node_information_response_code.NodeInformationResponseCode`
    member.

    .. versionadded:: 1.13.0

    """

    #: Qtype, copied from the Query.
    qtype: 'Enum_Qtype'
    #: G flag, see :attr:`NodeInformationQuery.g_flag`.
    g_flag: 'Optional[bool]'
    #: S flag, as :attr:`g_flag`.
    s_flag: 'Optional[bool]'
    #: L flag, as :attr:`g_flag`.
    l_flag: 'Optional[bool]'
    #: C flag, as :attr:`g_flag`.
    c_flag: 'Optional[bool]'
    #: A flag, as :attr:`g_flag`.
    a_flag: 'Optional[bool]'
    #: T flag (:rfc:`4620#section-6.3`, :rfc:`4620#section-6.4`), as
    #: :attr:`g_flag`.
    t_flag: 'Optional[bool]'
    #: Flags the Qtype defines none for, in place, as captured.
    unused: 'int'
    #: Nonce, copied from the Query.
    nonce: 'bytes'
    #: TTL of a Node Name Reply (:rfc:`4620#section-6.2`), as captured;
    #: :obj:`None` where there is none.
    ttl: 'Optional[int]'
    #: Names of a Node Name Reply.
    names: 'tuple[NodeName, ...]'
    #: Addresses of a Node Addresses or IPv4 Addresses Reply.
    addresses: 'tuple[NodeAddress, ...]'
    #: Octets past :attr:`names` or :attr:`addresses`, or the Data field where
    #: neither is decoded, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     qtype: 'Enum_Qtype', g_flag: 'Optional[bool]', s_flag: 'Optional[bool]',
                     l_flag: 'Optional[bool]', c_flag: 'Optional[bool]', a_flag: 'Optional[bool]',
                     t_flag: 'Optional[bool]', unused: 'int', nonce: 'bytes', ttl: 'Optional[int]',
                     names: 'tuple[NodeName, ...]', addresses: 'tuple[NodeAddress, ...]', data: 'bytes') -> 'None': ...


@info_final
class InverseNeighborDiscovery(ICMPv6):
    """Data model for an Inverse Neighbor Discovery message (:rfc:`3122#section-2`).

    A Solicitation (type 141, :rfc:`3122#section-2.1`) or an Advertisement
    (142, :rfc:`3122#section-2.2`).

    .. versionadded:: 1.10.0

    """

    #: Reserved, as captured.
    reserved: 'bytes'
    #: Options (:rfc:`4861#section-4.6`).
    options: 'OrderedMultiInfo[Enum_NDOption, NDOption]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     reserved: 'bytes', options: 'OrderedMultiDict[Enum_NDOption, NDOption]') -> 'None': ...


@info_final
class HomeAgentAddressDiscoveryRequest(ICMPv6):
    """Data model for a Home Agent Address Discovery Request (type 144, :rfc:`6275#section-6.5`).

    .. seealso::

       :class:`pcapkit.const.icmpv6.home_agent_address_discovery_request_code.HomeAgentAddressDiscoveryRequestCode`

    .. versionadded:: 1.13.0

    """

    #: Identifier.
    id: 'int'
    #: Mobile Router Support flag (:rfc:`3963#section-7.1`).
    r_flag: 'bool'
    #: Reserved, the 15 bits after the flag, as captured.
    reserved: 'int'
    #: Octets past the eight :rfc:`6275#section-6.5` defines, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     id: 'int', r_flag: 'bool', reserved: 'int', data: 'bytes') -> 'None': ...


@info_final
class HomeAgentAddressDiscoveryReply(ICMPv6):
    """Data model for a Home Agent Address Discovery Reply (type 145, :rfc:`6275#section-6.6`).

    .. seealso::

       :class:`pcapkit.const.icmpv6.home_agent_address_discovery_reply_code.HomeAgentAddressDiscoveryReplyCode`

    .. versionadded:: 1.13.0

    """

    #: Identifier.
    id: 'int'
    #: Mobile Router Support flag (:rfc:`3963#section-7.2`).
    r_flag: 'bool'
    #: Reserved, the 15 bits after the flag, as captured.
    reserved: 'int'
    #: Home Agent Addresses.
    addresses: 'tuple[IPv6Address, ...]'
    #: Octets past the whole addresses, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     id: 'int', r_flag: 'bool', reserved: 'int', addresses: 'tuple[IPv6Address, ...]',
                     data: 'bytes') -> 'None': ...


@info_final
class MobilePrefixSolicitation(ICMPv6):
    """Data model for a Mobile Prefix Solicitation (type 146, :rfc:`6275#section-6.7`).

    .. seealso::

       :class:`pcapkit.const.icmpv6.mobile_prefix_solicitation_code.MobilePrefixSolicitationCode`

    .. versionadded:: 1.13.0

    """

    #: Identifier.
    id: 'int'
    #: Reserved, as captured.
    reserved: 'bytes'
    #: Options (:rfc:`4861#section-4.6`), :data:`None` under ``wireshark`` and ``scapy``, as neither engine reads them.
    options: 'Optional[OrderedMultiInfo[Enum_NDOption, NDOption]]'
    #: Octets past :attr:`reserved` under ``wireshark`` and ``scapy``, as captured; :data:`None` under another value.
    data: 'Optional[bytes]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     id: 'int', reserved: 'bytes', options: 'Optional[OrderedMultiDict[Enum_NDOption, NDOption]]',
                     data: 'Optional[bytes]') -> 'None': ...


@info_final
class MobilePrefixAdvertisement(ICMPv6):
    """Data model for a Mobile Prefix Advertisement (type 147, :rfc:`6275#section-6.8`).

    .. seealso::

       :class:`pcapkit.const.icmpv6.mobile_prefix_advertisement_code.MobilePrefixAdvertisementCode`

    .. versionadded:: 1.13.0

    """

    #: Identifier.
    id: 'int'
    #: Managed Address Configuration flag.
    m_flag: 'bool'
    #: Other Stateful Configuration flag.
    o_flag: 'bool'
    #: Reserved, the 14 bits after the flags, as captured.
    reserved: 'int'
    #: Options (:rfc:`4861#section-4.6`).
    options: 'OrderedMultiInfo[Enum_NDOption, NDOption]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     id: 'int', m_flag: 'bool', o_flag: 'bool', reserved: 'int',
                     options: 'OrderedMultiDict[Enum_NDOption, NDOption]') -> 'None': ...


@info_final
class CertificationPathSolicitation(ICMPv6):
    """Data model for a Certification Path Solicitation (type 148, :rfc:`3971#section-6.4.1`).

    .. versionadded:: 1.13.0

    """

    #: Identifier.
    id: 'int'
    #: Component, 65535 for all certificates.
    component: 'int'
    #: Options (:rfc:`4861#section-4.6`).
    options: 'OrderedMultiInfo[Enum_NDOption, NDOption]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     id: 'int', component: 'int', options: 'OrderedMultiDict[Enum_NDOption, NDOption]') -> 'None': ...


@info_final
class CertificationPathAdvertisement(ICMPv6):
    """Data model for a Certification Path Advertisement (type 149, :rfc:`3971#section-6.4.2`).

    .. versionadded:: 1.13.0

    """

    #: Identifier.
    id: 'int'
    #: All Components, the certificates in the path.
    all_components: 'int'
    #: Component, the certificate sent; zero for the last.
    component: 'int'
    #: Reserved, as captured.
    reserved: 'bytes'
    #: Options (:rfc:`4861#section-4.6`).
    options: 'OrderedMultiInfo[Enum_NDOption, NDOption]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     id: 'int', all_components: 'int', component: 'int', reserved: 'bytes',
                     options: 'OrderedMultiDict[Enum_NDOption, NDOption]') -> 'None': ...


@info_final
class ExperimentalMobility(ICMPv6):
    """Data model for ICMPv6 messages utilized by experimental mobility protocols (type 150).

    .. versionadded:: 1.13.0

    """

    #: Subtype (:rfc:`4065#section-8`).
    subtype: 'Enum_MobilitySubtype'
    #: Reserved, as captured.
    reserved: 'bytes'
    #: Body, as its subtype lays it out; :data:`None` where it is not decoded.
    body: 'Optional[MobilityMessage]'
    #: Octets after the body, or all of it where it is not decoded, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     subtype: 'Enum_MobilitySubtype', reserved: 'bytes', body: 'Optional[MobilityMessage]',  # pylint: disable=unused-argument
                     data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class FMIPv6Message(MobilityMessage):
    """Data model for the body of an FMIPv6 message of type 150 (:rfc:`4068#section-6`).

    The flags are :data:`None` but for an HI (:rfc:`4068#section-6.2.1`).

    .. versionadded:: 1.13.0

    """

    #: Assigned address configuration flag of an HI.
    s_flag: 'Optional[bool]'
    #: Buffer flag of an HI.
    u_flag: 'Optional[bool]'
    #: Reserved, the octet after the subtype, or the six bits after an HI's flags, as captured.
    reserved: 'int'
    #: Identifier.
    id: 'int'
    #: Options (:rfc:`4068#section-6.4`).
    options: 'OrderedMultiInfo[Enum_NDOption, NDOption]'

    if TYPE_CHECKING:
        def __init__(self, s_flag: 'Optional[bool]', u_flag: 'Optional[bool]', reserved: 'int', id: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     options: 'OrderedMultiDict[Enum_NDOption, NDOption]') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class MulticastRouterAdvertisement(ICMPv6):
    """Data model for ICMPv6 Multicast Router Advertisement message (type 151).

    ``code`` is the Advertisement Interval (:rfc:`4286#section-3.2`), which
    :attr:`interval` names.

    .. versionadded:: 1.13.0

    """

    #: Advertisement Interval, in seconds.
    interval: 'int'
    #: Query Interval, in seconds.
    query_interval: 'int'
    #: Robustness Variable.
    robustness: 'int'
    #: Octets past the fixed format, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     interval: 'int', query_interval: 'int', robustness: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class MulticastRouterDiscovery(ICMPv6):
    """Data model for ICMPv6 Multicast Router Solicitation and Termination messages (types 152 and 153).

    ``code`` is the Reserved field (:rfc:`4286#section-4.1`,
    :rfc:`4286#section-5.1`).

    .. versionadded:: 1.13.0

    """

    #: Octets past the fixed format, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class FMIPv6(ICMPv6):
    """Data model for an FMIPv6 message (type 154, :rfc:`5568#section-6.1`, :rfc:`5268#section-6.2`).

    The fields past :attr:`subtype` are :data:`None` where
    :func:`~pcapkit.protocols.internet.icmpv6.schema.fmipv6_message_present`
    finds them absent, and :attr:`data` holds the octets past it; the flags
    are :data:`None` but for an HI.

    .. versionadded:: 1.13.0

    """

    #: Subtype.
    subtype: 'Enum_FMIPv6MessageType'
    #: Assigned address configuration flag of an HI.
    s_flag: 'Optional[bool]'
    #: Buffer flag of an HI.
    u_flag: 'Optional[bool]'
    #: Reserved, the octet after :attr:`subtype`, or the six bits after an HI's flags, as captured.
    reserved: 'Optional[int]'
    #: Identifier.
    id: 'Optional[int]'
    #: Options (:rfc:`4861#section-4.6`).
    options: 'Optional[OrderedMultiInfo[Enum_NDOption, NDOption]]'
    #: Octets past :attr:`subtype` where the fields above are absent, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     subtype: 'Enum_FMIPv6MessageType', s_flag: 'Optional[bool]', u_flag: 'Optional[bool]',
                     reserved: 'Optional[int]', id: 'Optional[int]',
                     options: 'Optional[OrderedMultiDict[Enum_NDOption, NDOption]]', data: 'bytes') -> 'None': ...


@info_final
class ILNPLocator(Data):
    """Data model for a locator of an ILNPv6 Locator Update message (:rfc:`6743#section-2`).

    .. versionadded:: 1.13.0

    """

    #: Locator, the 64-bit value.
    locator: 'int'
    #: Preference, as an L64 record's (:rfc:`6742#section-2.3.1.1`).
    preference: 'int'
    #: Lifetime, in seconds.
    lifetime: 'int'

    if TYPE_CHECKING:
        def __init__(self, locator: 'int', preference: 'int', lifetime: 'int') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called


@info_final
class ILNPv6LocatorUpdate(ICMPv6):
    """Data model for ICMPv6 ILNPv6 Locator Update message (type 156).

    .. versionadded:: 1.13.0

    """

    #: Num of Locs, the number of locators.
    num_locs: 'int'
    #: Operation, 1 for a Locator Update Advertisement and 2 for its
    #: Acknowledgement (:rfc:`6743#section-2`).
    operation: 'int'
    #: Reserved, as captured.
    reserved: 'bytes'
    #: Locators; none where the capture cut the message.
    locators: 'tuple[ILNPLocator, ...]'
    #: Octets past the locators, or in their place where the capture cut the
    #: message, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     num_locs: 'int', operation: 'int', reserved: 'bytes', locators: 'tuple[ILNPLocator, ...]',  # pylint: disable=unused-argument
                     data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class DuplicateAddressRequest(ICMPv6):
    """Data model for ICMPv6 Duplicate Address Request message (type 157).

    That of a Code Suffix other than 0 is an EDAR (:rfc:`8505#section-4.2`).
    The fields from :attr:`status` to :attr:`options` are :data:`None` for a
    Code Suffix that sizes no ROVR, and :attr:`data` otherwise. Under
    :data:`~pcapkit.utilities.config.MIMIC` ``'wireshark'``, as
    ``dissect_icmpv6`` reads it, :attr:`status` is its whole octet, an
    :class:`int` past the registry, an EDAR's too, :attr:`address` is read
    under any P-Field, :attr:`data` holds the octets past it, and
    :attr:`p_field`, :attr:`reserved`, the Prefix fields and :attr:`options`
    are :data:`None`.

    .. versionadded:: 1.13.0

    """

    #: Code Suffix, the low-order four bits of ``code``.
    code_suffix: 'Enum_DuplicateAddressRequestCodeSuffix'
    #: Status, :data:`None` for an EDAR.
    status: 'Optional[Enum_AROStatus | int]'
    #: P-Field of an EDAR (:rfc:`9685#section-7.2`).
    p_field: 'Optional[Enum_PField]'
    #: Reserved bits of the first octet, the two ahead of :attr:`status` (:rfc:`9010#section-8` by inference),
    #: or the six after :attr:`p_field` (:rfc:`9685#section-7.2`).
    reserved: 'Optional[int]'
    #: TID, the Reserved octet of Code Suffix 0 (:rfc:`8505#section-4.2`).
    tid: 'Optional[int]'
    #: Registration Lifetime, in units of 60 seconds.
    lifetime: 'Optional[int]'
    #: ROVR, the EUI-64 of Code Suffix 0 (:rfc:`6775#section-4.4`, :rfc:`8505#section-4.2`).
    rovr: 'Optional[bytes]'
    #: Registered Address, :data:`None` where :attr:`prefix` is read.
    address: 'Optional[IPv6Address]'
    #: Prefix of an EDAR whose P-Field is 3, its 15 octets then a zero (:rfc:`9926#section-7.3`).
    prefix: 'Optional[IPv6Address]'
    #: Reserved, the r bit ahead of :attr:`prefix_length`.
    prefix_reserved: 'Optional[int]'
    #: Prefix Length of :attr:`prefix`, in bits.
    prefix_length: 'Optional[int]'
    #: Options (:rfc:`6775#section-8.2.1`, :rfc:`8929#section-3.1`).
    options: 'Optional[OrderedMultiInfo[Enum_NDOption, NDOption]]'
    #: Body of a Code Suffix that sizes no ROVR, as captured, or under ``wireshark`` the octets past :attr:`address`.
    data: 'Optional[bytes]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     code_suffix: 'Enum_DuplicateAddressRequestCodeSuffix', status: 'Optional[Enum_AROStatus | int]',
                     p_field: 'Optional[Enum_PField]', reserved: 'Optional[int]', tid: 'Optional[int]',
                     lifetime: 'Optional[int]', rovr: 'Optional[bytes]', address: 'Optional[IPv6Address]',
                     prefix: 'Optional[IPv6Address]', prefix_reserved: 'Optional[int]',
                     prefix_length: 'Optional[int]', options: 'Optional[OrderedMultiDict[Enum_NDOption, NDOption]]',
                     data: 'Optional[bytes]') -> 'None': ...


@info_final
class DuplicateAddressConfirmation(ICMPv6):
    """Data model for ICMPv6 Duplicate Address Confirmation message (type 158).

    That of a Code Suffix other than 0 is an EDAC (:rfc:`8505#section-4.2`).
    The fields from :attr:`status` to :attr:`options` are :data:`None` for a
    Code Suffix that sizes no ROVR, and :attr:`data` otherwise. Under
    :data:`~pcapkit.utilities.config.MIMIC` ``'wireshark'``, as
    ``dissect_icmpv6`` reads it, :attr:`status` is its whole octet, an
    :class:`int` past the registry, :attr:`data` holds the octets past
    :attr:`address`, and :attr:`reserved` and :attr:`options` are
    :data:`None`.

    .. versionadded:: 1.13.0

    """

    #: Code Suffix, the low-order four bits of ``code``.
    code_suffix: 'Enum_DuplicateAddressConfirmationCodeSuffix'
    #: Status.
    status: 'Optional[Enum_AROStatus | int]'
    #: Reserved, the two bits ahead of :attr:`status` (:rfc:`9010#section-8` by inference).
    reserved: 'Optional[int]'
    #: TID, the Reserved octet of Code Suffix 0 (:rfc:`8505#section-4.2`).
    tid: 'Optional[int]'
    #: Registration Lifetime, in units of 60 seconds.
    lifetime: 'Optional[int]'
    #: ROVR, the EUI-64 of Code Suffix 0 (:rfc:`6775#section-4.4`, :rfc:`8505#section-4.2`).
    rovr: 'Optional[bytes]'
    #: Registered Address.
    address: 'Optional[IPv6Address]'
    #: Options (:rfc:`6775#section-8.2.1`, :rfc:`8929#section-3.1`).
    options: 'Optional[OrderedMultiInfo[Enum_NDOption, NDOption]]'
    #: Body of a Code Suffix that sizes no ROVR, as captured, or under ``wireshark`` the octets past :attr:`address`.
    data: 'Optional[bytes]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     code_suffix: 'Enum_DuplicateAddressConfirmationCodeSuffix',
                     status: 'Optional[Enum_AROStatus | int]', reserved: 'Optional[int]', tid: 'Optional[int]',
                     lifetime: 'Optional[int]', rovr: 'Optional[bytes]', address: 'Optional[IPv6Address]',
                     options: 'Optional[OrderedMultiDict[Enum_NDOption, NDOption]]',
                     data: 'Optional[bytes]') -> 'None': ...


@info_final
class MPLSeedInfo(Data):
    """Data model for an MPL Seed Info of an MPL Control Message (:rfc:`7731#section-6.3`).

    .. versionadded:: 1.13.0

    """

    #: min-seqno, the lower-bound sequence number for the MPL Seed.
    min_seqno: 'int'
    #: S, the length of the seed-id.
    seed_type: 'SeedID'
    #: seed-id; :data:`None` where :attr:`seed_type` names the IPv6 Source
    #: Address, which is then the seed-id.
    seed_id: 'Optional[int]'
    #: buffered-mpl-messages, whose i-th bit is set where the Buffered Message
    #: Set holds sequence number min-seqno + i.
    buffered: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, min_seqno: 'int', seed_type: 'SeedID', seed_id: 'Optional[int]',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called
                     buffered: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class MPLControlMessage(ICMPv6):
    """Data model for ICMPv6 MPL Control Message (type 159).

    .. versionadded:: 1.13.0

    """

    #: MPL Seed Info entries; none where they are not read, see
    #: :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_mpl_control_message`.
    seeds: 'tuple[MPLSeedInfo, ...]'
    #: Octets in place of the entries where they are not read, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     seeds: 'tuple[MPLSeedInfo, ...]', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class ExtendedEchoRequest(ICMPv6):
    """Data model for ICMPv6 Extended Echo Request message (type 160).

    ``code`` is an :class:`~pcapkit.const.icmpv6.extended_echo_request_code.ExtendedEchoRequestCode`
    member, always ``0`` (:rfc:`8335#section-2`).

    .. versionadded:: 1.13.0

    """

    #: Identifier.
    id: 'int'
    #: Sequence number.
    seq: 'int'
    #: Reserved, the seven bits before :attr:`local`.
    reserved: 'int'
    #: L bit, set when the probed interface resides on the proxy node.
    local: 'bool'
    #: ICMP Extension Structure identifying the probed interface; :data:`None`
    #: where it is not decoded.
    extension: 'Optional[Extension]'
    #: Octets of the extension structure where it is not decoded, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     id: 'int', seq: 'int', reserved: 'int', local: 'bool', extension: 'Optional[Extension]',  # pylint: disable=redefined-builtin,unused-argument
                     data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class ExtendedEchoReply(ICMPv6):
    """Data model for ICMPv6 Extended Echo Reply message (type 161).

    ``code`` is an :class:`~pcapkit.const.icmpv6.extended_echo_reply_code.ExtendedEchoReplyCode`
    member (:rfc:`8335#section-3`).

    .. versionadded:: 1.13.0

    """

    #: Identifier, copied from the request.
    id: 'int'
    #: Sequence number, copied from the request.
    seq: 'int'
    #: State of the Neighbor Cache entry for the probed interface.
    state: 'int'
    #: Reserved, the two bits after :attr:`state`.
    reserved: 'int'
    #: A bit, set when the probed interface is active.
    active: 'bool'
    #: 4 bit, set when IPv4 runs on the probed interface.
    ipv4: 'bool'
    #: 6 bit, set when IPv6 runs on the probed interface.
    ipv6: 'bool'
    #: Octets after the second word, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     id: 'int', seq: 'int', state: 'int', reserved: 'int', active: 'bool', ipv4: 'bool',  # pylint: disable=redefined-builtin,unused-argument
                     ipv6: 'bool', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


class NDOption(Data):
    """Data model for ICMPv6 Neighbor Discovery options (:rfc:`4861#section-4.6`).

    .. versionadded:: 1.9.0

    """

    #: Option type.
    type: 'Enum_NDOption'
    #: Option length, in octets, type and length included, eight times the
    #: Length on the wire.
    length: 'int'


@info_final
class UnknownOption(NDOption):
    """Data model for an ND option of a type not decoded.

    .. versionadded:: 1.9.0

    """

    #: Option data, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin


@info_final
class LinkLayerAddressOption(NDOption):
    """Data model for a Source or Target Link-layer Address option (:rfc:`4861#section-4.6.1`).

    .. versionadded:: 1.9.0

    """

    #: Link-layer address, as captured, laid out and padded as the link's own
    #: specification gives, e.g. six octets on Ethernet (:rfc:`2464#section-6`);
    #: six whatever the Length under :data:`~pcapkit.utilities.config.MIMIC`
    #: ``'scapy'`` (:issue:`3415`).
    link_layer_address: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', link_layer_address: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long


@info_final
class PrefixInformationOption(NDOption):
    """Data model for a Prefix Information option (:rfc:`4861#section-4.6.2`).

    Its flags are those IANA's Prefix Information Option Flags assigns
    (:rfc:`8425`).

    .. versionadded:: 1.9.0

    """

    #: Prefix length, in bits.
    prefix_length: 'int'
    #: On-link flag (:rfc:`4861#section-4.6.2`).
    l_flag: 'bool'
    #: Autonomous Address Configuration flag (:rfc:`4861#section-4.6.2`).
    a_flag: 'bool'
    #: Router Address flag (:rfc:`6275#section-7.2`).
    r_flag: 'bool'
    #: DHCPv6-PD Preferred flag (:rfc:`9762#section-5`).
    p_flag: 'bool'
    #: Reserved1, the low-order 4 bits of the flags octet, as captured.
    reserved1: 'int'
    #: Valid lifetime, in seconds; all ones for infinity.
    valid_lifetime: 'int'
    #: Preferred lifetime, in seconds; all ones for infinity.
    preferred_lifetime: 'int'
    #: Reserved2, as captured.
    reserved2: 'bytes'
    #: Prefix.
    prefix: 'IPv6Address'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', prefix_length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     l_flag: 'bool', a_flag: 'bool', r_flag: 'bool', p_flag: 'bool', reserved1: 'int',
                     valid_lifetime: 'int', preferred_lifetime: 'int', reserved2: 'bytes',
                     prefix: 'IPv6Address') -> 'None': ...


@info_final
class RedirectedHeaderOption(NDOption):
    """Data model for a Redirected Header option (:rfc:`4861#section-4.6.3`).

    .. versionadded:: 1.9.0

    """

    #: Reserved, as captured.
    reserved: 'bytes'
    #: As much of the redirected packet, from its IP header, as fits.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', reserved: 'bytes', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long


@info_final
class MTUOption(NDOption):
    """Data model for an MTU option (:rfc:`4861#section-4.6.4`).

    .. versionadded:: 1.9.0

    """

    #: Reserved, as captured.
    reserved: 'bytes'
    #: Recommended MTU of the link.
    mtu: 'int'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', reserved: 'bytes', mtu: 'int') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long


@info_final
class AdvertisementIntervalOption(NDOption):
    """Data model for an Advertisement Interval option (:rfc:`6275#section-7.3`).

    .. versionadded:: 1.9.0

    """

    #: Reserved, as captured.
    reserved: 'bytes'
    #: Largest time between unsolicited Router Advertisements, in milliseconds.
    interval: 'int'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', reserved: 'bytes', interval: 'int') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long


@info_final
class HomeAgentInformationOption(NDOption):
    """Data model for a Home Agent Information option (:rfc:`6275#section-7.4`).

    .. versionadded:: 1.9.0

    """

    #: Reserved, as captured.
    reserved: 'bytes'
    #: Home agent preference; a higher value is more preferable.
    preference: 'int'
    #: Home agent lifetime, in seconds.
    lifetime: 'int'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', reserved: 'bytes', preference: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     lifetime: 'int') -> 'None': ...


@info_final
class AddressListOption(NDOption):
    """Data model for a Source or Target Address List option (:rfc:`3122#section-3.1`).

    .. versionadded:: 1.10.0

    """

    #: Reserved, as captured.
    reserved: 'bytes'
    #: IPv6 addresses of the interface the Source or Target Link-Layer Address
    #: option names.
    addresses: 'tuple[IPv6Address, ...]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', reserved: 'bytes',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     addresses: 'tuple[IPv6Address, ...]') -> 'None': ...


@info_final
class CGAExtension(Data):
    """Data model for an Extension Field of CGA Parameters (:rfc:`4581#section-3`).

    .. versionadded:: 1.13.0

    """

    #: Extension Type.
    type: 'Enum_CGAExtension'
    #: Extension Data Length.
    length: 'int'
    #: Extension Data.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_CGAExtension', length: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long


@info_final
class CGAParameters(Data):
    """Data model for the CGA Parameters of a CGA option (:rfc:`3972#section-4`).

    .. versionadded:: 1.13.0

    """

    #: Modifier.
    modifier: 'bytes'
    #: Subnet Prefix.
    subnet_prefix: 'bytes'
    #: Collision Count, 0, 1 or 2.
    collision_count: 'int'
    #: Public Key, a DER encoded SubjectPublicKeyInfo.
    public_key: 'bytes'
    #: Extension Fields.
    extensions: 'tuple[CGAExtension, ...]'

    if TYPE_CHECKING:
        def __init__(self, modifier: 'bytes', subnet_prefix: 'bytes', collision_count: 'int', public_key: 'bytes',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,line-too-long
                     extensions: 'tuple[CGAExtension, ...]') -> 'None': ...


@info_final
class CGAOption(NDOption):
    """Data model for a CGA option (:rfc:`3971#section-5.1`).

    .. versionadded:: 1.13.0

    """

    #: Pad Length, as captured.
    pad_length: 'int'
    #: Reserved, as captured.
    reserved: 'bytes'
    #: CGA Parameters, or the octets up to the Padding as captured where they
    #: hold no whole fields, or to the end of the option where the Pad Length
    #: runs past it.
    parameters: 'CGAParameters | bytes'
    #: Padding, the last Pad Length octets of the option.
    padding: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', pad_length: 'int', reserved: 'bytes',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     parameters: 'CGAParameters | bytes', padding: 'bytes') -> 'None': ...


@info_final
class SignatureOption(NDOption):
    """Data model for an RSA Signature (:rfc:`3971#section-5.2`) or Proxy
    Signature (:rfc:`6496#section-5.1`) option.

    .. versionadded:: 1.13.0

    """

    #: Reserved, as captured.
    reserved: 'bytes'
    #: Key Hash, the leftmost 128 bits of the SHA-1 hash of the signing public key.
    key_hash: 'bytes'
    #: Digital Signature, then Padding. The signing key's size, which the
    #: option does not carry, tells them apart.
    signature: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', reserved: 'bytes', key_hash: 'bytes',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     signature: 'bytes') -> 'None': ...


@info_final
class TimestampOption(NDOption):
    """Data model for a Timestamp option (:rfc:`3971#section-5.3.1`).

    .. versionadded:: 1.13.0

    """

    #: Reserved, as captured.
    reserved: 'bytes'
    #: Seconds since midnight UTC on January 1, 1970, the Timestamp's high 48 bits.
    seconds: 'int'
    #: Fraction of a second, in units of 1/64K, its low 16 bits.
    fraction: 'int'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', reserved: 'bytes', seconds: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     fraction: 'int') -> 'None': ...


@info_final
class NonceOption(NDOption):
    """Data model for a Nonce option (:rfc:`3971#section-5.3.2`).

    .. versionadded:: 1.9.0

    """

    #: Nonce, as captured.
    nonce: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', nonce: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long


@info_final
class TrustAnchorOption(NDOption):
    """Data model for a Trust Anchor option (:rfc:`3971#section-6.4.3`).

    .. versionadded:: 1.13.0

    """

    #: Name Type, 1 for a DER encoded X.501 Name and 2 for an FQDN.
    name_type: 'int'
    #: Pad Length, as captured.
    pad_length: 'int'
    #: Name, up to the Padding, or to the end of the option where the Pad
    #: Length runs past it.
    name: 'bytes'
    #: Padding, the last Pad Length octets of the option.
    padding: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', name_type: 'int', pad_length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     name: 'bytes', padding: 'bytes') -> 'None': ...


@info_final
class CertificateOption(NDOption):
    """Data model for a Certificate option (:rfc:`3971#section-6.4.4`).

    .. versionadded:: 1.13.0

    """

    #: Cert Type, 1 for an X.509v3 certificate.
    cert_type: 'int'
    #: Reserved, as captured.
    reserved: 'bytes'
    #: Certificate. Of Cert Type 1, the DER encoding its length gives, and
    #: otherwise the octets up to the end of the option.
    certificate: 'bytes'
    #: Padding, from the end of that DER encoding to the end of the option.
    padding: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', cert_type: 'int', reserved: 'bytes',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     certificate: 'bytes', padding: 'bytes') -> 'None': ...


@info_final
class RouteInformationOption(NDOption):
    """Data model for a Route Information option (:rfc:`4191#section-2.3`).

    .. versionadded:: 1.9.0

    """

    #: Prefix length, in bits.
    prefix_length: 'int'
    #: Reserved, the high-order 3 bits of the octet holding :attr:`prf`.
    reserved1: 'int'
    #: Route Preference.
    prf: 'Enum_RouterPreference'
    #: Reserved, the low-order 3 bits of the octet holding :attr:`prf`.
    reserved2: 'int'
    #: Route lifetime, in seconds; all ones for infinity.
    lifetime: 'int'
    #: Prefix, the 0, 8 or 16 octets the Length leaves, zero-extended.
    prefix: 'IPv6Address'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', prefix_length: 'int', reserved1: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     prf: 'Enum_RouterPreference', reserved2: 'int', lifetime: 'int',
                     prefix: 'IPv6Address') -> 'None': ...


@info_final
class RDNSSOption(NDOption):
    """Data model for a Recursive DNS Server option (:rfc:`8106#section-5.1`).

    .. versionadded:: 1.9.0

    """

    #: Reserved, as captured.
    reserved: 'bytes'
    #: Lifetime, in seconds; all ones for infinity.
    lifetime: 'int'
    #: Addresses of the recursive DNS servers.
    addresses: 'tuple[IPv6Address, ...]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', reserved: 'bytes', lifetime: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     addresses: 'tuple[IPv6Address, ...]') -> 'None': ...


@info_final
class RAFlagsExtensionOption(NDOption):
    """Data model for an RA Flags Extension option (:rfc:`5175#section-4`).

    .. versionadded:: 1.9.0

    """

    #: Bits 8 onwards of IANA's Router Advertisement Flags, as captured;
    #: none is assigned but to Private Experimentation.
    bits: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', bits: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long


@info_final
class CompressedName(Data):
    """Data model for a DNS Search List name ending at a compression pointer, as Wireshark reads it.

    :rfc:`8106#section-5.2` forbids the pointer. Under
    :data:`~pcapkit.utilities.config.MIMIC` ``'wireshark'``, ``get_dns_name``
    counts it from the name's own first octet and follows it (:issue:`3281`).

    .. versionadded:: 1.10.0

    """

    #: Name in presentation form (:rfc:`1035#section-5.1`), the pointer
    #: followed, as
    #: :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_dnssl_name`
    #: reads it; :obj:`None` where Wireshark takes its pointers as looping, or
    #: the name as too long.
    name: 'Optional[str]'
    #: Labels written in full before the pointer.
    labels: 'tuple[bytes, ...]'
    #: The pointer's offset, counted from the name's first octet.
    pointer: 'int'

    if TYPE_CHECKING:
        def __init__(self, name: 'Optional[str]', labels: 'tuple[bytes, ...]', pointer: 'int') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,line-too-long


@info_final
class RawName(Data):
    """Data model for a DNS Search List name kept as its octets, as Wireshark or Scapy reads it.

    Under :data:`~pcapkit.utilities.config.MIMIC` ``'wireshark'``, a name whose
    own labels hold a bitstring label (:rfc:`2673#section-3.1`), or run past
    the option into the rest of the ICMPv6 message, neither of which
    :rfc:`8106#section-5.2` allows, is read as one (:issue:`3326`). So is a
    name of plain labels over the 255 octets of :rfc:`1035#section-2.3.4`
    (:issue:`3327`), and one whose own labels hold another extended label
    (:rfc:`6891#section-5`), up to that label's first octet (:issue:`3330`),
    both with no :attr:`name`. Under ``'scapy'``, a name whose own labels
    hold a label type other than a plain label or a pointer, or run past the
    option (:issue:`3331`), one of plain labels holding an octet over
    ``0x7F`` or ending at a pointer (:issue:`3382`), and one after a run of
    zero octets, those zeros first (:issue:`3383`), are read as one, as
    ``DomainNameListField.m2i`` reads them.

    .. versionadded:: 1.10.0

    """

    #: Name in presentation form (:rfc:`1035#section-5.1`), as
    #: :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_dnssl_name`
    #: or, under ``'scapy'``,
    #: :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_dnssl_m2i`
    #: reads it; :obj:`None` where Wireshark takes its pointers as looping,
    #: the name as too long, or its own labels as holding another extended
    #: label.
    name: 'Optional[str]'
    #: The name's octets in the option, as captured, up to the option's end
    #: where the name runs past it; under ``'scapy'``, from the first of a run
    #: of zero octets ahead of it.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, name: 'Optional[str]', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,line-too-long


@info_final
class DNSSLOption(NDOption):
    """Data model for a DNS Search List option (:rfc:`8106#section-5.2`).

    .. versionadded:: 1.9.0

    .. versionchanged:: 1.10.0

       :attr:`domain_names` may hold a :class:`CompressedName` (:issue:`3281`)
       or a :class:`RawName` (:issue:`3326`, :issue:`3327`, :issue:`3330`,
       :issue:`3331`, :issue:`3382`, :issue:`3383`).

    """

    #: Reserved, as captured.
    reserved: 'bytes'
    #: Lifetime, in seconds; all ones for infinity.
    lifetime: 'int'
    #: Domain names, in presentation form (:rfc:`1035#section-5.1`); under
    #: :data:`~pcapkit.utilities.config.MIMIC` ``'wireshark'``, one ending at a
    #: compression pointer as a :class:`CompressedName`, and one whose own
    #: labels hold an extended label, run past the option or are over 255
    #: octets as a :class:`RawName`; under ``'scapy'``, one whose own labels
    #: hold a label type other than a plain label or a pointer, or run past
    #: the option, one of plain labels holding an octet over ``0x7F`` or
    #: ending at a pointer, or one after a run of zero octets, as a
    #: :class:`RawName`.
    domain_names: 'tuple[str | CompressedName | RawName, ...]'
    #: Octets past the last name, as captured; zeros for a conformant sender,
    #: or from the first name holding a compression pointer on (:issue:`3268`),
    #: which ``'wireshark'`` and ``'scapy'`` read as a name instead. Under
    #: ``'scapy'``, only zeros, as it reads a name after them.
    padding: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', reserved: 'bytes', lifetime: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     domain_names: 'tuple[str | CompressedName | RawName, ...]', padding: 'bytes') -> 'None': ...


@info_final
class AddressRegistrationOption(NDOption):
    """Data model for an Address Registration option (:rfc:`8505#section-4.1`).

    One whose T flag is unset is an ARO (:rfc:`8505#section-5.1`), of
    Length 2, its ROVR an EUI-64 (:rfc:`6775#section-4.1`). Under
    :data:`~pcapkit.utilities.config.MIMIC` ``'wireshark'``, an ARO's
    :attr:`status` is its whole octet, an :class:`int` past the registry, as
    :file:`dissectors/packet-icmpv6.c` reads it. Under ``wireshark``, an
    ARO's :attr:`reserved1` is :data:`None`.

    .. versionadded:: 1.13.0

    """

    #: Status (:rfc:`9010#section-8`); :data:`None` where the octet holds :attr:`prefix_length`.
    status: 'Optional[Enum_AROStatus | int]'
    #: Reserved, the two high-order bits of the octet holding :attr:`status`.
    reserved1: 'Optional[int]'
    #: F flag, set where the Registering Node forwards the Registered Prefix's packets to the outside
    #: (:rfc:`9926#section-7.2`); :data:`None` as :attr:`prefix_length`.
    f_flag: 'Optional[bool]'
    #: Prefix Length, in bits, in place of :attr:`status` in an NS of P-Field 3 (:rfc:`9926#section-7.2`);
    #: :data:`None` elsewhere.
    prefix_length: 'Optional[int]'
    #: Opaque.
    opaque: 'int'
    #: Reserved, the high-order bit of the flags (:rfc:`9926#section-7.2`).
    reserved2: 'int'
    #: C flag, set where the ROVR is a Crypto-ID (:rfc:`8928#section-4.2`).
    c_flag: 'bool'
    #: P-Field (:rfc:`9685#section-7.1`).
    p_field: 'Enum_PField'
    #: I field, 0 where :attr:`opaque` is a routing topology index, the other values reserved.
    i_field: 'int'
    #: R flag, set where reachability services are requested of a Routing Registrar.
    r_flag: 'bool'
    #: T flag, set where :attr:`tid` is a TID.
    t_flag: 'bool'
    #: TID, the Reserved octet of an ARO (:rfc:`6775#section-4.1`) where :attr:`t_flag` is unset.
    tid: 'int'
    #: Registration Lifetime, in units of 60 seconds.
    lifetime: 'int'
    #: ROVR, the EUI-64 of an ARO (:rfc:`6775#section-4.1`).
    rovr: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', status: 'Optional[Enum_AROStatus | int]',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     reserved1: 'Optional[int]', f_flag: 'Optional[bool]', prefix_length: 'Optional[int]',
                     opaque: 'int', reserved2: 'int', c_flag: 'bool',
                     p_field: 'Enum_PField', i_field: 'int', r_flag: 'bool', t_flag: 'bool', tid: 'int',
                     lifetime: 'int', rovr: 'bytes') -> 'None': ...


@info_final
class SixLoWPANContextOption(NDOption):
    """Data model for a 6LoWPAN Context option (:rfc:`6775#section-4.2`).

    .. versionadded:: 1.13.0

    """

    #: Context Length, the leading bits of :attr:`prefix` that are valid.
    context_length: 'int'
    #: Res, the high-order 3 bits of the octet holding :attr:`cid`.
    reserved1: 'int'
    #: Context compression flag.
    c_flag: 'bool'
    #: Context Identifier.
    cid: 'int'
    #: Reserved, the 2 octets after :attr:`cid`.
    reserved2: 'bytes'
    #: Valid Lifetime, in units of 60 seconds.
    lifetime: 'int'
    #: Context Prefix, its octets as carried and the rest zero.
    prefix: 'IPv6Address'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', context_length: 'int', reserved1: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     c_flag: 'bool', cid: 'int', reserved2: 'bytes', lifetime: 'int',
                     prefix: 'IPv6Address') -> 'None': ...


@info_final
class AuthoritativeBorderRouterOption(NDOption):
    """Data model for an Authoritative Border Router option (:rfc:`6775#section-4.3`).

    .. versionadded:: 1.13.0

    """

    #: Version Number, Version High's 16 bits then Version Low's.
    version: 'int'
    #: Valid Lifetime, in units of 60 seconds, 0 standing for 10,000.
    lifetime: 'int'
    #: 6LBR Address.
    address: 'IPv6Address'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', version: 'int', lifetime: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     address: 'IPv6Address') -> 'None': ...


@info_final
class SixLoWPANCapabilityIndicationOption(NDOption):
    """Data model for a 6LoWPAN Capability Indication option (:rfc:`7400#section-3.3`).

    Its flags are those of IANA's 6LoWPAN Capability Bits, by flag number.

    .. versionadded:: 1.13.0

    """

    #: Capability Bits, as captured, the octets a Length past 1 adds among them.
    bits: 'bytes'
    #: Flags 0 to 7, reserved for experimental use (:rfc:`7400#section-3.4`).
    experimental: 'int'
    #: X flag (bit 8), registration for unicast, multicast and anycast addresses (:rfc:`9685`).
    x_flag: 'bool'
    #: A flag (bit 9), AP-ND enabled (:rfc:`8928`).
    a_flag: 'bool'
    #: D flag (bit 10), EDA support (:rfc:`8505#section-4.3`).
    d_flag: 'bool'
    #: L flag (bit 11), 6LR capable (:rfc:`8505#section-4.3`).
    l_flag: 'bool'
    #: B flag (bit 12), 6LBR capable (:rfc:`8505#section-4.3`).
    b_flag: 'bool'
    #: P flag (bit 13), Routing Registrar (:rfc:`8505#section-4.3`).
    p_flag: 'bool'
    #: E flag (bit 14), EARO support (:rfc:`8505#section-4.3`).
    e_flag: 'bool'
    #: G flag (bit 15), GHC capable (:rfc:`7400#section-3.3`).
    g_flag: 'bool'
    #: F flag (bit 16), registration for prefixes supported (:rfc:`9926`).
    f_flag: 'bool'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', bits: 'bytes', experimental: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     x_flag: 'bool', a_flag: 'bool', d_flag: 'bool', l_flag: 'bool', b_flag: 'bool', p_flag: 'bool',
                     e_flag: 'bool', g_flag: 'bool', f_flag: 'bool') -> 'None': ...


@info_final
class CaptivePortalOption(NDOption):
    """Data model for a Captive-Portal option (:rfc:`8910#section-2.3`).

    .. versionadded:: 1.9.0

    """

    #: URI of the captive portal API endpoint, the octets ahead of the first NUL.
    uri: 'bytes'
    #: NUL padding, from the first NUL on, as captured.
    padding: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', uri: 'bytes', padding: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long


@info_final
class PREF64Option(NDOption):
    """Data model for a PREF64 option (:rfc:`8781#section-4`).

    .. versionadded:: 1.9.0

    """

    #: Scaled Lifetime, in units of 8 seconds, as on the wire.
    scaled_lifetime: 'int'
    #: Lifetime, in seconds, decoded from :attr:`scaled_lifetime`
    #: (:rfc:`8781#section-4.1`).
    lifetime: 'int'
    #: Prefix Length Code, as on the wire.
    plc: 'int'
    #: Prefix length, in bits, decoded from :attr:`plc`; :data:`None` for a
    #: code :rfc:`8781#section-4` assigns none.
    prefix_length: 'Optional[int]'
    #: Prefix, its highest 96 bits as carried and the rest zero.
    prefix: 'IPv6Address'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', scaled_lifetime: 'int', lifetime: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     plc: 'int', prefix_length: 'Optional[int]', prefix: 'IPv6Address') -> 'None': ...


@info_final
class CryptoIDParametersOption(NDOption):
    """Data model for a Crypto-ID Parameters option (:rfc:`8928#section-4.3`).

    .. versionadded:: 1.13.0

    """

    #: Reserved1.
    reserved1: 'int'
    #: Public Key Length, in octets.
    key_length: 'int'
    #: Crypto-Type, as IANA's Crypto-Types registry numbers it (:rfc:`8928#section-8.2`).
    crypto_type: 'int'
    #: Modifier.
    modifier: 'int'
    #: EARO Length, that of the Address Registration option whose ROVR holds the Crypto-ID.
    earo_length: 'int'
    #: Public Key.
    public_key: 'bytes'
    #: Padding.
    padding: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', reserved1: 'int', key_length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called
                     crypto_type: 'int', modifier: 'int', earo_length: 'int', public_key: 'bytes',
                     padding: 'bytes') -> 'None': ...


@info_final
class NDPSignatureOption(NDOption):
    """Data model for an NDP Signature option (:rfc:`8928#section-4.4`).

    .. versionadded:: 1.13.0

    """

    #: Reserved1.
    reserved1: 'int'
    #: Signature Length, in octets.
    signature_length: 'int'
    #: Reserved2.
    reserved2: 'bytes'
    #: Digital Signature.
    signature: 'bytes'
    #: Padding.
    padding: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', reserved1: 'int', signature_length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called
                     reserved2: 'bytes', signature: 'bytes', padding: 'bytes') -> 'None': ...
