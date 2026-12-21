# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for ICMPv6 protocol"""

from contextvars import ContextVar
from typing import TYPE_CHECKING, cast

from pcapkit.const.icmp.mobility_subtype import MobilitySubtype as Enum_MobilitySubtype
from pcapkit.const.icmpv6.fmipv6_message_type import FMIPv6MessageType as Enum_FMIPv6MessageType
from pcapkit.const.icmpv6.nd_option import NDOption as Enum_NDOption
from pcapkit.const.icmpv6.qtype import Qtype as Enum_Qtype
from pcapkit.const.icmpv6.type import Type as Enum_Type
from pcapkit.const.igmp.record_type import RecordType as Enum_RecordType
from pcapkit.corekit.const.ip_header import IP_MAX_LENGTH
from pcapkit.corekit.fields.collections import ListField, OptionField
from pcapkit.corekit.fields.ipaddress import IPv6AddressField
from pcapkit.corekit.fields.misc import ConditionalField, PayloadField, SchemaField, SwitchField
from pcapkit.corekit.fields.numbers import EnumField, UInt8Field, UInt16Field, UInt32Field
from pcapkit.corekit.fields.strings import BitField, BytesField, PaddingField
from pcapkit.corekit.schema.short_read import carry_cut, cut_at
from pcapkit.protocols.internet.icmpv6.const import (DUPLICATE_ADDRESS_OPTIONS_OFFSET,
                                                     DUPLICATE_ADDRESS_ROVR_LENGTH,
                                                     FMIPV6_OPTIONS_OFFSET, MIPV6_FIXED_LENGTH,
                                                     MLD_FIXED_LENGTH, ND_OPTIONS_OFFSET,
                                                     SEND_OPTIONS_OFFSET)
from pcapkit.protocols.schema import EnumSchema, Schema, schema_final
from pcapkit.utilities import config
from pcapkit.utilities.contextvars import frame_depth, scapy_nd_option_reader, scapy_reads_captured
from pcapkit.utilities.exceptions import CaughtByCaller, ProtocolError
from pcapkit.utilities.warnings import hold_warnings

__all__ = [
    'ICMPv6',

    'ICMPv6Type', 'Unknown', 'DestinationUnreachable', 'PacketTooBig', 'TimeExceeded',
    'ParameterProblem', 'Echo', 'MLDQuery', 'MLDv1', 'MLDv2Report',
    'RouterSolicitation', 'RouterAdvertisement', 'NeighborSolicitation', 'NeighborAdvertisement',
    'Redirect', 'RouterRenumbering', 'NodeInformation', 'InverseNeighborDiscovery', 'HomeAgentAddressDiscoveryRequest',
    'HomeAgentAddressDiscoveryReply', 'MobilePrefixSolicitation', 'MobilePrefixAdvertisement',
    'CertificationPathSolicitation', 'CertificationPathAdvertisement', 'ExperimentalMobility',
    'MulticastRouterAdvertisement',
    'MulticastRouterDiscovery', 'FMIPv6', 'ILNPv6LocatorUpdate', 'DuplicateAddress', 'MPLControlMessage',
    'ExtendedEchoRequest', 'ExtendedEchoReply',

    'MLDv2QueryExtension', 'MulticastAddressRecord', 'MLDv2RecordField',

    'NDOption', 'UnknownOption', 'LinkLayerAddressOption', 'PrefixInformationOption',
    'RedirectedHeaderOption', 'MTUOption', 'AdvertisementIntervalOption',
    'HomeAgentInformationOption', 'AddressListOption', 'CGAOption', 'SignatureOption', 'TimestampOption',
    'NonceOption', 'TrustAnchorOption', 'CertificateOption', 'RouteInformationOption', 'RDNSSOption',
    'RAFlagsExtensionOption', 'DNSSLOption', 'AddressRegistrationOption', 'SixLoWPANContextOption',
    'AuthoritativeBorderRouterOption', 'SixLoWPANCapabilityIndicationOption', 'CaptivePortalOption',
    'PREF64Option', 'CryptoIDParametersOption', 'NDPSignatureOption', 'NDOptionField',
]

if TYPE_CHECKING:
    from ipaddress import IPv6Address
    from typing import IO, Any, Optional, Type

    from typing_extensions import Literal, TypedDict

    from pcapkit.corekit.fields.collections import LengthMimic, LengthMismatch
    from pcapkit.corekit.fields.field import FieldBase as Field

    class MLDv2QueryFlags(TypedDict):
        """MLDv2 Query flags octet.

        .. versionadded:: 1.7.0

        """

        #: Flags.
        flags: int
        #: Suppress Router-Side Processing flag.
        s_flag: int
        #: Querier's Robustness Variable.
        qrv: int

    class RAFlags(TypedDict):
        """Router Advertisement flags octet, as IANA's Router Advertisement Flags assigns it.

        .. versionadded:: 1.9.0

        """

        #: Managed Address Configuration flag.
        m_flag: int
        #: Other Configuration flag.
        o_flag: int
        #: Mobile IPv6 Home Agent flag.
        h_flag: int
        #: Default Router Preference.
        prf: int
        #: Neighbor Discovery Proxy flag.
        p_flag: int
        #: SNAC Router flag.
        s_flag: int
        #: Reserved.
        reserved: int

    class NAFlags(TypedDict):
        """Neighbor Advertisement flags and Reserved (:rfc:`4861#section-4.4`).

        .. versionadded:: 1.9.0

        """

        #: Router flag.
        r_flag: int
        #: Solicited flag.
        s_flag: int
        #: Override flag.
        o_flag: int
        #: Reserved.
        reserved: int

    class PrefixInformationFlags(TypedDict):
        """Prefix Information option flags octet, as IANA's Prefix Information Option Flags assigns it.

        .. versionadded:: 1.9.0

        """

        #: On-link flag.
        l_flag: int
        #: Autonomous Address Configuration flag.
        a_flag: int
        #: Router Address flag.
        r_flag: int
        #: DHCPv6-PD Preferred flag.
        p_flag: int
        #: Reserved1.
        reserved1: int

    class RouteInformationFlags(TypedDict):
        """Route Information option Reserved and Prf octet (:rfc:`4191#section-2.3`).

        .. versionadded:: 1.9.0

        """

        #: Reserved, the high-order 3 bits.
        reserved1: int
        #: Route Preference.
        prf: int
        #: Reserved, the low-order 3 bits.
        reserved2: int

    class SENDTimestamp(TypedDict):
        """Timestamp option Timestamp (:rfc:`3971#section-5.3.1`).

        .. versionadded:: 1.13.0

        """

        #: Seconds since midnight UTC on January 1, 1970.
        seconds: int
        #: Fraction of a second, in units of 1/64K.
        fraction: int

    class PREF64Lifetime(TypedDict):
        """PREF64 option Scaled Lifetime and PLC (:rfc:`8781#section-4`).

        .. versionadded:: 1.9.0

        """

        #: Scaled Lifetime, in units of 8 seconds.
        scaled_lifetime: int
        #: Prefix Length Code.
        plc: int

    class AddressRegistrationFlags(TypedDict):
        """Address Registration option flags (:rfc:`8505#section-4.1`).

        .. versionadded:: 1.13.0

        """

        #: Reserved, the high-order bit (:rfc:`9926#section-7.2`).
        reserved2: int
        #: C flag (:rfc:`8928#section-4.2`).
        c_flag: int
        #: P-Field (:rfc:`9685#section-7.1`).
        p_field: int
        #: I field.
        i_field: int
        #: R flag.
        r_flag: int
        #: T flag.
        t_flag: int

    class SixLoWPANContextFlags(TypedDict):
        """6LoWPAN Context option Res, C flag and CID (:rfc:`6775#section-4.2`).

        .. versionadded:: 1.13.0

        """

        #: Res, the high-order 3 bits.
        reserved1: int
        #: Context compression flag.
        c_flag: int
        #: Context Identifier.
        cid: int

    class RouterRenumberingFlags(TypedDict):
        """Flags of a Router Renumbering message (:rfc:`2894#section-3.1`).

        .. versionadded:: 1.13.0

        """

        #: Test command.
        t_flag: int
        #: Result requested.
        r_flag: int
        #: All interfaces.
        a_flag: int
        #: Site-specific.
        s_flag: int
        #: Processed previously.
        p_flag: int
        #: Reserved.
        res: int

    class HAADFlags(TypedDict):
        """Home Agent Address Discovery flags and Reserved (:rfc:`3963#section-7.1`, :rfc:`3963#section-7.2`).

        .. versionadded:: 1.13.0

        """

        #: Mobile Router Support flag.
        r_flag: int
        #: Reserved.
        reserved: int

    class MPAFlags(TypedDict):
        """Mobile Prefix Advertisement flags and Reserved (:rfc:`6275#section-6.8`).

        .. versionadded:: 1.13.0

        """

        #: Managed Address Configuration flag.
        m_flag: int
        #: Other Stateful Configuration flag.
        o_flag: int
        #: Reserved.
        reserved: int

    class FMIPv6HIFlags(TypedDict):
        """Flags and Reserved of an FMIPv6 HI (:rfc:`5268#section-6.2.1`).

        .. versionadded:: 1.13.0

        """

        #: Assigned address configuration flag.
        s_flag: int
        #: Buffer flag.
        u_flag: int
        #: Reserved.
        reserved: int

    class CryptoIDLength(TypedDict):
        """Reserved1 and a length of a Crypto-ID Parameters or NDP Signature option (:rfc:`8928#section-4.3`).

        .. versionadded:: 1.13.0

        """

        #: Reserved1.
        reserved: int
        #: Public Key Length or Signature Length, in octets.
        length: int

    class DuplicateAddressStatus(TypedDict):
        """Status octet of a Duplicate Address message (:rfc:`6775#section-4.4`; :rfc:`9010#section-8` by inference).

        .. versionadded:: 1.13.0

        """

        #: Reserved, the two high-order bits.
        reserved: int
        #: Status.
        status: int

    class EDARFlags(TypedDict):
        """Flags octet of an Extended Duplicate Address Request (:rfc:`9685#section-7.2`).

        .. versionadded:: 1.13.0

        """

        #: P-Field.
        p: int
        #: Reserved.
        reserved: int

    class EDARPrefixLength(TypedDict):
        """Last octet of an EDAR registering a prefix (:rfc:`9926#section-7.3`).

        .. versionadded:: 1.13.0

        """

        #: Reserved, the r bit.
        r: int
        #: Prefix Length.
        prefix_length: int

    class ExtendedEchoRequestFlags(TypedDict):
        """Reserved bits and L bit of an Extended Echo Request message (:rfc:`8335#section-2`).

        .. versionadded:: 1.13.0

        """

        #: Reserved.
        reserved: int
        #: Local.
        l: int

    class ExtendedEchoReplyFlags(TypedDict):
        """State and flags of an Extended Echo Reply message (:rfc:`8335#section-3`).

        .. versionadded:: 1.13.0

        """

        #: State.
        state: int
        #: Reserved.
        reserved: int
        #: Active.
        a: int
        #: IPv4.
        ipv4: int
        #: IPv6.
        ipv6: int


def icmpv6_data_selector(pkt: 'dict[str, Any]') -> 'Field':
    """Selector function for :attr:`ICMPv6.data` field.

    Args:
        pkt: Packet data.

    Returns:
        A :class:`~pcapkit.corekit.fields.misc.SchemaField` wrapped
        :class:`~pcapkit.protocols.internet.icmpv6.schema.ICMPv6Type` instance
        based on :attr:`ICMPv6.type <pcapkit.protocols.internet.icmpv6.schema.ICMPv6.type>`.

    """
    type = cast('Enum_Type', pkt['type'])
    schema = ICMPv6Type.registry[type]
    # NOTE: ``type``, ``code`` and ``checksum`` have already been deducted
    # from ``__length__``, so it is exactly the message body length.
    length = cast('int', pkt['__length__'])
    fixed = ND_OPTIONS_OFFSET.get(
        type, MLD_FIXED_LENGTH.get(type, MIPV6_FIXED_LENGTH.get(type, SEND_OPTIONS_OFFSET.get(type))))
    if schema is DuplicateAddress:
        fixed = DUPLICATE_ADDRESS_OPTIONS_OFFSET.get(cast('int', pkt['code']) & 0x0F)
    if schema is FMIPv6:
        # NOTE: Its Subtype, in the body, decides its fixed part, so the longest is taken (#3751).
        fixed = max(FMIPV6_OPTIONS_OFFSET.values())
    # NOTE: On its own a message ends with the octets captured; inside a frame its lengths say where (#2848), and
    # a message they declare short of its fixed part ends there, its fields past it read as cut (#3516, #3751, #3753).
    cut = not frame_depth.get() or fixed is not None and length < fixed - 4
    # NOTE: So does, under scapy, a Node Information message they declare short of its Nonce's end, as Scapy 2.8.0
    # reads a short Nonce (#3753).
    cut = cut or (config.MIMIC == 'scapy' and length < 12
                  and type in (Enum_Type.ICMP_Node_Information_Query, Enum_Type.ICMP_Node_Information_Response))
    packet = carry_cut({}) if cut else {}
    return SchemaField(length=length, schema=schema, packet=packet)


def mldv2_query_present(pkt: 'dict[str, Any]') -> 'bool':
    """Test function for :attr:`MLDQuery.ext`.

    A Query of 28 or more octets is MLDv2's, and one of fewer MLDv1's
    (:rfc:`9777#section-8.1`): 28 octets leave at least 4 past the 20 read
    before :attr:`MLDQuery.ext`, behind the 4 of the ICMPv6 header. A Query of
    25 to 27 octets, which neither version defines, reads as MLDv1, the octets
    past its 24 kept.

    On the packing path ``'ext'`` is already in ``pkt``, and the question is
    whether an :class:`ext <MLDv2QueryExtension>` value was given.

    Under :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'``, the octets
    captured count instead, as Scapy 2.8.0's ``_IPv6GuessPayload`` reads a
    Query the capture cuts short of 28 octets as ``ICMPv6MLQuery``, MLDv1's,
    the octets past its 24 a ``Raw`` (:issue:`3471`).

    Args:
        pkt: Packet data.

    Returns:
        Whether :attr:`MLDQuery.ext` should be parsed (unpacking) or packed
        (packing).

    .. versionadded:: 1.7.0

    """
    if 'ext' in pkt:
        return pkt['ext'] is not None
    if config.MIMIC == 'scapy':
        outer = cast('dict[str, Any]', pkt.get('__packet__') or {})
        return _scapy_octets_held(outer, 'data', cast('int', pkt['__length__'])) >= 4
    return pkt['__length__'] >= 4


def mldv2_record_count(pkt: 'dict[str, Any]') -> 'int':
    """Count callback for :attr:`MLDv2Report.records`.

    Args:
        pkt: Packet data.

    Returns:
        :attr:`MLDv2Report.num_records`, for a message parsed on its own;
        otherwise ``-1``, counting none: inside a frame its lengths say where the
        message ends, and on the packing path ``'records'`` is already in
        ``pkt``. Records counted past the data are then a cut, which
        :meth:`Schema.unpack <pcapkit.protocols.schema.Schema.unpack>` records.

    Raises:
        ProtocolError: If the records counted, at the 20 fixed octets of each,
            behind the 8 octets ahead of them, reach past the
            :data:`~pcapkit.corekit.const.ip_header.IP_MAX_LENGTH` octets
            an IP payload holds, so the count is no cut but one the message
            cannot carry.

    .. versionadded:: 1.7.0

    """
    count = pkt.get('num_records')  # type: Optional[int]
    if count is None or 'records' in pkt or frame_depth.get():
        return -1
    # NOTE: The 8 octets ahead of the records count against the IP payload too.
    if 8 + 20 * count > IP_MAX_LENGTH:
        raise ProtocolError(f'ICMPv6: {count} multicast address records cannot fit in one IP payload')
    return count


def mldv2_source_length(pkt: 'dict[str, Any]') -> 'int':
    """Length of :attr:`MLDv2QueryExtension.sources`.

    Args:
        pkt: Packet data.

    Returns:
        16 octets for each of the Number of Sources (:rfc:`9777#section-5.1.10`).
        Inside a frame whose lengths end the message within the data, those of
        the whole addresses among the octets the message has left alone, the
        rest left to :attr:`MLDv2QueryExtension.data`: a count past the message
        is no cut, and
        :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_mld_query`
        reports it (:issue:`3418`). A Query the capture cut, or one on its own,
        where the end of the data is a cut (:issue:`2880`), reads them, as cut.
        Under :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'``, the whole
        addresses either way, as Scapy 2.8.0's ``IP6ListField.getfield`` reads
        ``ICMPv6MLQuery2``'s (:issue:`3407`), and of a Query the capture cuts
        inside the list, the whole addresses captured, the rest left to
        :attr:`MLDv2QueryExtension.data`, silently, as Scapy reads the octets
        captured as the whole message (:issue:`3436`).

    .. versionadded:: 1.10.0

    """
    length = cast('int', pkt['num_sources']) * 16
    if config.MIMIC == 'scapy':
        return min(length, _scapy_octets_left(pkt, 'ext') // 16 * 16)
    if _message_held(pkt):
        return min(length, max(cast('int', pkt['__length__']), 0) // 16 * 16)
    return length


def mldv2_record_source_length(pkt: 'dict[str, Any]') -> 'int':
    """Length of :attr:`MulticastAddressRecord.sources`.

    Args:
        pkt: Packet data.

    Returns:
        16 octets for each of the Number of Sources (:rfc:`9777#section-5.2.8`).
        Inside a frame whose lengths end the message within the data, past the
        record's Multicast Address, those of the whole addresses among the
        octets the message has left, the rest left to :attr:`MLDv2Report.data`,
        see :func:`mldv2_aux_data_length`: a count past the message is no cut,
        and
        :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_mldv2_report`
        reports it (:issue:`3433`). A Report the capture cut, or one on its
        own, where the end of the data is a cut (:issue:`2880`), reads them, as
        cut. Under :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'``, the
        whole addresses either way, as Scapy 2.8.0's ``IP6ListField.getfield``
        reads ``ICMPv6MLDMultAddrRec``'s (:issue:`3414`), and of a Report the
        capture cuts inside the list, the whole addresses captured, the rest
        left as above, silently, as Scapy reads the octets captured as the
        whole message (:issue:`3436`).

    .. versionadded:: 1.10.0

    """
    length = cast('int', pkt['num_sources']) * 16
    if config.MIMIC == 'scapy':
        return min(length, _scapy_octets_left(pkt, 'records') // 16 * 16)
    # NOTE: A record whose fields ahead of the sources overrun the message is no count past it (#3433).
    if _message_held(pkt) and cut_at(pkt) is None:
        return min(length, max(cast('int', pkt['__length__']), 0) // 16 * 16)
    return length


def mldv2_aux_data_length(pkt: 'dict[str, Any]') -> 'int':
    """Length of :attr:`MulticastAddressRecord.aux_data`.

    Args:
        pkt: Packet data.

    Returns:
        4 octets for each 32-bit word of the Aux Data Len
        (:rfc:`9777#section-5.2.7`). Inside a frame whose lengths end the
        message within the data, of a record whose sources it holds, those of
        them the message holds: Auxiliary Data past the message is no cut, and
        :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_mldv2_report`
        reports it (:issue:`3444`). Where :func:`mldv2_record_source_length`
        read whole addresses, fewer than counted, the octets the message has
        left, which :meth:`MLDv2Report.post_process` gives to
        :attr:`MLDv2Report.data`, so that no record is read from them: all of
        them, as the message ends before the Auxiliary Data (:issue:`3433`),
        and under :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'`` those past
        the Aux Data Len's (:issue:`3414`). On packing, but under ``'scapy'``,
        the ``aux_data`` given, up to the Aux Data Len's, with no zeros filled
        out past it: a fresh construction has filled it out, and refused
        octets past it, see
        :meth:`ICMPv6._make_address_record
        <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_address_record>`,
        and a rebuild writes the octets read (:issue:`3444`).

        Under ``'scapy'``, the octets the Aux Data Len counts, as Scapy 2.8.0's
        ``StrLenField`` reads ``ICMPv6MLDMultAddrRec``'s ``auxdata``, up to
        those the message has left, so that one past it is no cut; on packing,
        the ``aux_data`` given, as Scapy builds it (:issue:`3435`). Of a Report
        the capture cuts inside the record's sources or Auxiliary Data, up to
        the octets captured, silently, as Scapy reads those as the whole
        message (:issue:`3436`).

    .. versionadded:: 1.10.0

    """
    scapy = config.MIMIC == 'scapy'
    # NOTE: Scapy 2.8.0 counts the Aux Data Len in octets (#3435).
    length = cast('int', pkt['aux_data_len']) * (1 if scapy else 4)
    short = len(pkt['sources']) < cast('int', pkt['num_sources'])
    # NOTE: On the packing path ``aux_data`` is already in ``pkt``, and a construction has filled it out (#3444).
    if 'aux_data' in pkt:
        return len(pkt['aux_data']) if scapy else min(length, len(pkt['aux_data']))
    left = _scapy_octets_left(pkt, 'records') if scapy else max(cast('int', pkt['__length__']), 0)
    if not short or cut_at(pkt) is not None:
        # NOTE: Scapy's ``StrLenField`` reads the octets the message holds, silently (#3435), as the others
        # read those a message the data holds has (#3444); a list the data ends inside is a cut.
        held = scapy or (cut_at(pkt) is None and _message_held(pkt))
        return min(length, left) if held else length
    return left if scapy or _message_held(pkt) else length


def _message_held(pkt: 'dict[str, Any]') -> 'bool':
    """Whether the data holds the whole MLDv2 message a source list is read in.

    Args:
        pkt: Packet data of the schema holding the list.

    Returns:
        Whether it is read inside a frame, whose lengths say where the message
        ends, and the enclosing Query or Report recorded no cut where the data
        ends inside the message (:issue:`3418`, :issue:`3433`).

    """
    return frame_depth.get() > 0 and cut_at(pkt.get('__packet__', {})) is None


def _scapy_octets_left(pkt: 'dict[str, Any]', name: 'str') -> 'int':
    """Octets an MLDv2 or ND message has left under :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'``.

    Args:
        pkt: Packet data of the schema a list is read in, whose
            ``__packet__`` is the schema reading it in the field ``name``.
        name: That field: a Query's ``ext``, a Report's ``records``, or, for
            an ND option, the ICMPv6 header's ``data``.

    Returns:
        The octets the message has left, ``__length__``, at least none. Where
        the capture cuts ``name`` short of the message its frame declares, past
        the fields ahead of the list, those of them the data holds, as Scapy
        2.8.0 reads the octets captured as the whole message: a list or
        Auxiliary Data the capture cuts reads as one the message ends inside,
        silently (:issue:`3436`, :issue:`3450`). A cut ahead of the list stays
        the short read's.

    """
    return _scapy_octets_held(cast('dict[str, Any]', pkt.get('__packet__') or {}), name,
                              cast('int', pkt['__length__']))


def _scapy_octets_held(packet: 'dict[str, Any]', name: 'str', left: 'int') -> 'int':
    """Octets of ``left`` that the data holds under :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'``.

    Args:
        packet: Packet data of the schema whose field ``name`` is being read.
        name: That field, which reads the ``__length__`` octets ``packet`` had
            left.
        left: Octets of ``name`` left to read, to the message's end.

    Returns:
        ``left``, at least none. Where the capture cuts ``name`` short of the
        message its frame declares, past the octets of it read so far, those
        of them the data holds, as Scapy 2.8.0's ``IPv6.extract_padding``
        gives it the octets captured as the whole message (:issue:`3436`,
        :issue:`3471`).

    """
    record = cut_at(packet)
    if record is not None and record[0] == name:
        # NOTE: ``name`` is the ``__length__`` octets ``packet`` had left, ``record[1]`` of them held (#3436).
        held = left - (cast('int', packet['__length__']) - record[1])
        if held >= 0:
            return held
    return max(left, 0)


def _capture_cut(pkt: 'dict[str, Any]') -> 'bool':
    """Whether the capture cuts short the ICMPv6 message an ND option is read in.

    Args:
        pkt: Option unpacked so far.

    Returns:
        Whether the ICMPv6 header recorded a short read of its message body,
        the data ending before the length its frame declares (:issue:`3417`).

    """
    return cut_at(pkt.get('__packet__') or {}) is not None


def _scapy_capture_cut(pkt: 'dict[str, Any]') -> 'bool':
    """Whether an ND option reads a message the capture cuts as Scapy 2.8.0 reads the octets captured.

    Args:
        pkt: Option unpacked so far, or the packet data it is unpacked with.

    Returns:
        Whether :data:`~pcapkit.utilities.config.MIMIC` is ``'scapy'`` and the
        capture cuts the message, as :func:`_capture_cut` tells, while
        :data:`~pcapkit.utilities.contextvars.scapy_reads_captured` holds:
        ``IPv6.extract_padding`` gives Scapy those octets alone as the message
        (:issue:`3450`).

    """
    return config.MIMIC == 'scapy' and _capture_cut(pkt) and scapy_reads_captured.get()


def _wireshark_additional_data(data: 'bytes', count: 'int') -> 'int':
    """Octets of an MLDv2 Report's Additional Data that Wireshark reads a record past the end of.

    Args:
        data: Octets of a Report the data holds whole, past the 8 ahead of
            its records: the records and the Additional Data
            (:rfc:`9777#section-5.2.12`).
        count: Number of Records.

    Returns:
        The octets past the ``count`` records ``dissect_mldrv2`` reads, as it
        reads records on to the end of the message whatever Number of Records
        counts, where a field of one past them runs past ``data``, ending the
        frame "Malformed Packet"; otherwise ``-1`` (:issue:`3434`).

    """
    offset, length, index, start = 0, len(data), 0, -1
    while offset < length:
        if index == count:
            start = offset
        # NOTE: The 20 octets ahead of a record's sources (RFC 9777 section 5.2).
        end = offset + 20
        if end <= length:
            end += 16 * int.from_bytes(data[offset + 2:offset + 4], 'big') + 4 * data[offset + 1]
        if end > length:
            return length - start if index >= count else -1
        offset, index = end, index + 1
    return -1


def _mldv2_record_overrun(data: 'bytes', count: 'int') -> 'tuple[str, int, int]':
    """Where the first of an MLDv2 Report's records that ``data`` does not hold whole runs past it.

    Args:
        data: Octets of a Report past the 8 ahead of its records, as the data
            holds them.
        count: Number of Records.

    Returns:
        The count the field ``data`` ends inside answers to, ``''`` where it
        holds the ``count`` records whole (:rfc:`9777#section-5.2`):
        ``'num_records'`` for one of a record's 20 octets ahead of its sources,
        ``'num_sources'`` for a source, and ``'aux_data_len'`` for its
        Auxiliary Data; the octet that record starts at; and the octet past
        that field, as ``dissect_mldrv2`` reads Record Type, Aux Data Len,
        Number of Sources, Multicast Address and each source in turn and the
        Auxiliary Data whole (:issue:`3444`).

    """
    offset, length = 0, len(data)
    for _ in range(count):
        if offset + 20 > length:
            # NOTE: Record Type, Aux Data Len, Number of Sources and Multicast Address end 1, 2, 4 and 20 octets in.
            return 'num_records', offset, offset + next(end for end in (1, 2, 4, 20) if offset + end > length)
        sources = int.from_bytes(data[offset + 2:offset + 4], 'big')
        if offset + 20 + 16 * sources > length:
            return 'num_sources', offset, offset + 20 + ((length - offset - 20) // 16 + 1) * 16
        end = offset + 20 + 16 * sources + 4 * data[offset + 1]
        if end > length:
            return 'aux_data_len', offset, end
        offset = end
    return '', offset, offset


def nd_option_length(pkt: 'dict[str, Any]', offset: 'int') -> 'int':
    """Octets an ND option's Length declares past its first ``offset``.

    The Length counts the whole option in units of 8 octets
    (:rfc:`4861#section-4.6`).

    Args:
        pkt: Option unpacked so far.
        offset: Octets of the option ahead of the field sized.

    Returns:
        ``Length * 8 - offset``, or ``0`` for a Length of zero, which the
        option list refuses (:rfc:`4861#section-4.6`).

    .. versionadded:: 1.9.0

    """
    return max(pkt['length'] * 8 - offset, 0)


def nd_option_octets(option: 'NDOption') -> 'int':
    """Return the octets an ND option takes, as its Length declares them.

    Args:
        option: Option unpacked schema.

    Returns:
        Its ``length``, in units of 8 octets (:rfc:`4861#section-4.6`); the
        :class:`~pcapkit.corekit.fields.collections.OptionField` of
        :func:`nd_options` ends each option there (:issue:`3236`,
        :issue:`3258`).

    .. versionadded:: 1.10.0

    """
    return cast('int', option.length) * 8


def nd_option_length_mimic(engine: 'str', option: 'NDOption', mismatch: 'LengthMismatch',
                           ) -> 'Optional[Literal["accept", "fields", "refuse"]]':
    """Return what an engine does with an ND option whose Length disagrees with its fields.

    Args:
        engine: The engine :data:`~pcapkit.utilities.config.MIMIC` names.
        option: Option unpacked schema, by its fields.
        mismatch: How its Length disagrees with them.

    Returns:
        How :meth:`OptionField._mimic_length
        <pcapkit.corekit.fields.collections.OptionField._mimic_length>` frames
        and reports it, as :ref:`ICMPv6's Mimic Mode table <mimic-mode-icmpv6>`
        lists for each engine: Wireshark flags octets a long one leaves, but
        reads an even Length's RDNSS (:issue:`3417`) or Source or Target
        Address List option (:issue:`3416`) on to the end of the address it
        ends inside, and an RSA Signature or Proxy Signature option's Reserved
        and Key Hash whatever its Length (:issue:`3545`), each refused past
        the message; and Scapy frames an option its classes fix
        the fields of by them (:issue:`3296`), a Source or Target Link-Layer
        Address option's among them, as :func:`link_layer_address_length` reads
        it (:issue:`3415`), whether or not they run past the message
        (:issue:`3517`), and an RDNSS option (:issue:`3407`) or an Address List
        option (:issue:`3416`) of an even Length by its whole addresses, where
        the area holds them, any other by its Length, silently. An RSA
        Signature or Proxy Signature option of a Length short of its fields
        reaches it as the :class:`UnknownOption` that
        :meth:`NDOptionField._read_by_length` reads it as (:issue:`3545`).

    .. versionadded:: 1.10.0

    """
    listed = mismatch.declared > mismatch.fields and option.type in (
        Enum_NDOption.Recursive_DNS_Server_Option, Enum_NDOption.Source_Address_List,
        Enum_NDOption.Target_Address_List,
    )
    if engine == 'wireshark':
        if mismatch.past:
            return 'refuse'
        if listed:
            # NOTE: dissect_icmpv6_nd_opt reads 16 octets from the last 8 an even Length holds (#3416, #3417).
            return 'refuse' if mismatch.declared + 8 > mismatch.left else 'accept'
        if mismatch.fields > mismatch.declared:
            return 'accept'
        return None
    if engine == 'scapy':
        fixed = option.type in (
            Enum_NDOption.Source_Link_layer_Address, Enum_NDOption.Target_Link_layer_Address,
            Enum_NDOption.Prefix_Information, Enum_NDOption.MTU, Enum_NDOption.Advertisement_Interval_Option,
            Enum_NDOption.Home_Agent_Information_Option, Enum_NDOption.PREF64_option,
        )
        # NOTE: Scapy 2.8.0's IP6ListField reads whole addresses and leaves the rest to the next option (#3407);
        # its classes' fixed fields are read whatever follows, so octets declared past a capture decide nothing (#3517).
        return 'fields' if fixed or listed and mismatch.fields <= mismatch.left else 'accept'
    return None


def link_layer_address_length(pkt: 'dict[str, Any]') -> 'int':
    """Length of :attr:`LinkLayerAddressOption.link_layer_address`.

    Args:
        pkt: Option unpacked so far.

    Returns:
        The octets its Length declares past the Type and Length, as
        :func:`nd_option_length` gives them (:rfc:`4861#section-4.6.1`). Under
        :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'``, six whatever the
        Length, as Scapy 2.8.0's ``ICMPv6NDOptSrcLLAddr`` and
        ``ICMPv6NDOptDstLLAddr`` read a ``SourceMACField``, the octets past
        them read as the next option, as :func:`nd_option_length_mimic` has it
        (:issue:`3415`).

    .. versionadded:: 1.10.0

    """
    if config.MIMIC == 'scapy':
        return 6
    return nd_option_length(pkt, 2)


def address_list_length(pkt: 'dict[str, Any]') -> 'int':
    """Length of :attr:`AddressListOption.addresses`.

    Args:
        pkt: Option unpacked so far.

    Returns:
        16 octets for each of the ``(Length - 1) / 2`` addresses
        (:rfc:`3122#section-3.1`). An even Length leaves the octets of half an
        address, which the option list reports, or reads as the next option
        under :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'``, as
        :func:`nd_option_length_mimic` has it. Under ``'scapy'``, at most
        those of the whole addresses the message holds, as Scapy 2.8.0's
        ``IP6ListField.getfield`` reads ``ICMPv6NDOptSrcAddrList``'s and
        ``ICMPv6NDOptTgtAddrList``'s, the rest read as the next option too
        (:issue:`3417`), and of a message the capture cuts inside or past the
        list, those of the whole addresses captured, as Scapy reads the octets
        captured as the whole message, unless pcapkit refuses those past them,
        which reads as unset (:issue:`3450`); one it cuts ahead of the list
        is the short read.

    .. versionadded:: 1.10.0

    """
    length = max(cast('int', pkt['length']) - 1, 0) // 2 * 16
    if config.MIMIC == 'scapy':
        return _scapy_address_length(pkt, length)
    return length


def rdnss_address_length(pkt: 'dict[str, Any]') -> 'int':
    """Length of :attr:`RDNSSOption.addresses`.

    Args:
        pkt: Option unpacked so far.

    Returns:
        16 octets for each of the ``(Length - 1) / 2`` addresses
        (:rfc:`8106#section-5.1`). An even Length leaves the octets of half an
        address, which the option list reports (:issue:`3258`), or reads as
        the next option under :data:`~pcapkit.utilities.config.MIMIC`
        ``'scapy'``, as :func:`nd_option_length_mimic` has it
        (:issue:`3407`), and a Length of 1 is one
        :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_rdnss`
        warns of (:rfc:`8106#section-5.3.1`) but under ``'wireshark'`` and
        ``'scapy'``. Under ``'scapy'``, at most those of the whole addresses
        the message holds, as Scapy 2.8.0's ``IP6ListField.getfield`` reads
        ``ICMPv6NDOptRDNSS``'s, the rest read as the next option too
        (:issue:`3417`), and of a message the capture cuts inside or past the
        list, those of the whole addresses captured, as Scapy reads the octets
        captured as the whole message, unless pcapkit refuses those past them,
        which reads as unset (:issue:`3450`); one it cuts ahead of the list
        is the short read.

    .. versionadded:: 1.9.0

    """
    length = max(cast('int', pkt['length']) - 1, 0) // 2 * 16
    if config.MIMIC == 'scapy':
        return _scapy_address_length(pkt, length)
    return length


def _scapy_address_length(pkt: 'dict[str, Any]', length: 'int') -> 'int':
    """Length of an ND option's address list under :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'``.

    Args:
        pkt: Option unpacked so far: an RDNSS, Source Address List or Target
            Address List option.
        length: Octets of the addresses its Length declares.

    Returns:
        ``length``, at most the whole addresses of the octets
        :func:`_scapy_octets_left` gives: those the message has left or, where
        the capture cuts it inside or past the list, those captured, the rest
        read as the next option, as Scapy 2.8.0 reads the octets captured
        (:issue:`3450`); a cut in the option's fixed fields leaves the list no
        octet captured, so its short read holds the addresses the Length
        declares as zeros. ``length``, as unset, where ``ICMPv6.unpack`` reads
        the message again since pcapkit refuses the octets past the whole
        addresses captured, and where the option list reads a list whose
        Length runs past the message to that Length (:issue:`3499`).

    """
    if _scapy_to_length.get() or _capture_cut(pkt) and not scapy_reads_captured.get():
        return length
    return min(length, _scapy_octets_left(pkt, 'data') // 16 * 16)


def haad_address_length(pkt: 'dict[str, Any]') -> 'int':
    """Length of :attr:`HomeAgentAddressDiscoveryReply.addresses`.

    Args:
        pkt: Packet data.

    Returns:
        16 octets for each whole address the message has left, as its
        remaining length gives their number (:rfc:`6275#section-6.6`), the
        rest left to :attr:`HomeAgentAddressDiscoveryReply.data`. Under
        :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'``, of a message the
        capture cuts, those of the whole addresses captured, as Scapy 2.8.0's
        ``IP6ListField`` reads ``ICMPv6HAADReply``'s ``addresses`` from the
        octets captured as the whole message.

    .. versionadded:: 1.13.0

    """
    if config.MIMIC == 'scapy':
        return _scapy_octets_left(pkt, 'data') // 16 * 16
    return max(cast('int', pkt['__length__']), 0) // 16 * 16


def duplicate_address_edar(pkt: 'dict[str, Any]') -> 'Optional[bool]':
    """Test function for the fields of :class:`DuplicateAddress`.

    Args:
        pkt: Packet data.

    Returns:
        Whether the message is an EDAR, a Duplicate Address Request of a Code
        Suffix other than 0, whose first octet holds the P-Field
        (:rfc:`9685#section-7.2`), none being one under
        :data:`~pcapkit.utilities.config.MIMIC` ``'wireshark'``, as
        ``dissect_icmpv6`` reads a Status there; :data:`None` for a Code Suffix
        :data:`~pcapkit.protocols.internet.icmpv6.const.DUPLICATE_ADDRESS_ROVR_LENGTH`
        sizes no ROVR for, whose body is kept as its octets.

    .. versionadded:: 1.13.0

    """
    suffix = cast('int', pkt.get('code', 0)) & 0x0F
    if suffix not in DUPLICATE_ADDRESS_ROVR_LENGTH:
        return None
    return suffix > 0 and pkt.get('type') == Enum_Type.Duplicate_Address_Request and config.MIMIC != 'wireshark'


def fmipv6_message_present(pkt: 'dict[str, Any]') -> 'bool':
    """Test function for the fields of :class:`FMIPv6` past its Subtype.

    Args:
        pkt: Packet data.

    Returns:
        Whether the Subtype is one
        :data:`~pcapkit.protocols.internet.icmpv6.const.FMIPV6_OPTIONS_OFFSET`
        holds (:rfc:`5568#section-6.1`, :rfc:`5268#section-6.2`).

    .. versionadded:: 1.13.0

    """
    return pkt['subtype'] in FMIPV6_OPTIONS_OFFSET


@schema_final
class ICMPv6(Schema):
    """Header schema for ICMPv6 packet."""

    #: ICMPv6 type.
    type: 'Enum_Type' = EnumField(length=1, namespace=Enum_Type)
    #: ICMPv6 code.
    code: 'int' = UInt8Field()
    #: Checksum.
    checksum: 'bytes' = BytesField(length=2)
    #: Message body, selected by :attr:`type`.
    data: 'ICMPv6Type' = SwitchField(selector=icmpv6_data_selector)

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes',
                     data: 'bytes | ICMPv6Type') -> 'None': ...


class ICMPv6Type(EnumSchema[Enum_Type]):
    """Header schema for ICMPv6 type-specific message body."""

    __default__ = lambda: Unknown


@schema_final
class Unknown(ICMPv6Type):
    """Header schema for ICMPv6 message of unknown type."""

    #: Message body.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, data: 'bytes') -> 'None': ...


@schema_final
class DestinationUnreachable(ICMPv6Type, code=Enum_Type.Destination_Unreachable):
    """Header schema for ICMPv6 Destination Unreachable message.

    .. versionchanged:: 1.13.0

       The second word holds the length attribute (:rfc:`4884#section-4.4`).

    """

    #: Length attribute, in 64-bit words.
    length: 'int' = UInt8Field()
    #: Unused.
    unused: 'bytes' = PaddingField(length=3)
    #: Original datagram field, and the extension structure after it.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, length: 'int', unused: 'bytes', data: 'bytes') -> 'None': ...


@schema_final
class PacketTooBig(ICMPv6Type, code=Enum_Type.Packet_Too_Big):
    """Header schema for ICMPv6 Packet Too Big message."""

    #: MTU of the link that could not forward the invoking packet.
    mtu: 'int' = UInt32Field()
    #: As much of the invoking packet as fits the minimum IPv6 MTU.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, mtu: 'int', data: 'bytes') -> 'None': ...


@schema_final
class TimeExceeded(ICMPv6Type, code=Enum_Type.Time_Exceeded):
    """Header schema for ICMPv6 Time Exceeded message.

    .. versionchanged:: 1.13.0

       The second word holds the length attribute (:rfc:`4884#section-4.5`).

    """

    #: Length attribute, in 64-bit words.
    length: 'int' = UInt8Field()
    #: Unused.
    unused: 'bytes' = PaddingField(length=3)
    #: Original datagram field, and the extension structure after it.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, length: 'int', unused: 'bytes', data: 'bytes') -> 'None': ...


@schema_final
class ParameterProblem(ICMPv6Type, code=Enum_Type.Parameter_Problem):
    """Header schema for ICMPv6 Parameter Problem message."""

    #: Pointer.
    pointer: 'int' = UInt32Field()
    #: As much of the invoking packet as fits the minimum IPv6 MTU.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, pointer: 'int', data: 'bytes') -> 'None': ...


@schema_final
class Echo(ICMPv6Type, code=[Enum_Type.Echo_Request, Enum_Type.Echo_Reply]):
    """Header schema for ICMPv6 Echo Request/Reply message."""

    #: Identifier.
    id: 'int' = UInt16Field()
    #: Sequence number.
    seq: 'int' = UInt16Field()
    #: Data.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, id: 'int', seq: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=redefined-builtin


@schema_final
class MLDv2QueryExtension(Schema):
    """Header schema for the fields an MLDv2 Query adds (:rfc:`9777#section-5.1`).

    They follow the 24 octets of an MLDv1 Query (:rfc:`2710#section-3`).

    .. versionadded:: 1.7.0

    """

    #: Flags, S Flag and QRV.
    flags: 'MLDv2QueryFlags' = BitField(length=1, namespace={
        'flags': (0, 4),
        's_flag': (4, 1),
        'qrv': (5, 3),
    })
    #: Querier's Query Interval Code (:rfc:`9777#section-5.1.9`).
    qqic: 'int' = UInt8Field()
    #: Number of source addresses.
    num_sources: 'int' = UInt16Field()
    #: Source addresses (:rfc:`9777#section-5.1.11`), see
    #: :func:`mldv2_source_length`.
    sources: 'list[IPv6Address]' = ListField(
        length=mldv2_source_length,
        item_type=IPv6AddressField(),
    )
    #: Additional data (:rfc:`9777#section-5.1.12`), empty for a conformant
    #: sender. What the message leaves, as a trailer takes it, so a cut ends in
    #: the field it falls in.
    data: 'bytes' = PayloadField()

    if TYPE_CHECKING:
        def __init__(self, flags: 'MLDv2QueryFlags', qqic: 'int', num_sources: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     sources: 'list[IPv6Address | str | bytes | int]', data: 'bytes') -> 'None': ...


@schema_final
class MLDQuery(ICMPv6Type, code=Enum_Type.Multicast_Listener_Query):
    """Header schema for an MLD Multicast Listener Query message.

    Its first 20 octets are those of an MLDv1 Query (:rfc:`2710#section-3`);
    :attr:`ext` holds what an MLDv2 Query adds (:rfc:`9777#section-5.1`), see
    :func:`mldv2_query_present`.

    .. versionadded:: 1.7.0

    """

    #: Maximum Response Delay of MLDv1, or Maximum Response Code of MLDv2.
    max_resp_code: 'int' = UInt16Field()
    #: Reserved.
    reserved: 'bytes' = BytesField(length=2)
    #: Multicast address.
    multicast_address: 'IPv6Address' = IPv6AddressField()
    #: Fields an MLDv2 Query adds, :data:`None` on an MLDv1 Query.
    ext: 'Optional[MLDv2QueryExtension]' = ConditionalField(
        SchemaField(length=lambda pkt: pkt['__length__'], schema=MLDv2QueryExtension),
        mldv2_query_present,
    )
    #: Octets past the 24 of an MLDv1 Query, what the message leaves; empty on
    #: an MLDv2 Query, whose :attr:`ext` holds them.
    data: 'bytes' = PayloadField()

    if TYPE_CHECKING:
        def __init__(self, max_resp_code: 'int', reserved: 'bytes',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     multicast_address: 'IPv6Address | str | bytes | int',
                     ext: 'Optional[MLDv2QueryExtension]', data: 'bytes') -> 'None': ...


@schema_final
class MLDv1(ICMPv6Type, code=[Enum_Type.Multicast_Listener_Report, Enum_Type.Multicast_Listener_Done]):
    """Header schema for an MLDv1 Multicast Listener Report or Done message (:rfc:`2710#section-3`).

    .. versionadded:: 1.7.0

    """

    #: Maximum Response Delay, zero but in a Query.
    max_resp_delay: 'int' = UInt16Field()
    #: Reserved.
    reserved: 'bytes' = BytesField(length=2)
    #: Multicast address.
    multicast_address: 'IPv6Address' = IPv6AddressField()
    #: Octets past the 24 :rfc:`2710#section-3` defines, what the message
    #: leaves.
    data: 'bytes' = PayloadField()

    if TYPE_CHECKING:
        def __init__(self, max_resp_delay: 'int', reserved: 'bytes',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     multicast_address: 'IPv6Address | str | bytes | int', data: 'bytes') -> 'None': ...


@schema_final
class MulticastAddressRecord(Schema):
    """Header schema for an MLDv2 multicast address record (:rfc:`9777#section-5.2`).

    .. versionadded:: 1.7.0

    .. versionchanged:: 1.10.0

       Inside a frame, :attr:`aux_data` past a message the data holds is the
       octets it holds, where it read as a cut (:issue:`3444`).

    """

    #: Record type (:rfc:`9777#section-5.2.13`).
    record_type: 'Enum_RecordType' = EnumField(length=1, namespace=Enum_RecordType)
    #: Auxiliary data length, in 32-bit words (:rfc:`9777#section-5.2.7`), or
    #: in octets under :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'``, see
    #: :func:`mldv2_aux_data_length`.
    aux_data_len: 'int' = UInt8Field(default=0)
    #: Number of source addresses.
    num_sources: 'int' = UInt16Field()
    #: Multicast address.
    multicast_address: 'IPv6Address' = IPv6AddressField()
    #: Source addresses (:rfc:`9777#section-5.2.10`), see
    #: :func:`mldv2_record_source_length`.
    sources: 'list[IPv6Address]' = ListField(
        length=mldv2_record_source_length,
        item_type=IPv6AddressField(),
    )
    #: Auxiliary data (:rfc:`9777#section-5.2.11`), see
    #: :func:`mldv2_aux_data_length`.
    aux_data: 'bytes' = BytesField(
        length=mldv2_aux_data_length,
        default=b'',
    )

    if TYPE_CHECKING:
        def __init__(self, record_type: 'Enum_RecordType | int', aux_data_len: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     num_sources: 'int', multicast_address: 'IPv6Address | str | bytes | int',
                     sources: 'list[IPv6Address | str | bytes | int]', aux_data: 'bytes') -> 'None': ...


class MLDv2RecordField(ListField[Schema]):
    """The multicast address records of an MLDv2 Report (:rfc:`9777#section-5.2`).

    The list is read with the whole remaining length, and ends at the records
    :attr:`MLDv2Report.num_records` counts, see :meth:`_reads_on`; the octets
    past them are the Report's Additional Data (:rfc:`9777#section-5.2.12`),
    which :meth:`MLDv2Report.post_process` gives to :attr:`MLDv2Report.data`.

    .. versionadded:: 1.10.0

    """

    @property
    def shortfall(self) -> 'int':
        """Number of the records counted that the octets last unpacked did not hold.

        None under :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'``, as Scapy
        2.8.0 reads the records the data holds and the octets past them as
        ``Raw``, so records counted past the data are no cut (:issue:`3434`).

        """
        return 0 if config.MIMIC == 'scapy' else super().shortfall

    def _reads_on(self, items: 'list[Schema]', left: 'int',
                  packet: 'dict[str, Any]') -> 'bool':
        """Whether the list reads a record past those it has read.

        Args:
            items: Records read so far.
            left: Octets of the list left to read, to the message's end.
            packet: Packet data of the Report.

        Returns:
            Whether :attr:`MLDv2Report.num_records` counts another record and,
            inside a frame, whose lengths say where the message ends, the
            message holds that record's 20 octets ahead of its sources
            (:rfc:`9777#section-5.2`), so that no record is read from the octets
            past those counted, or from too few left for one (:issue:`3434`):
            a count past the records the message holds is no cut, and
            :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_mldv2_report`
            reports it (:issue:`3444`). On its own the end of the data is a cut
            (:issue:`2880`), so a record it ends inside is read as cut, but
            under :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'``, as Scapy
            2.8.0 reads too few octets for one as ``Raw``: inside a frame, too
            few of those the capture holds, as it reads those as the whole
            message (:issue:`3471`).

        """
        if config.MIMIC == 'scapy':
            left = _scapy_octets_held(packet, 'records', left)
        # NOTE: Record Type, Aux Data Len, Number of Sources and Multicast Address take 20 octets.
        held = left >= 20 or not (frame_depth.get() or config.MIMIC == 'scapy')
        return len(items) < cast('int', packet['num_records']) and held


@schema_final
class MLDv2Report(ICMPv6Type, code=Enum_Type.Version_2_Multicast_Listener_Report):
    """Header schema for an MLDv2 Version 2 Multicast Listener Report message (:rfc:`9777#section-5.2`).

    Note:
        :attr:`records` is read with the whole remaining length, since the count
        cannot size it in octets, and ends at the :attr:`num_records` counted,
        see :class:`MLDv2RecordField`; :meth:`post_process` gives the rest to
        :attr:`data`, the message's Additional Data (:rfc:`9777#section-5.2.12`).
        Where the data ends before the records counted, see
        :func:`mldv2_record_count`.

    .. versionadded:: 1.7.0

    .. versionchanged:: 1.10.0

       :attr:`records` ends at the records :attr:`num_records` counts, where it
       read records from the octets past them, and from too few left for one,
       inside a frame (:issue:`3434`).

    """

    #: Flags (:rfc:`9777#section-5.2.3`).
    flags: 'int' = UInt16Field()
    #: Number of multicast address records, as on the wire.
    num_records: 'int' = UInt16Field()
    #: Multicast address records.
    records: 'list[MulticastAddressRecord]' = MLDv2RecordField(
        length=lambda pkt: pkt['__length__'],
        item_type=SchemaField(schema=MulticastAddressRecord),
        count=mldv2_record_count,
    )
    #: Additional data (:rfc:`9777#section-5.2.12`), empty for a conformant
    #: sender.
    data: 'bytes' = PayloadField()

    def post_process(self, packet: 'dict[str, Any]') -> 'Schema':  # pylint: disable=unused-argument
        """Reclaim the octets past :attr:`records` as :attr:`data`.

        Args:
            packet: Unpacked data.

        Returns:
            Revised schema.

        On unpacking, :attr:`records` leaves the octets past the records it
        reads, which are :attr:`data` (:issue:`3434`). A capture that ends past
        the records kept ends inside :attr:`data`, so the short read
        :meth:`unpack` recorded on :attr:`records` is moved there.

        Where the message ends inside the sources the last record counts, the
        octets its :attr:`~MulticastAddressRecord.aux_data` read, see
        :func:`mldv2_aux_data_length`, are reclaimed as :attr:`data` too: all of
        them, as the message holds no Auxiliary Data of that record
        (:issue:`3433`), and under :data:`~pcapkit.utilities.config.MIMIC`
        ``'scapy'`` those past its Aux Data Len's octets (:issue:`3414`,
        :issue:`3435`).

        """
        records = cast('list[MulticastAddressRecord]', self.records)  # type: ignore[redundant-cast]
        unpacking = packet.get('__length__', -1) >= 0
        consumed = -1
        if records:
            last = records[-1]
            aux = last.__buffer__.get('aux_data', b'')
            if config.MIMIC == 'scapy' and unpacking:
                # NOTE: Scapy 2.8.0 leaves the octets of a source a record's list ends inside to the next
                # layer (#3414), past the Aux Data Len's octets; it builds the Auxiliary Data given (#3435).
                kept = last.aux_data_len
            elif (len(last.sources) < last.num_sources and unpacking
                  and '__short_read__' not in self.__dict__ and '__short_read__' not in last.__dict__):
                # NOTE: Unpacking, as ``pack`` seeds ``__length__`` at -1: the sources run past a message
                # the data holds, which ends before the Auxiliary Data (#3433).
                kept = 0
            else:
                kept = len(aux)
            if len(aux) > kept:
                last.aux_data = last.__buffer__['aux_data'] = aux[:kept]
                consumed = len(self.__fields__['records'].pack(records, {}))
        if consumed < 0 and unpacking:
            read = sum(len(octets) for record in records for octets in record.__buffer__.values())
            if read < len(self.__buffer__['records']):
                consumed = read

        if consumed >= 0:
            raw = self.__buffer__['records']
            self.data = raw[consumed:]
            self.__buffer__['records'] = raw[:consumed]
            self.__buffer__['data'] = raw[consumed:]

            record = self.__dict__.get('__short_read__')
            if record is not None and record[0] == 'records' and record[1] > consumed:
                self.__dict__['__short_read__'] = ('data', record[1] - consumed)
        return self

    if TYPE_CHECKING:
        def __init__(self, flags: 'int', num_records: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     records: 'list[MulticastAddressRecord]', data: 'bytes') -> 'None': ...


class NDOption(EnumSchema[Enum_NDOption]):
    """Header schema for ICMPv6 Neighbor Discovery options (:rfc:`4861#section-4.6`).

    .. versionadded:: 1.9.0

    """

    __default__ = lambda: UnknownOption

    #: Option type.
    type: 'Enum_NDOption' = EnumField(length=1, namespace=Enum_NDOption)
    #: Option length, in units of 8 octets, type and length included.
    length: 'int' = UInt8Field()

    @classmethod
    def pre_unpack(cls, packet: 'dict[str, Any]') -> 'None':
        """Prepare ``packet`` data for unpacking process.

        Args:
            packet: packet data

        An option of a message parsed on its own, as
        :data:`~pcapkit.utilities.contextvars.frame_depth` tells, is read
        through :func:`~pcapkit.corekit.schema.short_read.carry_cut`: its octets
        end at most with the data, where the capture cut them (:issue:`2880`),
        so a field past the cut does not warn. So is one of a message a frame's
        capture cuts, under :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'``,
        as Scapy 2.8.0 reads the octets captured as the whole message
        (:issue:`3450`), and one past the whole addresses of an RDNSS or Address
        List option of an even Length, as Scapy reads the octets the message
        holds (:issue:`3498`). So is an RDNSS or Address List option of a
        message held whole, whose fields may run past it, read as cut there
        (:issue:`3499`), and any other option of such a message (:issue:`3517`).
        So is an RDNSS or Address List option of a message the capture cuts,
        read again with its list to its Length, which may run past the message
        its frame declares (:issue:`3527`).

        """
        held = scapy_nd_option_reader.get() is not None and _scapy_refusals.get() is not None
        again = (not scapy_reads_captured.get() and _capture_cut(packet)
                 and issubclass(cls, (AddressListOption, RDNSSOption)))
        if not frame_depth.get() or _scapy_cut_list.get() or held or again:
            carry_cut(packet)


@schema_final
class UnknownOption(NDOption):
    """Header schema for an ND option of a type not decoded.

    .. versionadded:: 1.9.0

    """

    #: Option data.
    data: 'bytes' = BytesField(length=lambda pkt: nd_option_length(pkt, 2))

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', data: 'bytes') -> 'None': ...


@schema_final
class LinkLayerAddressOption(NDOption, code=[Enum_NDOption.Source_Link_layer_Address,
                                             Enum_NDOption.Target_Link_layer_Address]):
    """Header schema for Source and Target Link-layer Address options (:rfc:`4861#section-4.6.1`).

    .. versionadded:: 1.9.0

    """

    #: Link-layer address, laid out as the link's own specification gives, see
    #: :func:`link_layer_address_length`.
    link_layer_address: 'bytes' = BytesField(length=link_layer_address_length)

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', link_layer_address: 'bytes') -> 'None': ...


@schema_final
class PrefixInformationOption(NDOption, code=Enum_NDOption.Prefix_Information):
    """Header schema for Prefix Information options (:rfc:`4861#section-4.6.2`).

    .. versionadded:: 1.9.0

    """

    #: Prefix length.
    prefix_length: 'int' = UInt8Field()
    #: Flags, as IANA's Prefix Information Option Flags assigns them.
    flags: 'PrefixInformationFlags' = BitField(length=1, namespace={
        'l_flag': (0, 1),
        'a_flag': (1, 1),
        'r_flag': (2, 1),
        'p_flag': (3, 1),
        'reserved1': (4, 4),
    })
    #: Valid lifetime, in seconds.
    valid_lifetime: 'int' = UInt32Field()
    #: Preferred lifetime, in seconds.
    preferred_lifetime: 'int' = UInt32Field()
    #: Reserved2.
    reserved2: 'bytes' = BytesField(length=4)
    #: Prefix.
    prefix: 'IPv6Address' = IPv6AddressField()

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', prefix_length: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     flags: 'PrefixInformationFlags', valid_lifetime: 'int', preferred_lifetime: 'int',
                     reserved2: 'bytes', prefix: 'IPv6Address | str | bytes | int') -> 'None': ...


@schema_final
class RedirectedHeaderOption(NDOption, code=Enum_NDOption.Redirected_Header):
    """Header schema for Redirected Header options (:rfc:`4861#section-4.6.3`).

    .. versionadded:: 1.9.0

    """

    #: Reserved.
    reserved: 'bytes' = BytesField(length=6)
    #: As much of the redirected packet as fits.
    data: 'bytes' = BytesField(length=lambda pkt: nd_option_length(pkt, 8))

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', reserved: 'bytes', data: 'bytes') -> 'None': ...


@schema_final
class MTUOption(NDOption, code=Enum_NDOption.MTU):
    """Header schema for MTU options (:rfc:`4861#section-4.6.4`).

    .. versionadded:: 1.9.0

    """

    #: Reserved.
    reserved: 'bytes' = BytesField(length=2)
    #: Recommended MTU of the link.
    mtu: 'int' = UInt32Field()

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', reserved: 'bytes', mtu: 'int') -> 'None': ...


@schema_final
class AdvertisementIntervalOption(NDOption, code=Enum_NDOption.Advertisement_Interval_Option):
    """Header schema for Advertisement Interval options (:rfc:`6275#section-7.3`).

    .. versionadded:: 1.9.0

    """

    #: Reserved.
    reserved: 'bytes' = BytesField(length=2)
    #: Advertisement interval, in milliseconds.
    interval: 'int' = UInt32Field()

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', reserved: 'bytes', interval: 'int') -> 'None': ...


@schema_final
class HomeAgentInformationOption(NDOption, code=Enum_NDOption.Home_Agent_Information_Option):
    """Header schema for Home Agent Information options (:rfc:`6275#section-7.4`).

    .. versionadded:: 1.9.0

    """

    #: Reserved.
    reserved: 'bytes' = BytesField(length=2)
    #: Home agent preference.
    preference: 'int' = UInt16Field()
    #: Home agent lifetime, in seconds.
    lifetime: 'int' = UInt16Field()

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', reserved: 'bytes',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     preference: 'int', lifetime: 'int') -> 'None': ...


@schema_final
class AddressListOption(NDOption, code=[Enum_NDOption.Source_Address_List, Enum_NDOption.Target_Address_List]):
    """Header schema for Source and Target Address List options (:rfc:`3122#section-3.1`).

    .. versionadded:: 1.10.0

    """

    #: Reserved.
    reserved: 'bytes' = BytesField(length=6)
    #: IPv6 addresses of the interface, see :func:`address_list_length`.
    addresses: 'list[IPv6Address]' = ListField(
        length=address_list_length,
        item_type=IPv6AddressField(),
    )

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', reserved: 'bytes',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     addresses: 'list[IPv6Address | str | bytes | int]') -> 'None': ...


@schema_final
class CGAOption(NDOption, code=Enum_NDOption.CGA_option):
    """Header schema for CGA options (:rfc:`3971#section-5.1`).

    .. versionadded:: 1.13.0

    """

    #: Pad Length.
    pad_length: 'int' = UInt8Field()
    #: Reserved.
    reserved: 'bytes' = BytesField(length=1)
    #: CGA Parameters, then Padding.
    parameters: 'bytes' = BytesField(length=lambda pkt: nd_option_length(pkt, 4))

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', pad_length: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     reserved: 'bytes', parameters: 'bytes') -> 'None': ...


@schema_final
class SignatureOption(NDOption, code=[Enum_NDOption.RSA_Signature_option, Enum_NDOption.Proxy_Signature]):
    """Header schema for RSA Signature (:rfc:`3971#section-5.2`) and Proxy
    Signature (:rfc:`6496#section-5.1`) options.

    .. versionadded:: 1.13.0

    """

    #: Reserved.
    reserved: 'bytes' = BytesField(length=2)
    #: Key Hash.
    key_hash: 'bytes' = BytesField(length=16)
    #: Digital Signature, then Padding.
    signature: 'bytes' = BytesField(length=lambda pkt: nd_option_length(pkt, 20))

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', reserved: 'bytes',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     key_hash: 'bytes', signature: 'bytes') -> 'None': ...


@schema_final
class TimestampOption(NDOption, code=Enum_NDOption.Timestamp_option):
    """Header schema for Timestamp options (:rfc:`3971#section-5.3.1`).

    .. versionadded:: 1.13.0

    """

    #: Reserved.
    reserved: 'bytes' = BytesField(length=6)
    #: Timestamp, 48 bits of seconds then 16 of a fraction.
    timestamp: 'SENDTimestamp' = BitField(length=8, namespace={
        'seconds': (0, 48),
        'fraction': (48, 16),
    })

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', reserved: 'bytes',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     timestamp: 'SENDTimestamp') -> 'None': ...


@schema_final
class NonceOption(NDOption, code=Enum_NDOption.Nonce_option):
    """Header schema for Nonce options (:rfc:`3971#section-5.3.2`).

    .. versionadded:: 1.9.0

    """

    #: Nonce.
    nonce: 'bytes' = BytesField(length=lambda pkt: nd_option_length(pkt, 2))

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', nonce: 'bytes') -> 'None': ...


@schema_final
class TrustAnchorOption(NDOption, code=Enum_NDOption.Trust_Anchor_option):
    """Header schema for Trust Anchor options (:rfc:`3971#section-6.4.3`).

    .. versionadded:: 1.13.0

    """

    #: Name Type.
    name_type: 'int' = UInt8Field()
    #: Pad Length.
    pad_length: 'int' = UInt8Field()
    #: Name, then Padding.
    name: 'bytes' = BytesField(length=lambda pkt: nd_option_length(pkt, 4))

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', name_type: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     pad_length: 'int', name: 'bytes') -> 'None': ...


@schema_final
class CertificateOption(NDOption, code=Enum_NDOption.Certificate_option):
    """Header schema for Certificate options (:rfc:`3971#section-6.4.4`).

    .. versionadded:: 1.13.0

    """

    #: Cert Type.
    cert_type: 'int' = UInt8Field()
    #: Reserved.
    reserved: 'bytes' = BytesField(length=1)
    #: Certificate, then Padding.
    certificate: 'bytes' = BytesField(length=lambda pkt: nd_option_length(pkt, 4))

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', cert_type: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     reserved: 'bytes', certificate: 'bytes') -> 'None': ...


@schema_final
class RouteInformationOption(NDOption, code=Enum_NDOption.Route_Information_Option):
    """Header schema for Route Information options (:rfc:`4191#section-2.3`).

    .. versionadded:: 1.9.0

    """

    #: Prefix length.
    prefix_length: 'int' = UInt8Field()
    #: Reserved, Route Preference and Reserved.
    flags: 'RouteInformationFlags' = BitField(length=1, namespace={
        'reserved1': (0, 3),
        'prf': (3, 2),
        'reserved2': (5, 3),
    })
    #: Route lifetime, in seconds.
    lifetime: 'int' = UInt32Field()
    #: Prefix, as many octets of it as the Length leaves.
    prefix: 'bytes' = BytesField(length=lambda pkt: nd_option_length(pkt, 8))

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', prefix_length: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     flags: 'RouteInformationFlags', lifetime: 'int', prefix: 'bytes') -> 'None': ...


@schema_final
class RDNSSOption(NDOption, code=Enum_NDOption.Recursive_DNS_Server_Option):
    """Header schema for Recursive DNS Server options (:rfc:`8106#section-5.1`).

    .. versionadded:: 1.9.0

    """

    #: Reserved.
    reserved: 'bytes' = BytesField(length=2)
    #: Lifetime, in seconds.
    lifetime: 'int' = UInt32Field()
    #: Addresses of the recursive DNS servers.
    addresses: 'list[IPv6Address]' = ListField(
        length=rdnss_address_length,
        item_type=IPv6AddressField(),
    )

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', reserved: 'bytes',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     lifetime: 'int', addresses: 'list[IPv6Address | str | bytes | int]') -> 'None': ...


@schema_final
class RAFlagsExtensionOption(NDOption, code=Enum_NDOption.RA_Flags_Extension_Option):
    """Header schema for RA Flags Extension options (:rfc:`5175#section-4`).

    .. versionadded:: 1.9.0

    """

    #: Bits 8 onwards of IANA's Router Advertisement Flags.
    bits: 'bytes' = BytesField(length=lambda pkt: nd_option_length(pkt, 2))

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', bits: 'bytes') -> 'None': ...


@schema_final
class DNSSLOption(NDOption, code=Enum_NDOption.DNS_Search_List_Option):
    """Header schema for DNS Search List options (:rfc:`8106#section-5.2`).

    .. versionadded:: 1.9.0

    """

    #: Reserved.
    reserved: 'bytes' = BytesField(length=2)
    #: Lifetime, in seconds.
    lifetime: 'int' = UInt32Field()
    #: Domain names, each uncompressed (:rfc:`1035#section-3.1`), then zero
    #: padding.
    names: 'bytes' = BytesField(length=lambda pkt: nd_option_length(pkt, 8))

    @classmethod
    def pre_unpack(cls, packet: 'dict[str, Any]') -> 'None':
        """Prepare ``packet`` data for unpacking process.

        Args:
            packet: packet data

        As :meth:`NDOption.pre_unpack` does, and under
        :data:`~pcapkit.utilities.config.MIMIC` ``'wireshark'`` through
        :func:`~pcapkit.corekit.schema.short_read.carry_cut` too, as the message
        its frame declares may end inside the names and padding, which tshark
        5.0.1 reads as cut there, so that
        :meth:`NDOptionField._accepts_short_read` tells (:issue:`3524`).

        .. versionadded:: 1.10.0

        """
        super().pre_unpack(packet)
        if config.MIMIC == 'wireshark':
            carry_cut(packet)

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', reserved: 'bytes',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     lifetime: 'int', names: 'bytes') -> 'None': ...


@schema_final
class AddressRegistrationOption(NDOption, code=Enum_NDOption.Address_Registration_Option):
    """Header schema for Address Registration options (:rfc:`8505#section-4.1`).

    .. versionadded:: 1.13.0

    """

    #: Status, its two high-order bits reserved (:rfc:`9010#section-8`).
    status: 'DuplicateAddressStatus' = BitField(length=1, namespace={'reserved': (0, 2), 'status': (2, 6)})
    #: Opaque.
    opaque: 'int' = UInt8Field()
    #: Flags.
    flags: 'AddressRegistrationFlags' = BitField(length=1, namespace={
        'reserved2': (0, 1),
        'c_flag': (1, 1),
        'p_field': (2, 2),
        'i_field': (4, 2),
        'r_flag': (6, 1),
        't_flag': (7, 1),
    })
    #: TID.
    tid: 'int' = UInt8Field()
    #: Registration Lifetime, in units of 60 seconds.
    lifetime: 'int' = UInt16Field()
    #: ROVR, the octets the Length leaves.
    rovr: 'bytes' = BytesField(length=lambda pkt: nd_option_length(pkt, 8))

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', status: 'DuplicateAddressStatus',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     opaque: 'int', flags: 'AddressRegistrationFlags', tid: 'int', lifetime: 'int',
                     rovr: 'bytes') -> 'None': ...


@schema_final
class SixLoWPANContextOption(NDOption, code=Enum_NDOption.NDOption_6LoWPAN_Context_Option):
    """Header schema for 6LoWPAN Context options (:rfc:`6775#section-4.2`).

    .. versionadded:: 1.13.0

    """

    #: Context Length, in bits.
    context_length: 'int' = UInt8Field()
    #: Res, C flag and CID.
    flags: 'SixLoWPANContextFlags' = BitField(length=1, namespace={
        'reserved1': (0, 3),
        'c_flag': (3, 1),
        'cid': (4, 4),
    })
    #: Reserved.
    reserved2: 'bytes' = BytesField(length=2)
    #: Valid Lifetime, in units of 60 seconds.
    lifetime: 'int' = UInt16Field()
    #: Context Prefix, as many octets of it as the Length leaves, up to 16.
    prefix: 'bytes' = BytesField(length=lambda pkt: min(nd_option_length(pkt, 8), 16))

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', context_length: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     flags: 'SixLoWPANContextFlags', reserved2: 'bytes', lifetime: 'int',
                     prefix: 'bytes') -> 'None': ...


@schema_final
class AuthoritativeBorderRouterOption(NDOption, code=Enum_NDOption.Authoritative_Border_Router_Option):
    """Header schema for Authoritative Border Router options (:rfc:`6775#section-4.3`).

    .. versionadded:: 1.13.0

    """

    #: Version Low, the low-order 16 bits of the Version Number.
    version_low: 'int' = UInt16Field()
    #: Version High, the high-order 16 bits of the Version Number.
    version_high: 'int' = UInt16Field()
    #: Valid Lifetime, in units of 60 seconds.
    lifetime: 'int' = UInt16Field()
    #: 6LBR Address.
    address: 'IPv6Address' = IPv6AddressField()

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', version_low: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     version_high: 'int', lifetime: 'int', address: 'IPv6Address | str | bytes | int') -> 'None': ...


@schema_final
class SixLoWPANCapabilityIndicationOption(NDOption,
                                          code=Enum_NDOption.NDOption_6LoWPAN_Capability_Indication_Option):
    """Header schema for 6LoWPAN Capability Indication options (:rfc:`7400#section-3.3`).

    .. versionadded:: 1.13.0

    """

    #: Capability Bits, as IANA's 6LoWPAN Capability Bits assigns them, then
    #: the octets a Length past 1 adds (:rfc:`7400#section-3.4`).
    bits: 'bytes' = BytesField(length=lambda pkt: nd_option_length(pkt, 2))

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', bits: 'bytes') -> 'None': ...


@schema_final
class CaptivePortalOption(NDOption, code=Enum_NDOption.DHCP_Captive_Portal):
    """Header schema for Captive-Portal options (:rfc:`8910#section-2.3`).

    .. versionadded:: 1.9.0

    """

    #: URI, then NUL padding.
    uri: 'bytes' = BytesField(length=lambda pkt: nd_option_length(pkt, 2))

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', uri: 'bytes') -> 'None': ...


@schema_final
class PREF64Option(NDOption, code=Enum_NDOption.PREF64_option):
    """Header schema for PREF64 options (:rfc:`8781#section-4`).

    .. versionadded:: 1.9.0

    """

    #: Scaled Lifetime and Prefix Length Code.
    lifetime: 'PREF64Lifetime' = BitField(length=2, namespace={
        'scaled_lifetime': (0, 13),
        'plc': (13, 3),
    })
    #: Highest 96 bits of the prefix.
    prefix: 'bytes' = BytesField(length=12)

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', lifetime: 'PREF64Lifetime',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     prefix: 'bytes') -> 'None': ...


@schema_final
class CryptoIDParametersOption(NDOption, code=Enum_NDOption.Crypto_ID_Parameters_Option):
    """Header schema for Crypto-ID Parameters options (:rfc:`8928#section-4.3`).

    .. versionadded:: 1.13.0

    """

    #: Reserved1 and Public Key Length.
    key_length: 'CryptoIDLength' = BitField(length=2, namespace={
        'reserved': (0, 5),
        'length': (5, 11),
    })
    #: Crypto-Type.
    crypto_type: 'int' = UInt8Field()
    #: Modifier.
    modifier: 'int' = UInt8Field()
    #: EARO Length.
    earo_length: 'int' = UInt8Field()
    #: Public Key, then Padding.
    key: 'bytes' = BytesField(length=lambda pkt: nd_option_length(pkt, 7))

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', key_length: 'CryptoIDLength',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     crypto_type: 'int', modifier: 'int', earo_length: 'int', key: 'bytes') -> 'None': ...


@schema_final
class NDPSignatureOption(NDOption, code=Enum_NDOption.NDP_Signature_Option):
    """Header schema for NDP Signature options (:rfc:`8928#section-4.4`).

    .. versionadded:: 1.13.0

    """

    #: Reserved1 and Signature Length.
    signature_length: 'CryptoIDLength' = BitField(length=2, namespace={
        'reserved': (0, 5),
        'length': (5, 11),
    })
    #: Reserved2.
    reserved: 'bytes' = BytesField(length=4)
    #: Digital Signature, then Padding.
    signature: 'bytes' = BytesField(length=lambda pkt: nd_option_length(pkt, 8))

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_NDOption', length: 'int', signature_length: 'CryptoIDLength',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     reserved: 'bytes', signature: 'bytes') -> 'None': ...


def _scapy_half_address(option: 'NDOption', fields: 'int', left: 'int') -> 'bool':
    """Whether an ND option leaves the eight octets of half an address past its whole addresses.

    Args:
        option: Option unpacked, by its fields.
        fields: Octets its fields read.
        left: Octets of the option list from where it begins.

    Returns:
        Whether it is an RDNSS, Source Address List or Target Address List
        option of an even Length, which counts the eight octets of half an
        address past its whole ones (:rfc:`8106#section-5.1`,
        :rfc:`3122#section-3.1`), whose fields read every whole address and
        whose Length runs no further than the list (:issue:`3498`).

    """
    return (option.type in (Enum_NDOption.Recursive_DNS_Server_Option, Enum_NDOption.Source_Address_List,
                            Enum_NDOption.Target_Address_List)
            and not option.length % 2 and 0 < option.length * 8 == fields + 8 and option.length * 8 <= left)


def _scapy_list_past(option: 'NDOption', left: 'int') -> 'bool':
    """Whether an ND option is an address list whose Length runs past the option list.

    Args:
        option: Option unpacked, by its fields.
        left: Octets of the option list from where it begins.

    Returns:
        Whether it is an RDNSS, Source Address List or Target Address List
        option (:rfc:`8106#section-5.1`, :rfc:`3122#section-3.1`) whose
        Length declares more than ``left`` octets, which Scapy 2.8.0's
        ``IP6ListField.getfield`` reads as the whole addresses the message
        holds, the octets past them read as the next options (:issue:`3499`).

    """
    return (option.type in (Enum_NDOption.Recursive_DNS_Server_Option, Enum_NDOption.Source_Address_List,
                            Enum_NDOption.Target_Address_List)
            and option.length * 8 > left)


#: contextvars.ContextVar[bool]: Whether the ND option list
#: :meth:`NDOptionField.unpack` is unpacking reads an option running past the
#: end of the data as cut there, as Scapy 2.8.0 reads the octets it is given:
#: from the start in a message the capture cuts, as :func:`_scapy_capture_cut`
#: tells (:issue:`3450`), and past the whole addresses of an RDNSS or Address
#: List option of an even Length (:issue:`3498`), or of one whose Length runs
#: past the message (:issue:`3499`), and from any other option whose fields or
#: Length run past it (:issue:`3517`), in one its frame holds whole, so that no
#: list reads another's.
_scapy_cut_list = ContextVar('pcapkit.protocols.internet.icmpv6.schema._scapy_cut_list', default=False)

#: contextvars.ContextVar[dict[int, bool] | None]: For each stream position an
#: option of the ND option list :meth:`NDOptionField.unpack` is unpacking was
#: read from as Scapy 2.8.0 reads past the whole addresses of an RDNSS or Address
#: List option of an even Length, whether pcapkit refuses an option read on from
#: it ahead of the next such list, so that no position is read so twice;
#: :data:`None` outside that unpack (:issue:`3498`).
_scapy_refusals = ContextVar(
    'pcapkit.protocols.internet.icmpv6.schema._scapy_refusals', default=None,
)  # type: ContextVar[Optional[dict[int, bool]]]

#: contextvars.ContextVar[list[int] | None]: The stream positions the options
#: :meth:`NDOptionField._scapy_refused_past` reads begin at, :data:`None`
#: outside it (:issue:`3498`).
_scapy_probed = ContextVar(
    'pcapkit.protocols.internet.icmpv6.schema._scapy_probed', default=None,
)  # type: ContextVar[Optional[list[int]]]

#: contextvars.ContextVar[bool]: Whether the option
#: :meth:`NDOptionField._read_by_length` reads is read to its Length
#: (:issue:`3498`), its addresses those its Length declares where it runs past
#: the message, as :func:`_scapy_address_length` gives them (:issue:`3499`).
_scapy_to_length = ContextVar('pcapkit.protocols.internet.icmpv6.schema._scapy_to_length', default=False)

#: contextvars.ContextVar[int | None]: The stream position at which an RDNSS
#: or Address List option :meth:`NDOptionField._read_by_length` reads ends by
#: its Length, where that runs past the message, so that the options past its
#: whole addresses read in the area up to there, as where the capture cuts the
#: message at its end; :data:`None` ahead of such an option (:issue:`3499`).
_scapy_list_end = ContextVar(
    'pcapkit.protocols.internet.icmpv6.schema._scapy_list_end', default=None,
)  # type: ContextVar[Optional[int]]


class _ScapyListAhead(Exception):
    """Raised to end :meth:`NDOptionField._scapy_refused_past` where what follows is known.

    Args:
        refused: Whether pcapkit refuses an option read on from there.

    """

    def __init__(self, refused: 'bool') -> 'None':
        super().__init__(refused)
        #: Whether pcapkit refuses an option read on from there.
        self.refused = refused


class NDOptionField(OptionField[NDOption]):
    """The option list closing a Neighbor Discovery message (:rfc:`4861#section-4.6`).

    The list runs to the end of the message, which a message parsed on its own
    knows only as the end of the data.

    .. versionadded:: 1.9.0

    """

    def unpack(self, buffer: 'bytes | IO[bytes]', packet: 'dict[str, Any]') -> 'list[NDOption]':
        """Unpack field value from :obj:`bytes`.

        Args:
            buffer: Field buffer.
            packet: Packet data.

        Returns:
            Unpacked field value, as :class:`OptionField
            <pcapkit.corekit.fields.collections.OptionField>` unpacks it. Whether
            it reads an option running past the end of the data as cut there,
            as :func:`_scapy_capture_cut` tells for a message the capture cuts,
            holds for this unpack alone, whatever an earlier one read.

        .. versionadded:: 1.10.0

        """
        cut = _scapy_cut_list.set(_scapy_capture_cut(packet))
        refusals, end = _scapy_refusals.set({}), _scapy_list_end.set(None)
        try:
            return super().unpack(buffer, packet)
        finally:
            _scapy_list_end.reset(end)
            _scapy_refusals.reset(refusals)
            _scapy_cut_list.reset(cut)

    def _read_by_length(self, file: 'Any', option: 'NDOption', schema: 'Type[NDOption]',
                        packet: 'dict[str, Any]', offset: 'int', length: 'int', where: 'str') -> 'NDOption':
        """Take the octets an option's Length declares, rather than those its fields read.

        Args:
            file: Stream the option was read from, just past its fields.
            option: Option just unpacked.
            schema: Schema it was unpacked with.
            packet: Packet data.
            offset: Stream position the option begins at.
            length: Octets of the area left from there.
            where: The option's code and offset, for a message.

        Returns:
            ``option``, as :class:`OptionField
            <pcapkit.corekit.fields.collections.OptionField>` reads it. Under
            :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'``, an RSA
            Signature or Proxy Signature option of a Length short of the 20
            octets of its fields is read again from ``offset`` as an
            :class:`UnknownOption`, by that Length, silently, as Scapy 2.8.0
            reads both as ``ICMPv6NDOptUnknown`` (:issue:`3545`). While
            :data:`~pcapkit.utilities.contextvars.scapy_nd_option_reader` holds a
            reader, an RDNSS or Address List option of an even Length is read by
            its whole addresses, as Scapy 2.8.0 reads it, the options past it
            then run past the end of the message read as cut there, unless
            :meth:`_scapy_refused_past` tells that pcapkit refuses one of them,
            when it is read to its Length (:issue:`3498`). So is one whose
            Length runs past the message, but read to that Length cut at the
            message's end, by :meth:`_scapy_read_to_length`, where pcapkit
            refuses an option past its whole addresses or its fixed fields run
            past the message; the options past its whole addresses are read in
            the area that Length declares, as where the capture cuts the message
            at its end (:issue:`3499`). Any other option whose fields or Length
            run past the message is read as cut at its end, as there too
            (:issue:`3517`). With no reader, while
            :data:`~pcapkit.utilities.contextvars.scapy_reads_captured` is
            false, an RDNSS or Address List option the capture cuts whose
            Length runs past the message its frame declares is read to that
            Length by :meth:`_scapy_read_to_length`, cut at the capture, as one
            whose Length fits the message is (:issue:`3527`).

        .. versionadded:: 1.10.0

        """
        if (config.MIMIC == 'scapy' and 0 < option.length < 3
                and option.type in (Enum_NDOption.RSA_Signature_option, Enum_NDOption.Proxy_Signature)):
            # NOTE: Scapy 2.8.0 reads neither as anything but unknown, so one short of its fields reads by its Length,
            # as an option its classes do not name does, and builds as captured (#3545).
            file.seek(offset)
            file.short = False
            schema = UnknownOption
            option = schema.unpack(file, length, packet)  # type: ignore[call-arg,misc,assignment]
        reader, refusals = scapy_nd_option_reader.get(), _scapy_refusals.get()
        if reader is None or refusals is None:
            # NOTE: Read again to its Length, a list the capture cuts reads as it does where that Length fits
            # the message its frame declares, the octets declared past the capture deciding nothing (#3527).
            if (not scapy_reads_captured.get() and _capture_cut(packet) and _scapy_list_past(option, length)
                    and (file.short or '__short_read__' in option.__dict__)):
                return self._scapy_read_to_length(file, schema, packet, offset, length, where)
            return super()._read_by_length(file, option, schema, packet, offset, length, where)
        probed, end = _scapy_probed.get(), _scapy_list_end.get()
        if end is not None:
            # NOTE: Past a list running past the message, the area runs to its end, as where the capture cuts
            # the message there, and ``__length__`` with it, which counts the fields off it (#3499).
            grown, left = end - offset - length, cast('int', packet['__length__'])
            packet['__length__'] = left + grown
            try:
                option = super()._read_by_length(file, option, schema, packet, offset, length + grown, where)
            finally:
                packet['__length__'] = left
            if probed is not None:
                reader(option)
            return option
        fields = sum(map(len, option.__buffer__.values()))
        whole = not file.short and '__short_read__' not in option.__dict__
        half = _scapy_half_address(option, fields, length) and whole
        if probed is not None:
            if offset in refusals:
                raise _ScapyListAhead(refusals[offset])
            probed.append(offset)
            if half:
                raise _ScapyListAhead(False)
            option = super()._read_by_length(file, option, schema, packet, offset, length, where)
            reader(option)
            return option
        past = _scapy_list_past(option, length)
        if not half and not past:
            # NOTE: Scapy reads the octets the message holds whichever ends them, so an option running past
            # it is read as where the capture cuts it there (#3517).
            if not whole or option.length * 8 > length:
                _scapy_cut_list.set(True)
            return super()._read_by_length(file, option, schema, packet, offset, length, where)
        # NOTE: Each list's options are read on from it once, and a position read so is not read again, so the
        # reads grow with the octets however the lists' halves chain (#3498).
        if past:
            _scapy_list_end.set(offset + option.length * 8)
        refused = not whole or self._scapy_refused_past(file, packet, length - fields, refusals)
        if past and refused:
            return self._scapy_read_to_length(file, schema, packet, offset, length, where)
        to_length = _scapy_to_length.set(refused)
        try:
            option = super()._read_by_length(file, option, schema, packet, offset, length, where)
        finally:
            _scapy_to_length.reset(to_length)
        if not refused:
            _scapy_cut_list.set(True)
        return option

    def _scapy_refused_past(self, file: 'Any', packet: 'dict[str, Any]', length: 'int',
                            refusals: 'dict[int, bool]') -> 'bool':
        """Whether pcapkit refuses an option Scapy 2.8.0 reads past an address list's whole addresses.

        Args:
            file: Stream just past the whole addresses of an RDNSS or Address
                List option of an even Length, or of one whose Length runs
                past the message (:issue:`3499`).
            packet: Packet data.
            length: Octets of the area left from there.
            refusals: What :data:`_scapy_refusals` records.

        Returns:
            Whether, reading the options from there as cut at the end of the
            message, :class:`OptionField
            <pcapkit.corekit.fields.collections.OptionField>` or the reader
            :data:`~pcapkit.utilities.contextvars.scapy_nd_option_reader` holds
            refuses one ahead of the next such list. Each stream position read
            is recorded in ``refusals``, and a read reaching one ends there, so
            that the options of a message are read so once each; the
            stream is left where it was, and the warnings are dropped
            (:issue:`3498`).

        .. versionadded:: 1.10.0

        """
        start, short = file.tell(), file.short
        if start in refusals:
            return refusals[start]
        probed = []  # type: list[int]
        refused = False
        token, cut = _scapy_probed.set(probed), _scapy_cut_list.set(True)
        try:
            with hold_warnings() as held, CaughtByCaller(ProtocolError):
                held.discard = True
                area = dict(packet, __length__=length)
                OptionField.unpack(self(area), file, area)
        except _ScapyListAhead as ahead:
            refused = ahead.refused
        except ProtocolError:
            refused = True
        finally:
            _scapy_cut_list.reset(cut)
            _scapy_probed.reset(token)
            file.seek(start)
            file.short = short
        refusals.update(dict.fromkeys(probed, refused))
        return refused

    def _scapy_read_to_length(self, file: 'Any', schema: 'Type[NDOption]', packet: 'dict[str, Any]',
                              offset: 'int', length: 'int', where: 'str') -> 'NDOption':
        """Read an address list whose Length runs past the message to that Length, cut at the message's end.

        Args:
            file: Stream the option was read from.
            schema: Schema it was unpacked with.
            packet: Packet data.
            offset: Stream position the option begins at.
            length: Octets of the area left from there.
            where: The option's code and offset, for a message.

        Returns:
            The RDNSS, Source Address List or Target Address List option read
            again from ``offset`` with the addresses its Length declares, the
            end of the message a cut, as unset reads a list the capture cuts,
            silently (:issue:`3450`); the rest of the list reads past the end
            of the data as cut there (:issue:`3499`). In a message the capture
            cuts, the end of the message is the capture's (:issue:`3527`).

        Raises:
            ProtocolError: If the message ends inside the octets its Length
                declares past its fields, as :class:`OptionField
                <pcapkit.corekit.fields.collections.OptionField>` refuses: at
                an even Length, inside the eight past the last whole address.

        .. versionadded:: 1.10.0

        """
        file.seek(offset)
        file.short = False
        _scapy_cut_list.set(True)
        token = _scapy_to_length.set(True)
        try:
            option = schema.unpack(file, length, packet)  # type: ignore[call-arg,misc,var-annotated]
            return super()._read_by_length(file, option, schema, packet, offset, length, where)
        finally:
            _scapy_to_length.reset(token)

    def _mimic_length(self, option: 'NDOption', mismatch: 'LengthMismatch') -> 'LengthMimic':
        """What the engine :data:`~pcapkit.utilities.config.MIMIC` names does with an option a Length disagrees with.

        Args:
            option: Option just unpacked, by its fields.
            mismatch: How its Length disagrees with them.

        Returns:
            ``'accept'`` for an RDNSS or Address List option of an even Length
            that :meth:`_read_by_length` reads to its Length, silently, the
            eight octets past its whole addresses kept in it (:issue:`3498`);
            otherwise as :func:`nd_option_length_mimic` has it.

        .. versionadded:: 1.10.0

        """
        if _scapy_to_length.get():
            return 'accept'
        return super()._mimic_length(option, mismatch)

    def _accepts_short_read(self, option: 'NDOption') -> 'bool':
        """Whether an option that read past the end of the data may stand.

        Args:
            option: Option just unpacked, which read short.

        Returns:
            Whether the message was parsed on its own, as
            :data:`~pcapkit.utilities.contextvars.frame_depth` tells: its data
            then ends where it was cut (:issue:`2880`), and the option keeps the
            short read its schema records. Inside a frame its lengths say where
            the message ends, so an option past them is refused, but under
            :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'`` where the
            capture cuts the message, as Scapy 2.8.0 reads the octets captured
            as the whole message (:issue:`3450`), or past the whole addresses
            of an RDNSS or Address List option of an even Length, as Scapy
            reads the octets the message holds (:issue:`3498`), or where an
            option runs past a message its frame holds whole (:issue:`3499`,
            :issue:`3517`). Under ``'wireshark'``, so does a DNS Search List
            option the message ends inside the names and padding of, its
            schema recording as ``__message_end__`` the octets of them the
            message holds, for
            :meth:`ICMPv6._read_opt_dnssl
            <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_dnssl>`
            to refuse it where they end ahead of its padding (:issue:`3524`).

        """
        if not frame_depth.get() or _scapy_cut_list.get():
            return True
        record = option.__dict__.get('__short_read__')
        if config.MIMIC != 'wireshark' or not isinstance(option, DNSSLOption) or not record or record[0] != 'names':
            return False
        option.__dict__['__message_end__'] = record[1]
        return True


def nd_options() -> 'NDOptionField':
    """The option list of a Neighbor Discovery message.

    Returns:
        A list of :class:`NDOption` running to the end of the message.

    .. versionadded:: 1.9.0

    """
    return NDOptionField(
        length=lambda pkt: pkt['__length__'],
        base_schema=NDOption,
        type_name='type',
        registry=NDOption.registry,
        eool=None,
        option_length=nd_option_octets,
        length_mimic=nd_option_length_mimic,
    )


@schema_final
class RouterSolicitation(ICMPv6Type, code=Enum_Type.Router_Solicitation):
    """Header schema for Router Solicitation messages (:rfc:`4861#section-4.1`).

    .. versionadded:: 1.9.0

    """

    #: Reserved.
    reserved: 'bytes' = BytesField(length=4)
    #: Options.
    options: 'list[NDOption]' = nd_options()

    if TYPE_CHECKING:
        def __init__(self, reserved: 'bytes', options: 'list[NDOption | bytes]') -> 'None': ...


@schema_final
class RouterAdvertisement(ICMPv6Type, code=Enum_Type.Router_Advertisement):
    """Header schema for Router Advertisement messages (:rfc:`4861#section-4.2`).

    .. versionadded:: 1.9.0

    """

    #: Current hop limit.
    cur_hop_limit: 'int' = UInt8Field()
    #: Flags, as IANA's Router Advertisement Flags assigns them.
    flags: 'RAFlags' = BitField(length=1, namespace={
        'm_flag': (0, 1),
        'o_flag': (1, 1),
        'h_flag': (2, 1),
        'prf': (3, 2),
        'p_flag': (5, 1),
        's_flag': (6, 1),
        'reserved': (7, 1),
    })
    #: Router lifetime, in seconds.
    router_lifetime: 'int' = UInt16Field()
    #: Reachable time, in milliseconds.
    reachable_time: 'int' = UInt32Field()
    #: Retransmission timer, in milliseconds.
    retrans_timer: 'int' = UInt32Field()
    #: Options.
    options: 'list[NDOption]' = nd_options()

    if TYPE_CHECKING:
        def __init__(self, cur_hop_limit: 'int', flags: 'RAFlags', router_lifetime: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     reachable_time: 'int', retrans_timer: 'int', options: 'list[NDOption | bytes]') -> 'None': ...


@schema_final
class NeighborSolicitation(ICMPv6Type, code=Enum_Type.Neighbor_Solicitation):
    """Header schema for Neighbor Solicitation messages (:rfc:`4861#section-4.3`).

    .. versionadded:: 1.9.0

    """

    #: Reserved.
    reserved: 'bytes' = BytesField(length=4)
    #: Target address.
    target_address: 'IPv6Address' = IPv6AddressField()
    #: Options.
    options: 'list[NDOption]' = nd_options()

    if TYPE_CHECKING:
        def __init__(self, reserved: 'bytes', target_address: 'IPv6Address | str | bytes | int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     options: 'list[NDOption | bytes]') -> 'None': ...


@schema_final
class NeighborAdvertisement(ICMPv6Type, code=Enum_Type.Neighbor_Advertisement):
    """Header schema for Neighbor Advertisement messages (:rfc:`4861#section-4.4`).

    .. versionadded:: 1.9.0

    """

    #: Router, Solicited and Override flags, and Reserved.
    flags: 'NAFlags' = BitField(length=4, namespace={
        'r_flag': (0, 1),
        's_flag': (1, 1),
        'o_flag': (2, 1),
        'reserved': (3, 29),
    })
    #: Target address.
    target_address: 'IPv6Address' = IPv6AddressField()
    #: Options.
    options: 'list[NDOption]' = nd_options()

    if TYPE_CHECKING:
        def __init__(self, flags: 'NAFlags', target_address: 'IPv6Address | str | bytes | int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     options: 'list[NDOption | bytes]') -> 'None': ...


@schema_final
class Redirect(ICMPv6Type, code=Enum_Type.Redirect_Message):
    """Header schema for Redirect messages (:rfc:`4861#section-4.5`).

    .. versionadded:: 1.9.0

    """

    #: Reserved.
    reserved: 'bytes' = BytesField(length=4)
    #: Target address, the better first hop.
    target_address: 'IPv6Address' = IPv6AddressField()
    #: Destination address, the one redirected.
    destination_address: 'IPv6Address' = IPv6AddressField()
    #: Options.
    options: 'list[NDOption]' = nd_options()

    if TYPE_CHECKING:
        def __init__(self, reserved: 'bytes', target_address: 'IPv6Address | str | bytes | int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     destination_address: 'IPv6Address | str | bytes | int',
                     options: 'list[NDOption | bytes]') -> 'None': ...


@schema_final
class RouterRenumbering(ICMPv6Type, code=Enum_Type.Router_Renumbering):
    """Header schema for ICMPv6 Router Renumbering message (:rfc:`2894#section-3.1`).

    .. versionadded:: 1.13.0

    """

    #: SequenceNumber.
    seq: 'int' = UInt32Field()
    #: SegmentNumber.
    segment: 'int' = UInt8Field()
    #: Flags.
    flags: 'RouterRenumberingFlags' = BitField(length=1, namespace={
        't_flag': (0, 1),
        'r_flag': (1, 1),
        'a_flag': (2, 1),
        's_flag': (3, 1),
        'p_flag': (4, 1),
        'res': (5, 3),
    })
    #: MaxDelay.
    max_delay: 'int' = UInt16Field()
    #: reserved.
    reserved: 'bytes' = PaddingField(length=4)
    #: RR Message Body.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, seq: 'int', segment: 'int', flags: 'RouterRenumberingFlags', max_delay: 'int',  # pylint: disable=super-init-not-called,unused-argument
                     reserved: 'bytes', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@schema_final
class NodeInformation(ICMPv6Type, code=[Enum_Type.ICMP_Node_Information_Query,
                                        Enum_Type.ICMP_Node_Information_Response]):
    """Header schema for ICMPv6 Node Information Query and Reply messages (:rfc:`4620#section-4`).

    .. versionadded:: 1.13.0

    """

    #: Qtype.
    qtype: 'Enum_Qtype' = EnumField(length=2, namespace=Enum_Qtype)
    #: Flags, as the Qtype defines them.
    flags: 'int' = UInt16Field()
    #: Nonce.
    nonce: 'bytes' = BytesField(length=8)
    #: Data.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, qtype: 'Enum_Qtype', flags: 'int', nonce: 'bytes', data: 'bytes') -> 'None': ...  # pylint: disable=super-init-not-called,unused-argument


@schema_final
class InverseNeighborDiscovery(ICMPv6Type, code=[Enum_Type.Inverse_Neighbor_Discovery_Solicitation_Message,
                                                 Enum_Type.Inverse_Neighbor_Discovery_Advertisement_Message]):
    """Header schema for Inverse Neighbor Discovery Solicitation and Advertisement messages (:rfc:`3122#section-2`).

    .. versionadded:: 1.10.0

    """

    #: Reserved.
    reserved: 'bytes' = BytesField(length=4)
    #: Options.
    options: 'list[NDOption]' = nd_options()

    if TYPE_CHECKING:
        def __init__(self, reserved: 'bytes', options: 'list[NDOption | bytes]') -> 'None': ...


@schema_final
class HomeAgentAddressDiscoveryRequest(ICMPv6Type, code=Enum_Type.Home_Agent_Address_Discovery_Request_Message):
    """Header schema for Home Agent Address Discovery Request messages (:rfc:`6275#section-6.5`).

    .. versionadded:: 1.13.0

    """

    #: Identifier.
    id: 'int' = UInt16Field()
    #: Mobile Router Support flag (:rfc:`3963#section-7.1`) and Reserved.
    flags: 'HAADFlags' = BitField(length=2, namespace={
        'r_flag': (0, 1),
        'reserved': (1, 15),
    })
    #: Octets past the eight :rfc:`6275#section-6.5` defines, what the message
    #: leaves.
    data: 'bytes' = PayloadField()

    if TYPE_CHECKING:
        def __init__(self, id: 'int', flags: 'HAADFlags', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin


@schema_final
class HomeAgentAddressDiscoveryReply(ICMPv6Type, code=Enum_Type.Home_Agent_Address_Discovery_Reply_Message):
    """Header schema for Home Agent Address Discovery Reply messages (:rfc:`6275#section-6.6`).

    .. versionadded:: 1.13.0

    """

    #: Identifier.
    id: 'int' = UInt16Field()
    #: Mobile Router Support flag (:rfc:`3963#section-7.2`) and Reserved.
    flags: 'HAADFlags' = BitField(length=2, namespace={
        'r_flag': (0, 1),
        'reserved': (1, 15),
    })
    #: Home Agent Addresses, see :func:`haad_address_length`.
    addresses: 'list[IPv6Address]' = ListField(
        length=haad_address_length,
        item_type=IPv6AddressField(),
    )
    #: Octets past the whole addresses, what the message leaves.
    data: 'bytes' = PayloadField()

    if TYPE_CHECKING:
        def __init__(self, id: 'int', flags: 'HAADFlags',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin
                     addresses: 'list[IPv6Address | str | bytes | int]', data: 'bytes') -> 'None': ...


@schema_final
class MobilePrefixSolicitation(ICMPv6Type, code=Enum_Type.Mobile_Prefix_Solicitation):
    """Header schema for Mobile Prefix Solicitation messages (:rfc:`6275#section-6.7`).

    .. versionadded:: 1.13.0

    """

    #: Identifier.
    id: 'int' = UInt16Field()
    #: Reserved.
    reserved: 'bytes' = BytesField(length=2)
    #: Options, none under ``wireshark`` and ``scapy``, as neither engine reads them.
    options: 'Optional[list[NDOption]]' = ConditionalField(
        nd_options(), lambda pkt: config.MIMIC not in ('wireshark', 'scapy'))
    #: Octets past the Reserved under ``wireshark`` and ``scapy``.
    data: 'bytes' = PayloadField()

    if TYPE_CHECKING:
        def __init__(self, id: 'int', reserved: 'bytes', options: 'Optional[list[NDOption | bytes]]',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin
                     data: 'bytes') -> 'None': ...


@schema_final
class MobilePrefixAdvertisement(ICMPv6Type, code=Enum_Type.Mobile_Prefix_Advertisement):
    """Header schema for Mobile Prefix Advertisement messages (:rfc:`6275#section-6.8`).

    .. versionadded:: 1.13.0

    """

    #: Identifier.
    id: 'int' = UInt16Field()
    #: Managed and Other flags, and Reserved.
    flags: 'MPAFlags' = BitField(length=2, namespace={
        'm_flag': (0, 1),
        'o_flag': (1, 1),
        'reserved': (2, 14),
    })
    #: Options.
    options: 'list[NDOption]' = nd_options()

    if TYPE_CHECKING:
        def __init__(self, id: 'int', flags: 'MPAFlags', options: 'list[NDOption | bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin


@schema_final
class CertificationPathSolicitation(ICMPv6Type, code=Enum_Type.Certification_Path_Solicitation_Message):
    """Header schema for Certification Path Solicitation messages (:rfc:`3971#section-6.4.1`).

    .. versionadded:: 1.13.0

    """

    #: Identifier.
    id: 'int' = UInt16Field()
    #: Component.
    component: 'int' = UInt16Field()
    #: Options.
    options: 'list[NDOption]' = nd_options()

    if TYPE_CHECKING:
        def __init__(self, id: 'int', component: 'int', options: 'list[NDOption | bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin


@schema_final
class CertificationPathAdvertisement(ICMPv6Type, code=Enum_Type.Certification_Path_Advertisement_Message):
    """Header schema for Certification Path Advertisement messages (:rfc:`3971#section-6.4.2`).

    .. versionadded:: 1.13.0

    """

    #: Identifier.
    id: 'int' = UInt16Field()
    #: All Components.
    all_components: 'int' = UInt16Field()
    #: Component.
    component: 'int' = UInt16Field()
    #: Reserved.
    reserved: 'bytes' = BytesField(length=2)
    #: Options.
    options: 'list[NDOption]' = nd_options()

    if TYPE_CHECKING:
        def __init__(self, id: 'int', all_components: 'int', component: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin
                     reserved: 'bytes', options: 'list[NDOption | bytes]') -> 'None': ...


@schema_final
class ExperimentalMobility(ICMPv6Type,
                           code=Enum_Type.ICMP_messages_utilized_by_experimental_mobility_protocols_such_as_Seamoby):
    """Header schema for ICMPv6 Experimental Mobility message (:rfc:`4065#section-8`).

    .. versionadded:: 1.13.0

    """

    #: Subtype.
    subtype: 'Enum_MobilitySubtype' = EnumField(length=1, namespace=Enum_MobilitySubtype)
    #: Reserved.
    reserved: 'bytes' = PaddingField(length=3)
    #: Body, as the subtype lays it out.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, subtype: 'Enum_MobilitySubtype', reserved: 'bytes', data: 'bytes') -> 'None': ...  # pylint: disable=super-init-not-called,unused-argument


@schema_final
class MulticastRouterAdvertisement(ICMPv6Type, code=Enum_Type.Multicast_Router_Advertisement):
    """Header schema for ICMPv6 Multicast Router Advertisement message (:rfc:`4286#section-3.2`).

    .. versionadded:: 1.13.0

    """

    #: Query Interval.
    query_interval: 'int' = UInt16Field()
    #: Robustness Variable.
    robustness: 'int' = UInt16Field()
    #: Octets past the fixed format.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, query_interval: 'int', robustness: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=super-init-not-called,unused-argument


@schema_final
class MulticastRouterDiscovery(ICMPv6Type, code=[Enum_Type.Multicast_Router_Solicitation,
                                                 Enum_Type.Multicast_Router_Termination]):
    """Header schema for ICMPv6 Multicast Router Solicitation and Termination messages.

    Laid out in :rfc:`4286#section-4.1` and :rfc:`4286#section-5.1`.

    .. versionadded:: 1.13.0

    """

    #: Octets past the fixed format.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, data: 'bytes') -> 'None': ...  # pylint: disable=super-init-not-called,unused-argument


@schema_final
class FMIPv6(ICMPv6Type, code=Enum_Type.FMIPv6_Messages):
    """Header schema for FMIPv6 messages (:rfc:`5568#section-6.1`, :rfc:`5268#section-6.2`).

    The fields past the Subtype are present where
    :func:`fmipv6_message_present` says so, :attr:`flags` in place of
    :attr:`reserved` for an HI; otherwise :attr:`data` keeps the octets past it.

    .. versionadded:: 1.13.0

    """

    #: Subtype.
    subtype: 'Enum_FMIPv6MessageType' = EnumField(length=1, namespace=Enum_FMIPv6MessageType)
    #: Flags and Reserved of an HI.
    flags: 'Optional[FMIPv6HIFlags]' = ConditionalField(BitField(length=1, namespace={
        's_flag': (0, 1),
        'u_flag': (1, 1),
        'reserved': (2, 6),
    }), lambda pkt: pkt['subtype'] == Enum_FMIPv6MessageType.HI_Deprecated)
    #: Reserved.
    reserved: 'Optional[int]' = ConditionalField(UInt8Field(), lambda pkt: (
        fmipv6_message_present(pkt) and pkt['subtype'] != Enum_FMIPv6MessageType.HI_Deprecated))
    #: Identifier.
    id: 'Optional[int]' = ConditionalField(UInt16Field(), fmipv6_message_present)
    #: Options.
    options: 'Optional[list[NDOption]]' = ConditionalField(nd_options(), fmipv6_message_present)
    #: Octets past the Subtype where the fields above are absent.
    data: 'bytes' = PayloadField()

    if TYPE_CHECKING:
        def __init__(self, subtype: 'Enum_FMIPv6MessageType | int', flags: 'Optional[FMIPv6HIFlags]',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin
                     reserved: 'Optional[int]', id: 'Optional[int]', options: 'Optional[list[NDOption | bytes]]',
                     data: 'bytes') -> 'None': ...


@schema_final
class ILNPv6LocatorUpdate(ICMPv6Type, code=Enum_Type.ILNPv6_Locator_Update_Message):
    """Header schema for ICMPv6 ILNPv6 Locator Update message (:rfc:`6743#section-2`).

    .. versionadded:: 1.13.0

    """

    #: Num of Locs.
    num_locs: 'int' = UInt8Field()
    #: Operation.
    operation: 'int' = UInt8Field()
    #: Reserved.
    reserved: 'bytes' = PaddingField(length=2)
    #: Locators, each with its Preference and Lifetime.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, num_locs: 'int', operation: 'int', reserved: 'bytes',  # pylint: disable=super-init-not-called,unused-argument
                     data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@schema_final
class DuplicateAddress(ICMPv6Type, code=[Enum_Type.Duplicate_Address_Request,
                                         Enum_Type.Duplicate_Address_Confirmation]):
    """Header schema for ICMPv6 Duplicate Address Request and Confirmation messages (:rfc:`6775#section-4.4`).

    The Code Suffix lays the fields out, see :func:`duplicate_address_edar`.

    .. versionadded:: 1.13.0

    """

    #: Status, :data:`None` for an EDAR.
    status: 'Optional[DuplicateAddressStatus]' = ConditionalField(
        BitField(length=1, namespace={'reserved': (0, 2), 'status': (2, 6)}),
        lambda pkt: duplicate_address_edar(pkt) is False,
    )
    #: Flags of an EDAR.
    flags: 'Optional[EDARFlags]' = ConditionalField(
        BitField(length=1, namespace={'p': (0, 2), 'reserved': (2, 6)}),
        lambda pkt: duplicate_address_edar(pkt) is True,
    )
    #: TID, the Reserved octet of Code Suffix 0 (:rfc:`8505#section-4.2`).
    tid: 'Optional[int]' = ConditionalField(UInt8Field(), lambda pkt: duplicate_address_edar(pkt) is not None)
    #: Registration Lifetime.
    lifetime: 'Optional[int]' = ConditionalField(UInt16Field(), lambda pkt: duplicate_address_edar(pkt) is not None)
    #: ROVR, the EUI-64 of Code Suffix 0 (:rfc:`6775#section-4.4`, :rfc:`8505#section-4.2`).
    rovr: 'Optional[bytes]' = ConditionalField(
        BytesField(length=lambda pkt: DUPLICATE_ADDRESS_ROVR_LENGTH[cast('int', pkt['code']) & 0x0F]),
        lambda pkt: duplicate_address_edar(pkt) is not None,
    )
    #: Registered Address, :data:`None` where :attr:`prefix` is read.
    address: 'Optional[IPv6Address]' = ConditionalField(
        IPv6AddressField(), lambda pkt: duplicate_address_edar(pkt) is False or (
            duplicate_address_edar(pkt) is True and pkt['flags']['p'] != 3),
    )
    #: Prefix of an EDAR whose P-Field is 3 (:rfc:`9926#section-7.3`).
    prefix: 'Optional[bytes]' = ConditionalField(
        BytesField(length=15), lambda pkt: duplicate_address_edar(pkt) is True and pkt['flags']['p'] == 3)
    #: Reserved bit and Prefix Length, after :attr:`prefix`.
    prefix_length: 'Optional[EDARPrefixLength]' = ConditionalField(
        BitField(length=1, namespace={'r': (0, 1), 'prefix_length': (1, 7)}),
        lambda pkt: duplicate_address_edar(pkt) is True and pkt['flags']['p'] == 3,
    )
    #: Options, none under ``wireshark``, as ``dissect_icmpv6`` reads none.
    options: 'Optional[list[NDOption]]' = ConditionalField(
        nd_options(), lambda pkt: duplicate_address_edar(pkt) is not None and config.MIMIC != 'wireshark')
    #: Body of a Code Suffix sizing no ROVR, as captured, or the octets past the Registered Address.
    data: 'bytes' = PayloadField()

    def pre_pack(self, packet: 'dict[str, Any]') -> 'None':
        """Prepare ``packet`` data for packing process.

        Args:
            packet: packet data

        Raises:
            ProtocolError: If the Code in ``packet`` lays out a field not
                given, see :func:`duplicate_address_edar`, or sizes no ROVR
                and one is given, or the ROVR is not as long as
                :data:`~pcapkit.protocols.internet.icmpv6.const.DUPLICATE_ADDRESS_ROVR_LENGTH`
                gives.

        """
        edar = duplicate_address_edar(packet)
        code = cast('int', packet.get('code', 0))
        rovr = self.__dict__.get('rovr')
        if edar is None:
            if rovr is not None:
                raise ProtocolError(f'ICMPv6: [TypeNo {packet.get("type")}] Code {code} sizes no ROVR, so its '
                                    'body is its octets alone')
        elif rovr is None or len(rovr) != DUPLICATE_ADDRESS_ROVR_LENGTH[code & 0x0F] or \
                self.__dict__.get('flags' if edar else 'status') is None:
            raise ProtocolError(f'ICMPv6: [TypeNo {packet.get("type")}] Code {code} lays out '
                                f'{"a P-Field" if edar else "a Status"} and a ROVR of '
                                f'{DUPLICATE_ADDRESS_ROVR_LENGTH[code & 0x0F]} octets')

    if TYPE_CHECKING:
        def __init__(self, status: 'Optional[DuplicateAddressStatus]', flags: 'Optional[EDARFlags]',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     tid: 'Optional[int]', lifetime: 'Optional[int]', rovr: 'Optional[bytes]',
                     address: 'Optional[IPv6Address | str | bytes | int]', prefix: 'Optional[bytes]',
                     prefix_length: 'Optional[EDARPrefixLength]', options: 'Optional[list[NDOption | bytes]]',
                     data: 'bytes') -> 'None': ...


@schema_final
class MPLControlMessage(ICMPv6Type, code=Enum_Type.MPL_Control_Message):
    """Header schema for ICMPv6 MPL Control Message (:rfc:`7731#section-6.2`).

    .. versionadded:: 1.13.0

    """

    #: MPL Seed Info entries.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, data: 'bytes') -> 'None': ...  # pylint: disable=super-init-not-called,unused-argument


@schema_final
class ExtendedEchoRequest(ICMPv6Type, code=Enum_Type.Extended_Echo_Request):
    """Header schema for ICMPv6 Extended Echo Request message (:rfc:`8335#section-2`).

    .. versionadded:: 1.13.0

    """

    #: Identifier.
    id: 'int' = UInt16Field()
    #: Sequence number.
    seq: 'int' = UInt8Field()
    #: Reserved bits and L bit.
    flags: 'ExtendedEchoRequestFlags' = BitField(length=1, namespace={
        'reserved': (0, 7),
        'l': (7, 1),
    })
    #: Extension structure.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, id: 'int', seq: 'int', flags: 'ExtendedEchoRequestFlags',  # pylint: disable=redefined-builtin,super-init-not-called,unused-argument
                     data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@schema_final
class ExtendedEchoReply(ICMPv6Type, code=Enum_Type.Extended_Echo_Reply):
    """Header schema for ICMPv6 Extended Echo Reply message (:rfc:`8335#section-3`).

    .. versionadded:: 1.13.0

    """

    #: Identifier.
    id: 'int' = UInt16Field()
    #: Sequence number.
    seq: 'int' = UInt8Field()
    #: State and flags.
    flags: 'ExtendedEchoReplyFlags' = BitField(length=1, namespace={
        'state': (0, 3),
        'reserved': (3, 2),
        'a': (5, 1),
        'ipv4': (6, 1),
        'ipv6': (7, 1),
    })
    #: Octets after the second word.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, id: 'int', seq: 'int', flags: 'ExtendedEchoReplyFlags',  # pylint: disable=redefined-builtin,super-init-not-called,unused-argument
                     data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument
