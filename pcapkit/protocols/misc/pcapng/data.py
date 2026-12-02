# -*- coding: utf-8 -*-
"""data models for PCAP-NG file format"""

import collections.abc
import datetime
import decimal
from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.corekit.multidict import MultiDict
from pcapkit.protocols.data import Data, Protocol
from pcapkit.utilities.compat import localcontext

__all__ = [
    'PCAPNG',

    'Option', 'UnknownOption',
    'EndOfOption', 'CommentOption', 'CustomOption',
    'IF_NameOption', 'IF_DescriptionOption', 'IF_IPv4AddrOption', 'IF_IPv6AddrOption',
    'IF_MACAddrOption', 'IF_EUIAddrOption', 'IF_SpeedOption', 'IF_TSResolOption',
    'IF_TZoneOption', 'IF_FilterOption', 'IF_OSOption', 'IF_FCSLenOption',
    'IF_TSOffsetOption', 'IF_HardwareOption', 'IF_TxSpeedOption', 'IF_RxSpeedOption',
    'EPB_FlagsOption', 'EPB_HashOption', 'EPB_DropCountOption', 'EPB_PacketIDOption',
    'EPB_QueueOption', 'EPB_VerdictOption',
    'NS_DNSNameOption', 'NS_DNSIP4AddrOption', 'NS_DNSIP6AddrOption',
    'ISB_StartTimeOption', 'ISB_EndTimeOption', 'ISB_IFRecvOption', 'ISB_IFDropOption',
    'ISB_FilterAcceptOption', 'ISB_OSDropOption', 'ISB_UsrDelivOption',
    'PACK_FlagsOption', 'PACK_HashOption',

    'NameResolutionRecord', 'UnknownRecord', 'EndRecord', 'IPv4Record', 'IPv6Record',

    'DSBSecrets', 'UnknownSecrets', 'TLSKeyLogEntries', 'TLSKeyLog', 'WireGuardKeyLog',
    'ZigBeeNWKKey', 'ZigBeeAPSKey',

    'UnknownBlock', 'SectionHeaderBlock', 'InterfaceDescriptionBlock',
    'EnhancedPacketBlock', 'SimplePacketBlock', 'NameResolutionBlock',
    'InterfaceStatisticsBlock', 'SystemdJournalExportBlock', 'DecryptionSecretsBlock',
    'CustomBlock', 'PacketBlock',
]

if TYPE_CHECKING:
    from datetime import datetime as dt_type
    from datetime import timedelta as dt_timedelta
    from datetime import timezone as dt_timezone
    from decimal import Decimal
    from ipaddress import IPv4Address, IPv4Interface, IPv6Address, IPv6Interface
    from typing import Any, Mapping, Optional

    from typing_extensions import Literal

    from pcapkit.const.pcapng.block_type import BlockType as Enum_BlockType
    from pcapkit.const.pcapng.filter_type import FilterType as Enum_FilterType
    from pcapkit.const.pcapng.hash_algorithm import HashAlgorithm as Enum_HashAlgorithm
    from pcapkit.const.pcapng.option_type import OptionType as Enum_OptionType
    from pcapkit.const.pcapng.record_type import RecordType as Enum_RecordType
    from pcapkit.const.pcapng.secrets_type import SecretsType as Enum_SecretsType
    from pcapkit.const.pcapng.tls_key_label import TLSKeyLabel as Enum_TLSKeyLabel
    from pcapkit.const.pcapng.verdict_type import VerdictType as Enum_VerdictType
    from pcapkit.const.reg.linktype import LinkType as Enum_LinkType
    from pcapkit.corekit.infoclass import MultiInfo, OrderedMultiInfo
    from pcapkit.corekit.multidict import OrderedMultiDict
    from pcapkit.corekit.version import VersionInfo
    from pcapkit.protocols.misc.pcapng.protocol import (PacketDirection, PacketReception,
                                                        WireGuardKeyLabel)


class PCAPNG(Protocol):
    """Data model for PCAP-NG file blocks."""

    # NOTE: ``to_dict`` carries the dunders below only when named here (#2003);
    # the rebuild reads them and the dumps write them.
    __included__ = ['__truncated_raw__', '__unaligned_raw__']

    #: Block type.
    type: 'Enum_BlockType'
    #: Block total length.
    length: 'int'

    if TYPE_CHECKING:
        #: The block's octets as captured, when the capture ended inside it;
        #: present only then. A rebuild parses them again rather than writing
        #: the block at its declared length (:issue:`1470`).
        __truncated_raw__: 'bytes'
        #: The block's octets as read, when its Block Total Length is not a
        #: multiple of 4; present only then. A rebuild parses them again, as no
        #: block maker writes such a length (:issue:`3266`).
        __unaligned_raw__: 'bytes'


@info_final
class UnknownBlock(PCAPNG):
    """Data model for unknown PCAP-NG file blocks."""

    #: Block body.
    body: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_BlockType', length: 'int', body: 'bytes') -> None: ...


class Option(Data):
    """Data model for PCAP-NG file options."""

    #: Option type.
    type: 'Enum_OptionType'
    #: Option data length.
    length: 'int'

    if TYPE_CHECKING:
        #: Padding of the option value to 32 bits, as captured; present only
        #: when it is not all zeros (:issue:`1437`).
        padding: 'bytes'


@info_final
class UnknownOption(Option):
    """Data model for unknown PCAP-NG file options."""

    #: Option data.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionType', length: 'int', data: 'bytes') -> None: ...


@info_final
class EndOfOption(Option):
    """Data model for PCAP-NG file ``opt_endofopt`` options."""

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionType', length: 'int') -> None: ...


@info_final
class CommentOption(Option):
    """Data model for PCAP-NG file ``opt_comment`` options."""

    #: Comment text.
    comment: 'str'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionType', length: 'int', comment: 'str') -> None: ...


@info_final
class CustomOption(Option):
    """Data model for PCAP-NG file ``opt_custom`` options."""

    #: Private enterprise number (PEN).
    pen: 'int'
    #: Custom data.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionType', length: 'int', pen: 'int', data: 'bytes') -> None: ...


@info_final
class SectionHeaderBlock(PCAPNG):
    """Data model for PCAP-NG Section Header Block (SHB)."""

    #: Byte order.
    byteorder: 'Literal["big", "little"]'
    #: Version number.
    version: 'VersionInfo'
    #: Section length.
    section_length: 'int'
    #: Options.
    options: 'OrderedMultiInfo[Enum_OptionType, Option]'

    if TYPE_CHECKING:
        #: Octets after ``opt_endofopt``, as captured; present only when the
        #: option area holds any (:issue:`1437`).
        padding_opts: 'bytes'

        def __init__(self, type: 'Enum_BlockType', length: 'int', byteorder: 'Literal["big", "little"]',
                     version: 'VersionInfo',  # pylint: disable=unused-argument
                     section_length: 'int', options: 'OrderedMultiDict[Enum_OptionType, Option]') -> None: ...


@info_final
class IF_NameOption(Option):
    """Data model for PCAP-NG file ``if_name`` options."""

    #: Interface name.
    name: 'str'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionType', length: 'int', name: 'str') -> None: ...


@info_final
class IF_DescriptionOption(Option):
    """Data model for PCAP-NG file ``if_description`` options."""

    #: Interface description.
    description: 'str'


@info_final
class IF_IPv4AddrOption(Option):
    """Data model for PCAP-NG file ``if_IPv4addr`` options."""

    #: IPv4 interface.
    interface: 'IPv4Interface'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionType', length: 'int', interface: 'IPv4Interface') -> None: ...


@info_final
class IF_IPv6AddrOption(Option):
    """Data model for PCAP-NG file ``if_IPv6addr`` options."""

    #: IPv6 interface.
    interface: 'IPv6Interface'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionType', length: 'int', interface: 'IPv6Interface') -> None: ...


@info_final
class IF_MACAddrOption(Option):
    """Data model for PCAP-NG file ``if_MACaddr`` options."""

    #: MAC address.
    interface: 'str'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionType', length: 'int', interface: 'str') -> None: ...


@info_final
class IF_EUIAddrOption(Option):
    """Data model for PCAP-NG file ``if_EUIaddr`` options."""

    #: EUI address.
    interface: 'str'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionType', length: 'int', interface: 'str') -> None: ...


@info_final
class IF_SpeedOption(Option):
    """Data model for PCAP-NG file ``if_speed`` options."""

    #: Interface speed, in bits per second.
    speed: 'int'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionType', length: 'int', speed: 'int') -> None: ...


@info_final
class IF_TSResolOption(Option):
    """Data model for PCAP-NG file ``if_tsresol`` options."""

    #: Time stamp resolution, in units per second.
    resolution: 'int'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionType', length: 'int', resolution: 'int') -> None: ...


@info_final
class IF_TZoneOption(Option):
    """Data model for PCAP-NG file ``if_tzone`` options."""

    #: Time zone. An offset of 24 hours or more, which no
    #: :class:`~datetime.timezone` can hold, is kept as captured as a
    #: :class:`~datetime.timedelta`.
    timezone: 'dt_timezone | dt_timedelta'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionType', length: 'int',
                     timezone: 'dt_timezone | dt_timedelta') -> None: ...


@info_final
class IF_FilterOption(Option):
    """Data model for PCAP-NG file ``if_filter`` options."""

    #: Filter code.
    code: 'Enum_FilterType'
    #: Filter expression.
    expression: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionType', length: 'int', code: 'Enum_FilterType',
                     expression: 'bytes') -> None: ...


@info_final
class IF_OSOption(Option):
    """Data model for PCAP-NG file ``if_os`` options."""

    #: Operating system.
    os: 'str'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionType', length: 'int', os: 'str') -> None: ...


@info_final
class IF_FCSLenOption(Option):
    """Data model for PCAP-NG file ``if_fcslen`` options."""

    #: FCS length.
    fcs_length: 'int'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionType', length: 'int', fcs_length: 'int') -> None: ...


@info_final
class IF_TSOffsetOption(Option):
    """Data model for PCAP-NG file ``if_tsoffset`` options."""

    #: Timestamp offset (in seconds).
    offset: 'int'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionType', length: 'int', offset: 'int') -> None: ...


@info_final
class IF_HardwareOption(Option):
    """Data model for PCAP-NG file ``if_hardware`` options."""

    #: Hardware information.
    hardware: 'str'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionType', length: 'int', hardware: 'str') -> None: ...


@info_final
class IF_TxSpeedOption(Option):
    """Data model for PCAP-NG file ``if_txspeed`` options."""

    #: Interface transmit speed (in bits per second).
    speed: 'int'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionType', length: 'int', speed: 'int') -> None: ...


@info_final
class IF_RxSpeedOption(Option):
    """Data model for PCAP-NG file ``if_rxspeed`` options."""

    #: Interface receive speed (in bits per second).
    speed: 'int'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionType', length: 'int', speed: 'int') -> None: ...


@info_final
class InterfaceDescriptionBlock(PCAPNG):
    """Data model for PCAP-NG Interface Description Block (IDB)."""

    #: Link type.
    linktype: 'Enum_LinkType'
    #: Snap length.
    snaplen: 'int'
    #: Options.
    options: 'OrderedMultiInfo[Enum_OptionType, Option]'

    if TYPE_CHECKING:
        #: Reserved octets, as captured; present only when they are not all
        #: zeros (:issue:`1437`).
        reserved: 'bytes'
        #: Octets after ``opt_endofopt``, as captured; present only when the
        #: option area holds any (:issue:`1437`).
        padding_opts: 'bytes'

        def __init__(self, type: 'Enum_BlockType', length: 'int', linktype: 'Enum_LinkType',
                     snaplen: 'int', options: 'OrderedMultiDict[Enum_OptionType, Option]') -> None: ...


@info_final
class EPB_FlagsOption(Option):
    """Data model for PCAP-NG file ``epb_flags`` options."""

    #: Inbound / Outbound packet.
    direction: 'PacketDirection'
    #: Reception type.
    reception: 'PacketReception'
    #: FCS length.
    fcs_len: 'int'
    #: Checksum not ready (bit 9).
    checksum_not_ready: 'bool'
    #: Checksum valid (bit 10).
    checksum_valid: 'bool'
    #: TCP segmentation offloaded (bit 11).
    tcp_segmentation_offloaded: 'bool'
    #: Bits 12 to 23 of the flags word, kept verbatim (reserved bits and
    #: unnamed link-layer-dependent errors).
    reserved: 'int'
    #: Link-layer-dependent error - CRC error (bit 24).
    crc_error: 'bool'
    #: Link-layer-dependent error - packet too long error (bit 25).
    too_long: 'bool'
    #: Link-layer-dependent error - packet too short error (bit 26).
    too_short: 'bool'
    #: Link-layer-dependent error - wrong Inter Frame Gap error (bit 27).
    gap_error: 'bool'
    #: Link-layer-dependent error - unaligned frame error (bit 28).
    unaligned_error: 'bool'
    #: Link-layer-dependent error - Start Frame Delimiter error (bit 29).
    delimiter_error: 'bool'
    #: Link-layer-dependent error - preamble error (bit 30).
    preamble_error: 'bool'
    #: Link-layer-dependent error - symbol error (bit 31).
    symbol_error: 'bool'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionType', length: 'int', direction: 'PacketDirection',
                     reception: 'PacketReception', fcs_len: 'int', checksum_not_ready: 'bool',
                     checksum_valid: 'bool', tcp_segmentation_offloaded: 'bool', reserved: 'int', crc_error: 'bool',
                     too_long: 'bool', too_short: 'bool', gap_error: 'bool', unaligned_error: 'bool',
                     delimiter_error: 'bool', preamble_error: 'bool', symbol_error: 'bool') -> 'None': ...


@info_final
class EPB_HashOption(Option):
    """Data model for PCAP-NG ``epb_hash`` options."""

    #: Hash algorithm.
    algorithm: 'Enum_HashAlgorithm'
    #: Hash value.
    hash: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionType', length: 'int', algorithm: 'Enum_HashAlgorithm',
                     hash: 'bytes') -> 'None': ...


@info_final
class EPB_DropCountOption(Option):
    """Data model for PCAP-NG ``epb_dropcount`` options."""

    #: Number of packets dropped by the interface.
    drop_count: 'int'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionType', length: 'int', drop_count: 'int') -> 'None': ...


@info_final
class EPB_PacketIDOption(Option):
    """Data model for PCAP-NG ``epb_packetid`` options."""

    #: Packet ID.
    packet_id: 'int'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionType', length: 'int', packet_id: 'int') -> 'None': ...


@info_final
class EPB_QueueOption(Option):
    """Data model for PCAP-NG ``epb_queue`` options."""

    #: Queue ID.
    queue_id: 'int'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionType', length: 'int', queue_id: 'int') -> 'None': ...


@info_final
class EPB_VerdictOption(Option):
    """Data model for PCAP-NG ``epb_verdict`` options."""

    #: Verdict type.
    verdict: 'Enum_VerdictType'
    #: Verdict value.
    value: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionType', length: 'int', verdict: 'Enum_VerdictType',
                     value: 'bytes') -> 'None': ...


@info_final
class EnhancedPacketBlock(PCAPNG):
    """Data model for PCAP-NG Enhanced Packet Block (EPB)."""

    #: Section index.
    section_number: 'int'
    #: Frame index.
    number: 'int'

    #: Interface ID.
    interface_id: 'int'
    #: Timestamp.
    timestamp: 'dt_type'
    #: Timestamp as in UNIX epoch (in seconds).
    timestamp_epoch: 'Decimal'
    #: Captured packet length.
    captured_len: 'int'
    #: Original packet length.
    original_len: 'int'
    #: Options.
    options: 'OrderedMultiInfo[Enum_OptionType, Option]'

    if TYPE_CHECKING:
        #: Padding of the packet data to 32 bits, as captured; present only when
        #: it is not all zeros (:issue:`1437`).
        padding_data: 'bytes'
        #: Octets after ``opt_endofopt``, as captured; present only when the
        #: option area holds any (:issue:`1437`).
        padding_opts: 'bytes'
        #: Protocol chain.
        protocols: 'str'

        def __init__(self, type: 'Enum_BlockType', length: 'int', section_number: 'int',
                     number: 'int', interface_id: 'int', timestamp: 'dt_type',
                     timestamp_epoch: 'Decimal', captured_len: 'int', original_len: 'int',
                     options: 'OrderedMultiDict[Enum_OptionType, Option]') -> 'None': ...


@info_final
class SimplePacketBlock(PCAPNG):
    """Data model for PCAP-NG Simple Packet Block (SPB)."""

    #: Section index.
    section_number: 'int'
    #: Frame index.
    number: 'int'

    #: Original packet length.
    original_len: 'int'
    #: Captured packet length.
    captured_len: 'int'

    def __post_init__(self) -> 'None':
        """Post-initialization handling."""
        with localcontext(prec=64):
            self.__update__(
                interface_id=0,
                timestamp=datetime.datetime.fromtimestamp(0, datetime.timezone.utc),
                timestamp_epoch=decimal.Decimal(0),
            )

    if TYPE_CHECKING:
        #: Padding of the packet data to 32 bits, as captured; present only when
        #: it is not all zeros (:issue:`1437`).
        padding_data: 'bytes'
        #: Protocol chain.
        protocols: 'str'

        #: Interface ID, always 0, since the block refers to the section's first
        #: interface.
        interface_id: 'int'
        #: Timestamp, always the UNIX epoch, as the block carries none.
        timestamp: 'dt_type'
        #: Timestamp as in UNIX epoch (in seconds), always 0.
        timestamp_epoch: 'Decimal'

        def __init__(self, section_number: 'int', number: 'int', type: 'Enum_BlockType',
                     length: 'int', original_len: 'int', captured_len: 'int') -> 'None': ...


class NameResolutionRecord(Data):
    """Data model for PCAP-NG NRB records."""

    #: Record type.
    type: 'Enum_RecordType'
    #: Record value length.
    length: 'int'

    if TYPE_CHECKING:
        #: Padding of the record value to 32 bits, as captured; present only
        #: when it is not all zeros (:issue:`1437`).
        padding: 'bytes'


@info_final
class UnknownRecord(NameResolutionRecord):
    """Data model for PCAP-NG NRB unknown records."""

    #: Unknown record value.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_RecordType', length: 'int', data: 'bytes') -> 'None': ...


@info_final
class EndRecord(NameResolutionRecord):
    """Data model for PCAP-NG ``nrb_record_end`` records."""

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_RecordType', length: 'int') -> 'None': ...


@info_final
class IPv4Record(NameResolutionRecord):
    """Data model for PCAP-NG ``nrb_record_ipv4`` records."""

    #: IPv4 address.
    ip: 'IPv4Address'
    #: Name resolution data.
    records: 'tuple[str, ...]'

    if TYPE_CHECKING:
        #: Whether the name resolution data lacks a final zero terminator, which
        #: every name MUST end in, as when it holds none; present only then (:issue:`3266`).
        unterminated: 'bool'

        def __init__(self, type: 'Enum_RecordType', length: 'int', ip: 'IPv4Address',
                     records: 'tuple[str, ...]') -> 'None': ...


@info_final
class IPv6Record(NameResolutionRecord):
    """Data model for PCAP-NG ``nrb_record_ipv6`` records."""

    #: IPv6 address.
    ip: 'IPv6Address'
    #: Name resolution data.
    records: 'tuple[str, ...]'

    if TYPE_CHECKING:
        #: Whether the name resolution data lacks a final zero terminator, which
        #: every name MUST end in, as when it holds none; present only then (:issue:`3266`).
        unterminated: 'bool'

        def __init__(self, type: 'Enum_RecordType', length: 'int', ip: 'IPv6Address',
                     records: 'tuple[str, ...]') -> 'None': ...


@info_final
class NS_DNSNameOption(Option):
    """Data model for PCAP-NG ``ns_dnsname`` option."""

    #: DNS name.
    name: 'str'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionType', length: 'int', name: 'str') -> 'None': ...


@info_final
class NS_DNSIP4AddrOption(Option):
    """Data model for PCAP-NG ``ns_dnsIP4addr`` option."""

    #: IPv4 address.
    ip: 'IPv4Address'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionType', length: 'int', ip: 'IPv4Address') -> 'None': ...


@info_final
class NS_DNSIP6AddrOption(Option):
    """Data model for PCAP-NG ``ns_dnsIP6addr`` option."""

    #: IPv6 address.
    ip: 'IPv6Address'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionType', length: 'int', ip: 'IPv6Address') -> 'None': ...


@info_final
class NameResolutionBlock(PCAPNG):
    """Data model for PCAP-NG Name Resolution Block (NRB)."""

    #: Records.
    records: 'OrderedMultiInfo[Enum_RecordType, NameResolutionRecord]'
    #: Options.
    options: 'OrderedMultiInfo[Enum_OptionType, Option]'

    def __post_init__(self) -> 'None':
        """Post-initialization handling."""
        mapping = MultiDict()  # type: MultiDict[IPv4Address | IPv6Address, str]
        reverse_mapping = MultiDict()  # type: MultiDict[str, IPv4Address | IPv6Address]

        for record in self.records.values():
            if isinstance(record, (IPv4Record, IPv6Record)):
                for name in record.records:
                    mapping.add(record.ip, name)
                    reverse_mapping.add(name, record.ip)

        self.__update__(
            mapping=mapping,
            reverse_mapping=reverse_mapping,
        )

    if TYPE_CHECKING:
        #: Octets after ``opt_endofopt``, as captured; present only when the
        #: option area holds any (:issue:`1437`).
        padding_opts: 'bytes'
        #: Name resolution mapping (IP address -> name).
        mapping: 'MultiInfo[IPv4Address | IPv6Address, str]'
        #: Name resolution mapping (name -> IP address).
        reverse_mapping: 'MultiInfo[str, IPv4Address | IPv6Address]'

        def __init__(self, type: 'Enum_BlockType', length: 'int',
                     records: 'OrderedMultiDict[Enum_RecordType, NameResolutionRecord]',
                     options: 'OrderedMultiDict[Enum_OptionType, Option]') -> 'None': ...


@info_final
class ISB_StartTimeOption(Option):
    """Data model for PCAP-NG ``isb_starttime`` option."""

    #: Start time.
    timestamp: 'dt_type'
    #: Start time as in UNIX epoch (in seconds).
    timestamp_epoch: 'Decimal'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionType', length: 'int', timestamp: 'dt_type',
                     timestamp_epoch: 'Decimal') -> 'None': ...


@info_final
class ISB_EndTimeOption(Option):
    """Data model for PCAP-NG ``isb_endtime`` option."""

    #: End time.
    timestamp: 'dt_type'
    #: End time as in UNIX epoch (in seconds).
    timestamp_epoch: 'Decimal'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionType', length: 'int', timestamp: 'dt_type',
                     timestamp_epoch: 'Decimal') -> 'None': ...


@info_final
class ISB_IFRecvOption(Option):
    """Data model for PCAP-NG ``isb_ifrecv`` option."""

    #: Number of packets received.
    packets: 'int'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionType', length: 'int', packets: 'int') -> 'None': ...


@info_final
class ISB_IFDropOption(Option):
    """Data model for PCAP-NG ``isb_ifdrop`` option."""

    #: Number of packets dropped.
    packets: 'int'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionType', length: 'int', packets: 'int') -> 'None': ...


@info_final
class ISB_FilterAcceptOption(Option):
    """Data model for PCAP-NG ``isb_filteraccept`` option."""

    #: Number of packets accepted by the filter.
    packets: 'int'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionType', length: 'int', packets: 'int') -> 'None': ...


@info_final
class ISB_OSDropOption(Option):
    """Data model for PCAP-NG ``isb_osdrop`` option."""

    #: Number of packets dropped by the operating system.
    packets: 'int'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionType', length: 'int', packets: 'int') -> 'None': ...


@info_final
class ISB_UsrDelivOption(Option):
    """Data model for PCAP-NG ``isb_usrdeliv`` option."""

    #: Number of packets delivered to the user.
    packets: 'int'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionType', length: 'int', packets: 'int') -> 'None': ...


@info_final
class InterfaceStatisticsBlock(PCAPNG):
    """Data model for PCAP-NG Interface Statistics Block (ISB)."""

    #: Interface ID.
    interface_id: 'int'
    #: Timestamp.
    timestamp: 'dt_type'
    #: Timestamp as in UNIX epoch (in seconds).
    timestamp_epoch: 'Decimal'
    #: Options.
    options: 'OrderedMultiInfo[Enum_OptionType, Option]'

    if TYPE_CHECKING:
        #: Octets after ``opt_endofopt``, as captured; present only when the
        #: option area holds any (:issue:`1437`).
        padding_opts: 'bytes'

        def __init__(self, type: 'Enum_BlockType', length: 'int', interface_id: 'int', timestamp: 'dt_type',
                     timestamp_epoch: 'Decimal', options: 'OrderedMultiDict[Enum_OptionType, Option]') -> 'None': ...


@info_final
class SystemdJournalExportBlock(PCAPNG):
    """Data model for PCAP-NG :manpage:`systemd(1)` Journal Export Block."""

    #: Journal entries; empty for a malformed block, whose entry is then kept
    #: as captured under ``entry_raw`` (:issue:`1406`).
    data: 'tuple[OrderedMultiInfo[str, str | bytes], ...]'

    if TYPE_CHECKING:
        #: Malformed entry kept as captured, present only for such a block.
        entry_raw: 'bytes'

        def __init__(self, type: 'Enum_BlockType', length: 'int',
                     data: 'tuple[OrderedMultiDict[str, str | bytes], ...]') -> 'None': ...


class DSBSecrets(Data):
    """Data model for DSB secrets data."""


@info_final
class UnknownSecrets(DSBSecrets):
    """Data model for unknown DSB secrets."""

    #: Secrets data.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, data: 'bytes') -> 'None': ...


@info_final
class TLSKeyLogEntries(Data):
    """Data model for the entries of a TLS key log, keyed by label.

    A key is each :class:`~pcapkit.const.pcapng.tls_key_label.TLSKeyLabel`
    the log has an entry under, and its value that label's client random to
    secret pairs, in log order, as an
    :class:`~pcapkit.corekit.infoclass.OrderedMultiInfo`. A label also reads
    as an attribute, as ``entries.CLIENT_RANDOM``.

    .. versionadded:: 1.6.0

    """

    if TYPE_CHECKING:
        def __init__(self, dict_: 'Optional[Mapping[Enum_TLSKeyLabel, OrderedMultiDict[bytes, bytes]]]' = None) -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class TLSKeyLog(DSBSecrets):
    """Data model for TLS key log DSB secrets.

    .. versionchanged:: 1.6.0

       :attr:`entries` is a :class:`TLSKeyLogEntries` rather than a
       :obj:`dict`, and a mapping given for it is stored as one; :meth:`to_dict`
       exports it as an :class:`~pcapkit.corekit.multidict.OrderedMultiDict`,
       as it does any nested data model. A pickle holds it as a :obj:`dict`, so
       pickles load across 1.6.0 in both directions (:issue:`2726`).

    """

    #: TLS key log entries.
    entries: 'TLSKeyLogEntries'

    if TYPE_CHECKING:
        #: TLS key log text as the block carries it, comments and line order
        #: included. Set on parsing only, and written back verbatim on rebuild.
        data: 'str'

        def __init__(self, entries: 'TLSKeyLogEntries | Mapping[Enum_TLSKeyLabel, OrderedMultiDict[bytes, bytes]]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long

    def __post_init__(self) -> 'None':
        """Store a mapping given for :attr:`entries` as a :class:`TLSKeyLogEntries`."""
        _hold_entries(self.__dict__)

    def __getstate__(self) -> 'dict[str, Any]':
        """Return the state to pickle, holding :attr:`entries` as a :obj:`dict`.

        A release before 1.6.0 loads them as the :obj:`dict` it holds, and
        :meth:`__setstate__` loads them as a :class:`TLSKeyLogEntries`.

        """
        state = dict(self.__dict__)
        if isinstance(state.get('entries'), TLSKeyLogEntries):
            state['entries'] = dict(state['entries'])
        return state

    def __setstate__(self, state: 'dict[str, Any]') -> 'None':
        """Restore a pickled state, storing :attr:`entries` as a :class:`TLSKeyLogEntries`.

        Args:
            state: The state :meth:`__getstate__` returns, or one holding the
                entries as a :obj:`dict`, as before 1.6.0.

        """
        self.__dict__.update(state)
        _hold_entries(self.__dict__)


def _hold_entries(namespace: 'dict[str, Any]') -> 'None':
    """Store the ``entries`` in ``namespace`` as a :class:`TLSKeyLogEntries`, unless they are one.

    Args:
        namespace: The :attr:`~object.__dict__` of a :class:`TLSKeyLog`.

    """
    entries = namespace.get('entries')
    if isinstance(entries, collections.abc.Mapping) and not isinstance(entries, TLSKeyLogEntries):
        namespace['entries'] = TLSKeyLogEntries(entries)


@info_final
class WireGuardKeyLog(DSBSecrets):
    """Data model for WireGuard key DSB secrets."""

    #: WireGuard Key Log entries.
    entries: 'OrderedMultiInfo[WireGuardKeyLabel, bytes]'

    if TYPE_CHECKING:
        #: WireGuard key log text as the block carries it, comments included.
        #: Set on parsing only, and written back verbatim on rebuild.
        data: 'str'

        def __init__(self, entries: 'OrderedMultiDict[WireGuardKeyLabel, bytes]') -> 'None': ...


@info_final
class ZigBeeNWKKey(DSBSecrets):
    """Data model for ZigBee NWK Key and ZigBee PANID secrets data."""

    #: AES-128 NWK key.
    nwk_key: 'bytes'
    #: PAN ID.
    pan_id: 'int'

    if TYPE_CHECKING:
        #: Secrets Data octets as the block carries them, which a Secrets
        #: Length may make shorter or longer than the key's fixed width. Set on
        #: parsing only, and written back verbatim on rebuild (:issue:`1986`).
        data: 'bytes'

        def __init__(self, nwk_key: 'bytes', pan_id: 'int') -> 'None': ...


@info_final
class ZigBeeAPSKey(DSBSecrets):
    """Data model for ZigBee APS Key secrets data."""

    #: AES-128 APS key.
    aps_key: 'bytes'
    #: PAN ID.
    pan_id: 'int'
    #: Node short address.
    short_address: 'int'

    if TYPE_CHECKING:
        #: Secrets Data octets as the block carries them, as for
        #: :attr:`ZigBeeNWKKey.data`. Set on parsing only, and written back
        #: verbatim on rebuild (:issue:`1986`).
        data: 'bytes'

        def __init__(self, aps_key: 'bytes', pan_id: 'int', short_address: 'int') -> 'None': ...


@info_final
class DecryptionSecretsBlock(PCAPNG):
    """Data model for PCAP-NG Decryption Secrets Block (DSB)."""

    #: Secrets type.
    secrets_type: 'Enum_SecretsType'
    #: Secrets length.
    secrets_length: 'int'
    #: Secrets data.
    secrets_data: 'DSBSecrets'
    #: Options.
    options: 'OrderedMultiInfo[Enum_OptionType, Option]'

    if TYPE_CHECKING:
        #: Padding of the secrets data to 32 bits, as captured; present only when
        #: it is not all zeros (:issue:`1437`).
        padding_data: 'bytes'
        #: Octets after ``opt_endofopt``, as captured; present only when the
        #: option area holds any (:issue:`1437`).
        padding_opts: 'bytes'

        def __init__(self, type: 'Enum_BlockType', length: 'int', secrets_type: 'Enum_SecretsType',
                     secrets_length: 'int', secrets_data: 'DSBSecrets',
                     options: 'OrderedMultiDict[Enum_OptionType, Option]') -> 'None': ...


@info_final
class CustomBlock(PCAPNG):
    """Data model for PCAP-NG Custom Block (CB)."""

    #: Private enterprise number.
    pen: 'int'
    #: Custom block data (incl. data, options and padding).
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_BlockType', length: 'int', pen: 'int', data: 'bytes') -> 'None': ...


@info_final
class PACK_FlagsOption(Option):
    """Data model for PCAP-NG file ``pack_flags`` options."""

    #: Inbound / Outbound packet.
    direction: 'PacketDirection'
    #: Reception type.
    reception: 'PacketReception'
    #: FCS length.
    fcs_len: 'int'
    #: Checksum not ready (bit 9).
    checksum_not_ready: 'bool'
    #: Checksum valid (bit 10).
    checksum_valid: 'bool'
    #: TCP segmentation offloaded (bit 11).
    tcp_segmentation_offloaded: 'bool'
    #: Bits 12 to 23 of the flags word, kept verbatim (reserved bits and
    #: unnamed link-layer-dependent errors).
    reserved: 'int'
    #: Link-layer-dependent error - CRC error (bit 24).
    crc_error: 'bool'
    #: Link-layer-dependent error - packet too long error (bit 25).
    too_long: 'bool'
    #: Link-layer-dependent error - packet too short error (bit 26).
    too_short: 'bool'
    #: Link-layer-dependent error - wrong Inter Frame Gap error (bit 27).
    gap_error: 'bool'
    #: Link-layer-dependent error - unaligned frame error (bit 28).
    unaligned_error: 'bool'
    #: Link-layer-dependent error - Start Frame Delimiter error (bit 29).
    delimiter_error: 'bool'
    #: Link-layer-dependent error - preamble error (bit 30).
    preamble_error: 'bool'
    #: Link-layer-dependent error - symbol error (bit 31).
    symbol_error: 'bool'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionType', length: 'int', direction: 'PacketDirection',
                     reception: 'PacketReception', fcs_len: 'int', checksum_not_ready: 'bool',
                     checksum_valid: 'bool', tcp_segmentation_offloaded: 'bool', reserved: 'int', crc_error: 'bool',
                     too_long: 'bool', too_short: 'bool', gap_error: 'bool', unaligned_error: 'bool',
                     delimiter_error: 'bool', preamble_error: 'bool', symbol_error: 'bool') -> 'None': ...


@info_final
class PACK_HashOption(Option):
    """Data model for PCAP-NG ``pack_hash`` options."""

    #: Hash algorithm.
    algorithm: 'Enum_HashAlgorithm'
    #: Hash value.
    hash: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionType', length: 'int', algorithm: 'Enum_HashAlgorithm',
                     hash: 'bytes') -> 'None': ...


@info_final
class PacketBlock(PCAPNG):
    """Data model for PCAP-NG Packet Block (obsolete)."""

    #: Section index.
    section_number: 'int'
    #: Frame index.
    number: 'int'

    #: Interface ID.
    interface_id: 'int'
    #: Drops count.
    drop_count: 'int'
    #: Timestamp.
    timestamp: 'dt_type'
    #: Timestamp as in UNIX epoch (in seconds).
    timestamp_epoch: 'Decimal'
    #: Captured packet length.
    captured_len: 'int'
    #: Original packet length.
    original_len: 'int'
    #: Options.
    options: 'OrderedMultiInfo[Enum_OptionType, Option]'

    if TYPE_CHECKING:
        #: Padding of the packet data to 32 bits, as captured; present only when
        #: it is not all zeros (:issue:`1437`).
        padding_data: 'bytes'
        #: Octets after ``opt_endofopt``, as captured; present only when the
        #: option area holds any (:issue:`1437`).
        padding_opts: 'bytes'
        #: Protocol chain.
        protocols: 'str'

        def __init__(self, type: 'Enum_BlockType', length: 'int', section_number: 'int', number: 'int',
                     interface_id: 'int', drop_count: 'int', timestamp: 'dt_type',
                     timestamp_epoch: 'Decimal', captured_len: 'int', original_len: 'int',
                     options: 'OrderedMultiDict[Enum_OptionType, Option]') -> 'None': ...
