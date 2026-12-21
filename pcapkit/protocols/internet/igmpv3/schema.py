# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for internet group management protocol version 3"""

from typing import TYPE_CHECKING, cast

from pcapkit.const.igmp.record_type import RecordType as Enum_RecordType
from pcapkit.const.igmp.type import Type as Enum_Type
from pcapkit.corekit.const.ip_header import IP_MAX_LENGTH
from pcapkit.corekit.fields.collections import ListField
from pcapkit.corekit.fields.ipaddress import IPv4AddressField
from pcapkit.corekit.fields.misc import ConditionalField, PayloadField, SchemaField, SwitchField
from pcapkit.corekit.fields.numbers import EnumField, UInt8Field, UInt16Field
from pcapkit.corekit.fields.strings import BitField, BytesField
from pcapkit.corekit.schema.short_read import carry_cut, cut_at, record_cut
from pcapkit.protocols.schema import Schema, schema_final
from pcapkit.utilities import config
from pcapkit.utilities.contextvars import frame_depth
from pcapkit.utilities.exceptions import ProtocolError

__all__ = ['IGMPv3', 'Query', 'QueryExtension', 'Report', 'GroupRecord', 'GroupRecordField']

if TYPE_CHECKING:
    from ipaddress import IPv4Address
    from typing import Any, Optional

    from typing_extensions import TypedDict

    from pcapkit.protocols.protocol import ProtocolBase

    class QueryFlags(TypedDict):
        """IGMPv3 Query flags field."""

        #: Reserved.
        resv: int
        #: Suppress Router-Side Processing flag.
        s_flag: int
        #: Querier's Robustness Variable.
        qrv: int


def igmpv3_body_selector(pkt: 'dict[str, Any]') -> 'SchemaField':
    """Selector function for :attr:`IGMPv3.body` field.

    Args:
        pkt: Packet data.

    Returns:
        Returns a :class:`~pcapkit.corekit.fields.misc.SchemaField` wrapped
        :class:`Query` or :class:`Report` instance, chosen by :attr:`IGMPv3.type`.

    Raises:
        ProtocolError: If :attr:`IGMPv3.type` is neither the Membership Query
            nor the IGMPv3 Membership Report. :meth:`IGMP._classify
            <pcapkit.protocols.internet.igmp.protocol.IGMP._classify>` is what keeps a
            genuine IGMPv1/v2 message (an 8-octet Query, or a Report/Leave
            type) from ever reaching this class in the first place; this is
            only reached when :class:`~pcapkit.protocols.internet.igmpv3.protocol.IGMPv3`
            is instantiated directly on a message of neither shape.

    """
    type_ = pkt['type']  # type: Enum_Type
    length = pkt['__length__']  # type: int
    # NOTE: On its own a message is given the octets captured, so its body's length ends
    # with the data, as an ICMP body's does; inside a frame its lengths say where (#2880).
    packet = {} if frame_depth.get() else carry_cut({})

    if type_ == Enum_Type.IGMP_Membership_Query:
        return SchemaField(length=length, schema=Query, packet=packet)
    if type_ == Enum_Type.IGMPv3_Membership_Report:
        return SchemaField(length=length, schema=Report, packet=packet)
    raise ProtocolError(f'IGMPv3: unsupported message type: {type_!r}')


def query_extension_present(pkt: 'dict[str, Any]') -> 'bool':
    """Test function for :attr:`Query.ext`.

    Only a Query at least 12 octets long overall carries the extension
    (:rfc:`3376#section-7.1`): at least 4 octets past the 8-octet fixed
    portion. A :class:`Query` unpacked on its own, with no enclosing ``type``,
    decides by length alone.

    On the packing path ``'ext'`` is already in ``pkt``, and the question is
    whether an :class:`ext <QueryExtension>` value was given, since
    ``__length__`` is a placeholder there.

    Args:
        pkt: Packet data.

    Returns:
        Whether :attr:`Query.ext` should be parsed (unpacking) or packed
        (packing).

    """
    if 'ext' in pkt:
        return pkt['ext'] is not None
    return pkt['__length__'] >= 4


def _query_extension_selector(pkt: 'dict[str, Any]') -> 'SchemaField':
    """Selector function for :attr:`Query.ext`.

    Args:
        pkt: Packet data.

    Returns:
        A :class:`~pcapkit.corekit.fields.misc.SchemaField` wrapped
        :class:`QueryExtension` of the rest of the message. On its own a message
        is given the octets captured, so its sources end with the data, as
        :func:`igmpv3_body_selector` has its body's; inside a frame its lengths
        say where, and sources past them warn (:issue:`2880`, :issue:`3890`).

    """
    packet = {} if frame_depth.get() else carry_cut({})
    return SchemaField(length=pkt['__length__'], schema=QueryExtension, packet=packet)


def report_record_count(pkt: 'dict[str, Any]') -> 'int':
    """Count callback for :attr:`Report.records`.

    Args:
        pkt: Packet data.

    Returns:
        :attr:`Report.num_group_records`, for a message parsed on its own;
        otherwise ``-1``, counting none: inside a frame, the layer before the
        message or the frame's own lengths say where it ends, and on the
        packing path ``'records'`` is already in ``pkt``, as no count is
        without :attr:`Report.num_group_records`.

    No layer before a message parsed on its own gives its length, and none
    tells a cut from the end of the message, so the count does: records it
    counts past the data are a cut, however the cut falls, on a field boundary
    too, and :meth:`Schema.unpack
    <pcapkit.protocols.schema.Schema.unpack>` records it, the records
    present alone being read (:issue:`2711`).

    Raises:
        ProtocolError: If the records counted, at the 8 fixed octets of each,
            behind the 8 octets ahead of them, reach past the
            :data:`~pcapkit.corekit.const.ip_header.IP_MAX_LENGTH` octets
            an IP payload can hold, so the count is no cut but one the message
            cannot carry (:issue:`2711`).

    """
    count = pkt.get('num_group_records')  # type: Optional[int]
    if count is None or 'records' in pkt or frame_depth.get():
        return -1
    # NOTE: The 8 octets ahead of the records count against the IP payload too.
    if 8 + 8 * count > IP_MAX_LENGTH:
        raise ProtocolError(f'IGMPv3: {count} group records cannot fit in one IP payload')
    return count


def group_record_source_length(pkt: 'dict[str, Any]') -> 'int':
    """Length of :attr:`GroupRecord.sources`.

    Args:
        pkt: Packet data.

    Returns:
        4 octets for each of the Number of Sources (:rfc:`3376#section-4.2.7`).
        Inside a frame whose lengths end the message within the data, those of
        the whole addresses among the octets the message has left past the
        record's Multicast Address: a count past the message is no cut, and
        :meth:`IGMPv3._check_group_records
        <pcapkit.protocols.internet.igmpv3.protocol.IGMPv3._check_group_records>`
        reports it (:issue:`3458`), as for an MLDv2 record's (:issue:`3433`). A
        Report the capture cut, or one on its own, where the end of the data is
        a cut (:issue:`2880`), reads them, as cut.

    .. versionadded:: 1.10.0

    """
    length = cast('int', pkt['num_sources']) * 4
    # NOTE: On the packing path ``sources`` is already in ``pkt``, and packs as given.
    if 'sources' not in pkt and _message_held(pkt):
        return min(length, max(cast('int', pkt['__length__']), 0) // 4 * 4)
    return length


def group_record_aux_data_length(pkt: 'dict[str, Any]') -> 'int':
    """Length of :attr:`GroupRecord.aux_data`.

    Args:
        pkt: Packet data.

    Returns:
        4 octets for each 32-bit word of the Aux Data Len
        (:rfc:`3376#section-4.2.6`). Inside a frame whose lengths end the
        message within the data, those of them the message holds: none past a
        record whose sources run past it, see :func:`group_record_source_length`,
        the octets of a source it ends inside being :attr:`Report.payload`
        (:issue:`3458`). On packing, the ``aux_data`` given, up to the Aux Data
        Len's: a fresh construction has none, or under
        :data:`~pcapkit.utilities.config.MIMIC` ``'wireshark'`` has filled it
        out with zeros to them, see :meth:`IGMPv3._make_group_record
        <pcapkit.protocols.internet.igmpv3.protocol.IGMPv3._make_group_record>`
        (:issue:`3487`), and a rebuild writes the octets read.

        Under :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'``, none, as
        Scapy 2.8.0's ``IGMPv3_MR_Group`` has no Auxiliary Data: the octets the
        Aux Data Len counts are the next record's, or past the last one
        :attr:`Report.payload`. On packing, the whole ``aux_data`` given, as
        Scapy builds a record's payload past its sources (:issue:`3459`).

    .. versionadded:: 1.10.0

    """
    length = cast('int', pkt['aux_data_len']) * 4
    scapy = config.MIMIC == 'scapy'
    # NOTE: On the packing path ``aux_data`` is already in ``pkt``; Auxiliary Data a message
    # ended inside rebuilds as read (#3458).
    if 'aux_data' in pkt:
        return len(pkt['aux_data']) if scapy else min(length, len(pkt['aux_data']))
    if scapy:
        return 0
    if not _message_held(pkt):
        return length
    if len(pkt['sources']) < cast('int', pkt['num_sources']):
        return 0
    return min(length, max(cast('int', pkt['__length__']), 0))


def _message_held(pkt: 'dict[str, Any]') -> 'bool':
    """Whether the data holds the whole IGMPv3 Report a group record is read in.

    Args:
        pkt: Packet data of the group record.

    Returns:
        Whether it is read inside a frame, whose lengths say where the message
        ends, and the Report recorded no cut where the data ends inside the
        message (:issue:`3458`).

    """
    return frame_depth.get() > 0 and cut_at(pkt.get('__packet__', {})) is None


@schema_final
class QueryExtension(Schema):
    """Header schema for the IGMPv3 Query's source-list extension.

    Follows the 8-octet header every IGMP Query shares with IGMPv1/v2
    (:rfc:`3376#section-4.1`).

    """

    #: Resv/S Flag/QRV.
    flags: 'QueryFlags' = BitField(length=1, namespace={
        'resv': (0, 4),
        's_flag': (4, 1),
        'qrv': (5, 3),
    })
    #: Querier's Query Interval Code, as received on the wire; decoded into
    #: seconds by :meth:`IGMPv3.read <pcapkit.protocols.internet.igmpv3.protocol.IGMPv3.read>`
    #: per :rfc:`3376#section-4.1.7`.
    qqic: 'int' = UInt8Field()
    #: Number of source addresses.
    num_sources: 'int' = UInt16Field()
    #: Source addresses (:rfc:`3376#section-4.1.9`).
    sources: 'list[IPv4Address]' = ListField(
        length=lambda pkt: pkt['num_sources'] * 4,
        item_type=IPv4AddressField(),
    )
    #: Additional data (:rfc:`3376#section-4.1.10`) -- octets past the source
    #: list that a received Query may carry and that must be kept (to verify
    #: the checksum) but not otherwise acted on. Empty for a
    #: standards-conformant Query, which a fresh construction with
    #: :meth:`IGMPv3.make <pcapkit.protocols.internet.igmpv3.protocol.IGMPv3.make>`
    #: holds to (:issue:`3452`).
    payload: 'bytes' = PayloadField()

    if TYPE_CHECKING:
        def __init__(self, flags: 'QueryFlags', qqic: 'int', num_sources: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     sources: 'list[IPv4Address | str | bytes | int]',
                     payload: 'bytes | ProtocolBase | Schema') -> 'None': ...


@schema_final
class Query(Schema):
    """Header schema for an IGMPv3 Membership Query (:rfc:`3376#section-4.1`).

    The first 8 octets are the same shape IGMPv1/v2 share
    (:class:`~pcapkit.protocols.internet.igmp.schema.IGMP`); the extension is
    present only on a Query of 12 or more octets overall -- see
    :func:`query_extension_present`. An 8-octet Query, which this schema
    unpacks too (with :attr:`ext` :data:`None`), is not actually IGMPv3;
    :meth:`IGMPv3.read <pcapkit.protocols.internet.igmpv3.protocol.IGMPv3.read>` is what
    refuses it.

    """

    #: Max response code; the raw octet
    #: :meth:`IGMPv3.read <pcapkit.protocols.internet.igmpv3.protocol.IGMPv3.read>` decodes per
    #: :rfc:`3376#section-4.1.1`.
    max_resp_code: 'int' = UInt8Field()
    #: Checksum. The 16-bit one's complement of the one's complement sum of
    #: the message, with the checksum field itself taken as zero and no
    #: pseudo-header involved -- the whole IP payload (:rfc:`3376#section-4.1.2`).
    checksum: 'bytes' = BytesField(length=2)
    #: Group address.
    group: 'IPv4Address' = IPv4AddressField()
    #: Source-list extension (:rfc:`3376#section-4.1`), present only on a
    #: Query at least 12 octets long overall; :data:`None` otherwise -- see
    #: :func:`query_extension_present`.
    ext: 'Optional[QueryExtension]' = ConditionalField(
        SwitchField(selector=_query_extension_selector),
        query_extension_present,
    )
    #: Payload, empty for a well-formed IGMPv3 Query. Only ever actually
    #: holds anything when :attr:`ext` is :data:`None`: when it is not,
    #: :attr:`ext` was handed the whole remaining length, so this field's own
    #: share of it is always empty, and :meth:`get_payload` reads
    #: :attr:`QueryExtension.payload <QueryExtension>` instead -- see there.
    payload: 'bytes' = PayloadField()

    def get_payload(self, name: 'Optional[str]' = None) -> 'bytes':
        """Get payload of :class:`Query`.

        Args:
            name: Unused; kept for signature compatibility with
                :meth:`Schema.get_payload <pcapkit.protocols.schema.Schema.get_payload>`.

        Returns:
            :attr:`ext`'s own payload when :attr:`ext` is not :data:`None`
            (see :attr:`payload`'s docstring for why); :attr:`payload`
            itself otherwise.

        """
        if self.ext is not None:
            return self.ext.get_payload()  # pylint: disable=no-member
        return super().get_payload('payload')

    if TYPE_CHECKING:
        def __init__(self, max_resp_code: 'int', checksum: 'bytes',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     group: 'IPv4Address | str | bytes | int', ext: 'Optional[QueryExtension]',
                     payload: 'bytes | ProtocolBase | Schema') -> 'None': ...


@schema_final
class GroupRecord(Schema):
    """Header schema for an IGMPv3 group record (:rfc:`3376#section-4.2.4`)."""

    #: Record type.
    record_type: 'Enum_RecordType' = EnumField(length=1, namespace=Enum_RecordType)
    #: Auxiliary data length, in 32-bit words.
    aux_data_len: 'int' = UInt8Field(default=0)
    #: Number of source addresses.
    num_sources: 'int' = UInt16Field()
    #: Multicast address.
    multicast_address: 'IPv4Address' = IPv4AddressField()
    #: Source addresses (:rfc:`3376#section-4.2.9`).
    sources: 'list[IPv4Address]' = ListField(
        length=group_record_source_length,
        item_type=IPv4AddressField(),
    )
    #: Auxiliary data (:rfc:`3376#section-4.2.10`).
    aux_data: 'bytes' = BytesField(
        length=group_record_aux_data_length,
        default=b'',
    )

    if TYPE_CHECKING:
        def __init__(self, record_type: 'Enum_RecordType | int', aux_data_len: 'int',
                     num_sources: 'int', multicast_address: 'IPv4Address | str | bytes | int',
                     sources: 'list[IPv4Address | str | bytes | int]',
                     aux_data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


class GroupRecordField(ListField[Schema]):
    """The group records of an IGMPv3 Membership Report (:rfc:`3376#section-4.2`).

    The list is read with the whole remaining length, and ends at the records
    :attr:`Report.num_group_records` counts, see :meth:`_reads_on`; the octets
    past them are the Report's Additional Data (:rfc:`3376#section-4.2.11`),
    which :meth:`Report.post_process` gives to :attr:`Report.payload`.

    .. versionadded:: 1.10.0

    """

    def _reads_on(self, items: 'list[Schema]', left: 'int',
                  packet: 'dict[str, Any]') -> 'bool':
        """Whether the list reads a record past those it has read.

        Args:
            items: Records read so far.
            left: Octets of the list left to read, to the message's end.
            packet: Packet data of the Report.

        Returns:
            Whether :attr:`Report.num_group_records`, where ``packet`` holds
            it, counts another record and, inside a frame, whose lengths say
            where the message ends, the message holds that record's 8 octets
            ahead of its sources (:rfc:`3376#section-4.2`), so that no record
            is read from the octets past those counted, or from too few left
            for one (:issue:`3452`). On its own the end of the data is a cut
            (:issue:`2880`), so a record it ends inside is read as cut.

        """
        count = cast('Optional[int]', packet.get('num_group_records'))
        # NOTE: Record Type, Aux Data Len, Number of Sources and Multicast Address take 8 octets.
        held = left >= 8 or not frame_depth.get()
        return (count is None or len(items) < count) and held


@schema_final
class Report(Schema):
    """Header schema for an IGMPv3 Membership Report's body (:rfc:`3376#section-4.2`).

    Note:
        :attr:`records` is read with the whole remaining length, since the
        declared count cannot size it in octets (cf.
        :class:`~pcapkit.protocols.internet.hip.schema.LocatorSetParameter`),
        and ends at the :attr:`num_group_records` counted, see
        :class:`GroupRecordField`; :meth:`post_process` gives the rest to
        :attr:`payload`, which is :rfc:`3376#section-4.2.11`'s "Additional
        Data". Where the data ends before the records counted, see
        :func:`report_record_count`.

    .. versionchanged:: 1.10.0

       :attr:`records` ends at the records :attr:`num_group_records` counts,
       where it read records from the octets past them, and from too few left
       for one inside a frame (:issue:`3452`).

    """

    #: Reserved.
    reserved_1: 'int' = UInt8Field(default=0)
    #: Checksum.
    checksum: 'bytes' = BytesField(length=2)
    #: Reserved.
    reserved_2: 'bytes' = BytesField(length=2, default=b'\x00\x00')
    #: Number of group records, as received on the wire.
    num_group_records: 'int' = UInt16Field()
    #: Group records, at most :attr:`num_group_records`; see
    #: :class:`GroupRecordField`.
    records: 'list[GroupRecord]' = GroupRecordField(
        length=lambda pkt: pkt['__length__'],
        item_type=SchemaField(schema=GroupRecord),
        count=report_record_count,
    )
    #: Additional data (:rfc:`3376#section-4.2.11`), the octets past the
    #: records; empty for a conformant sender.
    payload: 'bytes' = PayloadField()

    def post_process(self, packet: 'dict[str, Any]') -> 'Schema':  # pylint: disable=unused-argument
        """Reclaim the octets past :attr:`records` as :attr:`payload`.

        Args:
            packet: Unpacked data.

        Returns:
            Revised schema.

        On unpacking, :attr:`records` leaves the octets past the records it
        reads, which are :attr:`payload` (:issue:`3452`). A capture that ends
        past the records kept ends inside :attr:`payload`, so the short read
        :meth:`unpack` recorded on :attr:`records` is moved there, with its cause
        (:issue:`2687`, :issue:`3890`).

        Under :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'``, where the
        data holds the whole message and it ends inside a source of the last
        record, that record is reclaimed as :attr:`payload` too, as Scapy
        2.8.0's ``IGMPv3_MR`` reads it as a ``Raw`` among its records
        (:issue:`3458`).

        """
        # NOTE: Unpacking, as ``pack`` seeds ``__length__`` at -1.
        if packet.get('__length__', -1) < 0:
            return self
        raw = self.__buffer__['records']
        records = self.records
        # NOTE: Octets left past a last record short of its sources mean the data holds the message,
        # as a record the data ends inside reads to the end of the data (see ``_message_held``, #3890).
        if (config.MIMIC == 'scapy' and records and frame_depth.get()
                and len(records[-1].sources) < records[-1].num_sources
                and sum(len(octets) for record in records for octets in record.__buffer__.values()) < len(raw)):
            self.records = records[:-1]
        consumed = sum(len(octets) for record in self.records for octets in record.__buffer__.values())
        if consumed < len(raw):
            # NOTE: ``get_payload`` reads ``__buffer__``, and ``prepare()`` clears
            # ``__updated__`` after this runs, so the buffer must be set here too.
            self.payload = raw[consumed:]
            self.__buffer__['records'] = raw[:consumed]
            self.__buffer__['payload'] = raw[consumed:]

            record = cut_at(self)
            if record is not None and record.field == 'records' and record.count > consumed:
                record_cut(self, 'payload', record.count - consumed, cause=record.cause, replace=True)
        return self

    if TYPE_CHECKING:
        def __init__(self, reserved_1: 'int', checksum: 'bytes', reserved_2: 'bytes',
                     num_group_records: 'int', records: 'list[GroupRecord]',
                     payload: 'bytes | ProtocolBase | Schema') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@schema_final
class IGMPv3(Schema):
    """Header schema for an IGMPv3 packet.

    :attr:`type` is common to both shapes IGMPv3 defines; everything past it
    is switched, by :func:`igmpv3_body_selector`, between :class:`Query` and
    :class:`Report` (:issue:`2439`, :issue:`2448`).

    Note:
        No :class:`~pcapkit.corekit.fields.misc.PayloadField` here: IGMP has no
        header field bounding the message, so :attr:`body` gets the whole
        length and keeps its trailing octets itself -- in
        :attr:`Query.payload` (or :attr:`QueryExtension.payload` when
        :attr:`Query.ext` is present), or :attr:`Report.payload`.
        :meth:`get_payload` delegates there.

    """

    #: Message type.
    type: 'Enum_Type' = EnumField(length=1, namespace=Enum_Type)
    #: Message body, switched on :attr:`type`.
    body: 'Query | Report' = SwitchField(selector=igmpv3_body_selector)

    def get_payload(self, name: 'Optional[str]' = None) -> 'bytes':  # pylint: disable=unused-argument
        """Get payload of :class:`IGMPv3`.

        Args:
            name: Unused; kept for signature compatibility with
                :meth:`Schema.get_payload <pcapkit.protocols.schema.Schema.get_payload>`.

        Returns:
            Trailing octets of :attr:`body` -- see the class :class:`Note <IGMPv3>`
            above for exactly where each shape keeps them.

        """
        if isinstance(self.body, Schema):
            return self.body.get_payload()
        return b''

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type | int', body: 'Query | Report | bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin
