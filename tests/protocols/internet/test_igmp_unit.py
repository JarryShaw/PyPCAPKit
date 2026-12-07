# -*- coding: utf-8 -*-
"""IGMPv1, IGMPv2 and IGMPv3 messages parse and rebuild byte for byte.

GitHub issue #2439 implemented IGMPv1 (:rfc:`1112#appendix-I`) and IGMPv2
(:rfc:`2236#section-2`), which share one 8-octet message shape, as the
concrete :class:`~pcapkit.protocols.internet.igmpv1.protocol.IGMPv1` and
:class:`~pcapkit.protocols.internet.igmpv2.protocol.IGMPv2` siblings of the abstract
:class:`~pcapkit.protocols.internet.igmp.protocol.IGMP` base. GitHub issue #2448
extends the same three-sibling pattern with a third, :class:`IGMPv3
<pcapkit.protocols.internet.igmpv3.protocol.IGMPv3>` (:rfc:`3376`): the Membership
Query's source-list extension and the Version 3 Membership Report's
group-record list, both materially different shapes of their own.

Each case parses its octets with the concrete class for the version it
names; constructing the abstract base gives that class (#2574). A type none
of the three versions define falls back to
:class:`~pcapkit.protocols.misc.raw.protocol.Raw`, as does a Membership Query of 9 to
11 octets, which is neither IGMPv1/v2 (8) nor IGMPv3 (12 or more)
(:rfc:`3376#section-7.1`).

Every case builds its own octets in memory and reads no capture. Classes are
imported inside each test, after :func:`~tests._support.reimport_once_per_class`,
not at module load, so that they belong to the :mod:`pcapkit` import that is
live when the test runs.

"""

from __future__ import annotations

import io
import ipaddress
import unittest
import warnings
from unittest import mock

from tests._support import reimport_once_per_class

#: Test tier (#1958): hand-picked round-trip cases, not a sweep.
__tier__ = 'ALL'


def internet_checksum(data: 'bytes') -> 'bytes':
    """Compute the IP-style ones'-complement checksum (:rfc:`1071#section-4.1`).

    Fixture builder, independent of the sum pcapkit computes and verifies the
    IGMP checksum with (#2618).

    Args:
        data: Message octets, with the checksum field zeroed.

    Returns:
        The 2-octet checksum.

    """
    if len(data) % 2:
        data += b'\x00'
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return (~total & 0xffff).to_bytes(2, 'big')


def igmp_packet(type_: 'int', max_resp_time: 'int', group: 'str') -> 'bytes':
    """Build a correctly-checksummed 8-octet IGMPv1/v2 message."""
    group_bytes = ipaddress.ip_address(group).packed
    zeroed = bytes([type_, max_resp_time, 0, 0]) + group_bytes
    checksum = internet_checksum(zeroed)
    return bytes([type_, max_resp_time]) + checksum + group_bytes


def igmp_query(max_resp_time: 'int', tail: 'bytes') -> 'bytes':
    """Build a correctly-checksummed Membership Query (type ``0x11``) of
    General Query shape, followed by ``tail``, with the checksum covering
    the whole message as :rfc:`3376#section-4.1.2` specifies."""
    zeroed = bytes([0x11, max_resp_time, 0, 0]) + bytes(4) + tail
    checksum = internet_checksum(zeroed)
    return zeroed[:2] + checksum + zeroed[4:]


def igmpv3_query(max_resp_code: 'int', group: 'str', *, s_flag: 'int' = 0, qrv: 'int' = 0,
                 qqic: 'int' = 0, sources: 'tuple[str, ...]' = ()) -> 'bytes':
    """Build a correctly-checksummed IGMPv3 Query (:rfc:`3376#section-4.1`)."""
    group_bytes = ipaddress.ip_address(group).packed
    flags_byte = ((s_flag & 0x01) << 3) | (qrv & 0x07)
    src_bytes = b''.join(ipaddress.ip_address(src).packed for src in sources)
    ext = bytes([flags_byte, qqic]) + len(sources).to_bytes(2, 'big') + src_bytes
    zeroed = bytes([0x11, max_resp_code, 0, 0]) + group_bytes + ext
    checksum = internet_checksum(zeroed)
    return bytes([0x11, max_resp_code]) + checksum + group_bytes + ext


def igmpv3_group_record(record_type: 'int', multicast_address: 'str',
                        sources: 'tuple[str, ...]' = (), aux_data: 'bytes' = b'') -> 'bytes':
    """Build one IGMPv3 group record (:rfc:`3376#section-4.2.4`)."""
    mcast_bytes = ipaddress.ip_address(multicast_address).packed
    src_bytes = b''.join(ipaddress.ip_address(src).packed for src in sources)
    return (bytes([record_type, len(aux_data) // 4]) + len(sources).to_bytes(2, 'big')
            + mcast_bytes + src_bytes + aux_data)


def igmpv3_report(records: 'tuple[bytes, ...]') -> 'bytes':
    """Build a correctly-checksummed IGMPv3 Membership Report (:rfc:`3376#section-4.2`)."""
    body = b''.join(records)
    zeroed = bytes([0x22, 0, 0, 0, 0, 0]) + len(records).to_bytes(2, 'big') + body
    checksum = internet_checksum(zeroed)
    return bytes([0x22, 0]) + checksum + b'\x00\x00' + len(records).to_bytes(2, 'big') + body


def igmp_class(version: 'str'):
    """Return the concrete class for ``version``: ``'IGMPv1'``, ``'IGMPv2'`` or ``'IGMPv3'``."""
    from pcapkit.protocols.internet.igmpv1 import protocol as igmpv1  # pylint: disable=import-outside-toplevel
    from pcapkit.protocols.internet.igmpv2 import protocol as igmpv2  # pylint: disable=import-outside-toplevel
    from pcapkit.protocols.internet.igmpv3 import protocol as igmpv3  # pylint: disable=import-outside-toplevel
    return {'IGMPv1': igmpv1.IGMPv1, 'IGMPv2': igmpv2.IGMPv2, 'IGMPv3': igmpv3.IGMPv3}[version]


def expected_alias(version: 'str') -> 'str':
    """The alias a parsed layer reports for ``version``.

    :rfc:`1112` names the protocol ``IGMP``, without a version, so IGMPv1's
    alias is the bare family name; :rfc:`2236` names IGMPv2 with its own
    version, so IGMPv2's alias carries it.
    """
    return 'IGMP' if version == 'IGMPv1' else version


#: One fixture per message type IGMPv1 and IGMPv2 define, each a correctly
#: checksummed 8-octet message, with the version it is read as. Type octets
#: per :rfc:`1112#appendix-I` (``0x11``/``0x12``, v1) and :rfc:`2236#section-2.1`
#: (``0x11``/``0x16``/``0x17``, v2's own report and leave, plus v1's report
#: kept for backwards compatibility), cross-checked against the IANA *IGMP
#: Type Numbers* registry (``0x11``, ``0x12``, ``0x16``, ``0x17``).
IGMP_PACKETS = {
    # IGMPv1 Membership Query (General Query only -- v1 has no group-specific
    # query): max_resp_time is reserved at zero (:rfc:`1112#appendix-I`).
    'v1-query': (igmp_packet(0x11, 0, '0.0.0.0'), 'IGMPv1'),
    # IGMPv1 Membership Report.
    'v1-report': (igmp_packet(0x12, 0, '224.0.0.1'), 'IGMPv1'),
    # IGMPv2 General Query: max_resp_time nonzero, in tenths of a second
    # (:rfc:`2236#section-2.2`).
    'v2-query-general': (igmp_packet(0x11, 100, '0.0.0.0'), 'IGMPv2'),
    # IGMPv2 Group-Specific Query.
    'v2-query-group': (igmp_packet(0x11, 100, '239.1.2.3'), 'IGMPv2'),
    # IGMPv2 Version 2 Membership Report.
    'v2-report': (igmp_packet(0x16, 0, '239.1.2.3'), 'IGMPv2'),
    # IGMPv2 Leave Group.
    'v2-leave': (igmp_packet(0x17, 0, '239.1.2.3'), 'IGMPv2'),
}

#: An IGMPv3 General Query (:rfc:`3376#section-4.1`): the 8 octets an IGMPv2
#: Query also carries, then Resv/S/QRV (``0x02``), QQIC (``125``) and a zero
#: Number of Sources -- 12 octets in all. The type octet and the first 8
#: octets alone cannot tell it from an IGMPv2 General Query; only the length
#: does (:rfc:`3376#section-7.1`), so it must not be labelled IGMPv2.
IGMPV3_QUERY = igmpv3_query(100, '0.0.0.0', s_flag=0, qrv=2, qqic=125)

#: An IGMPv3 Membership Report (:rfc:`3376#section-4.2`, type ``0x22``) with
#: zero group records, checksum and reserved fields zeroed.
IGMPV3_REPORT = igmpv3_report(())

#: One fixture per message type all three IGMP versions define.
IGMPV3_PACKETS = {
    'v3-query': (IGMPV3_QUERY, 'IGMPv3'),
    'v3-report': (IGMPV3_REPORT, 'IGMPv3'),
}

#: A Membership Query of neither 8 nor 12-or-more octets, which
#: :rfc:`3376#section-7.1` says must be silently ignored: neither an
#: IGMPv1/v2 nor an IGMPv3 message.
IGMP_QUERY_10_OCTETS = igmp_query(100, b'\x00\x00')


class IGMPRoundTripTests(unittest.TestCase):
    """Pin IGMP parsing and rebuild for every message type all three versions define."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_from_data_rebuilds_byte_for_byte(self) -> None:
        for name, (packet, version) in {**IGMP_PACKETS, **IGMPV3_PACKETS}.items():
            with self.subTest(packet=name):
                cls = igmp_class(version)
                parsed = cls(io.BytesIO(packet), len(packet))
                self.assertEqual(cls.from_data(parsed.info).data, packet)

    def test_checksum_is_parsed_correctly(self) -> None:
        """The fixture's checksum is the RFC-correct ones'-complement checksum
        of the message, computed independently by :func:`internet_checksum`,
        and the parser reports exactly that value.
        """
        for name, (packet, version) in IGMP_PACKETS.items():
            with self.subTest(packet=name):
                header, checksum, rest = packet[:2], packet[2:4], packet[4:]
                expected = internet_checksum(header + b'\x00\x00' + rest)
                self.assertEqual(checksum, expected)

                cls = igmp_class(version)
                parsed = cls(io.BytesIO(packet), len(packet))
                self.assertEqual(parsed.info.checksum, expected)

    def test_type_and_group_are_parsed(self) -> None:
        from pcapkit.const.igmp.type import Type
        from pcapkit.protocols.internet.igmpv2.protocol import IGMPv2

        parsed = IGMPv2(io.BytesIO(IGMP_PACKETS['v2-report'][0]), 8)
        self.assertEqual(parsed.info.type, Type.IGMPv2_Membership_Report)
        self.assertEqual(parsed.info.max_resp_time, 0)
        self.assertEqual(str(parsed.info.group), '239.1.2.3')

        query = IGMPv2(io.BytesIO(IGMP_PACKETS['v2-query-general'][0]), 8)
        self.assertEqual(query.info.type, Type.IGMP_Membership_Query)
        self.assertEqual(query.info.max_resp_time, 100)
        self.assertEqual(str(query.info.group), '0.0.0.0')

    def test_trailing_octets_are_kept_as_raw_and_rebuilt(self) -> None:
        """Octets past the 8-octet header have no next-protocol field to
        dispatch on, so they are kept as
        :class:`~pcapkit.protocols.misc.raw.protocol.Raw`, as :meth:`ESP.read
        <pcapkit.protocols.internet.esp.protocol.ESP.read>` keeps its own trailer.
        """
        from pcapkit.protocols.internet.igmpv2.protocol import IGMPv2
        from pcapkit.protocols.misc.raw.protocol import Raw

        packet = IGMP_PACKETS['v2-report'][0] + b'XY'
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            parsed = IGMPv2(io.BytesIO(packet), len(packet))

        self.assertIsInstance(parsed.payload, Raw)
        self.assertEqual(parsed.payload.info.packet, b'XY')
        self.assertEqual(IGMPv2.from_data(parsed.info).data, packet)

    def test_no_trailing_octets_have_no_payload(self) -> None:
        from pcapkit.protocols.internet.igmpv1.protocol import IGMPv1
        from pcapkit.protocols.misc.no_payload.protocol import NoPayload

        parsed = IGMPv1(io.BytesIO(IGMP_PACKETS['v1-query'][0]), 8)
        self.assertIsInstance(parsed.payload, NoPayload)

    def test_non_v1_v2_type_raises_protocol_error(self) -> None:
        """Reading a type outside the IGMPv1/v2 values, such as an IGMPv3
        Membership Report (``0x22``), must be refused by the v1/v2 classes
        rather than decoded through the 8-octet layout, which would misread
        the "reserved" and "number of group records" octets as a group
        address (#2439).
        """
        from pcapkit.protocols.internet.igmpv1.protocol import IGMPv1
        from pcapkit.protocols.internet.igmpv2.protocol import IGMPv2
        from pcapkit.utilities.exceptions import ProtocolError

        for cls in (IGMPv1, IGMPv2):
            with self.subTest(cls=cls.__module__), self.assertRaises(ProtocolError):
                cls(io.BytesIO(IGMPV3_REPORT), len(IGMPV3_REPORT))

    def test_non_v1_v2_type_dispatches_to_igmpv3(self) -> None:
        """Dispatched as an IPv4 payload, an IGMPv3 Membership Report must
        reach :class:`~pcapkit.protocols.internet.igmpv3.protocol.IGMPv3`, not be
        mis-decoded by IGMPv1/v2's 8-octet layout with ``group=0.0.0.1``
        (#2439, #2448).
        """
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        made = IPv4.from_fields(protocol=2, src='10.0.0.1', dst='224.0.0.1', payload=IGMPV3_REPORT)
        packet = made.data
        parsed = IPv4(io.BytesIO(packet), len(packet))

        self.assertIsInstance(parsed.payload, IGMPv3)
        self.assertEqual(parsed.payload.info.num_group_records, 0)

    def test_non_8_octet_query_raises_protocol_error_on_v1_v2(self) -> None:
        """A Membership Query is IGMPv1/v2 only at exactly 8 octets
        (:rfc:`3376#section-7.1`): a 12-octet IGMPv3 General Query and a
        10-octet Query must be refused, not labelled ``IGMPv2`` on the
        strength of a nonzero Max Resp Code (#2439).
        """
        from pcapkit.protocols.internet.igmpv1.protocol import IGMPv1
        from pcapkit.protocols.internet.igmpv2.protocol import IGMPv2
        from pcapkit.utilities.exceptions import ProtocolError

        for cls in (IGMPv1, IGMPv2):
            for name, packet in (('v3-query', IGMPV3_QUERY), ('10-octet-query', IGMP_QUERY_10_OCTETS)):
                with self.subTest(cls=cls.__module__, packet=name), self.assertRaises(ProtocolError):
                    cls(io.BytesIO(packet), len(packet))

    def test_12_octet_query_dispatches_to_igmpv3(self) -> None:
        """Dispatched as an IPv4 payload, a 12-octet Query reaches
        :class:`~pcapkit.protocols.internet.igmpv3.protocol.IGMPv3`, not ``IPv4:IGMPv2:Raw``.
        """
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        packet = IPv4.from_fields(protocol=2, src='10.0.0.1', dst='224.0.0.1', payload=IGMPV3_QUERY).data
        parsed = IPv4(io.BytesIO(packet), len(packet))

        self.assertIsInstance(parsed.payload, IGMPv3)
        self.assertEqual(parsed.payload.info.qrv, 2)

    def test_10_octet_query_falls_back_to_raw_on_dispatch(self) -> None:
        """Dispatched as an IPv4 payload, a 10-octet Query -- neither
        IGMPv1/v2 (8) nor IGMPv3 (12 or more) -- falls back to
        :class:`~pcapkit.protocols.misc.raw.protocol.Raw` in full, not as IGMPv2 with
        a Raw tail and not as IGMPv3.
        """
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.misc.raw.protocol import Raw

        packet = IPv4.from_fields(protocol=2, src='10.0.0.1', dst='224.0.0.1',
                                  payload=IGMP_QUERY_10_OCTETS).data
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            parsed = IPv4(io.BytesIO(packet), len(packet))

        self.assertIsInstance(parsed.payload, Raw)
        self.assertEqual(parsed.payload.info.packet, IGMP_QUERY_10_OCTETS)
        self.assertNotIn('IGMPv2', str(parsed.protochain))
        self.assertNotIn('IGMPv3', str(parsed.protochain))


class IGMPReadTests(unittest.TestCase):
    """Pin the version identification of :meth:`read` and its refusal paths,
    including the one ambiguous message length (#2439, #2448).
    """

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_alias_names_the_version_read(self) -> None:
        """``alias`` follows the concrete class, and each concrete class is an
        instance of the :class:`~pcapkit.protocols.internet.igmp.protocol.IGMP` base.
        """
        from pcapkit.protocols.internet.igmp.protocol import IGMP as IGMPBase

        for name, (packet, version) in {**IGMP_PACKETS, **IGMPV3_PACKETS}.items():
            with self.subTest(packet=name):
                parsed = igmp_class(version)(io.BytesIO(packet), len(packet))
                self.assertIsInstance(parsed, IGMPBase)
                self.assertEqual(parsed.alias, expected_alias(version))

    def test_refusals_name_the_version_refused(self) -> None:
        from pcapkit.protocols.internet.igmpv1.protocol import IGMPv1
        from pcapkit.protocols.internet.igmpv2.protocol import IGMPv2
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3
        from pcapkit.utilities.exceptions import ProtocolError

        v1_report, v2_report = IGMP_PACKETS['v1-report'][0], IGMP_PACKETS['v2-report'][0]
        v2_query = IGMP_PACKETS['v2-query-general'][0]
        with self.assertRaisesRegex(ProtocolError, r'^IGMP: .+ is not an IGMPv1 message \(8 octets\)'):
            IGMPv1(io.BytesIO(v2_report), len(v2_report))
        with self.assertRaisesRegex(ProtocolError, r'^IGMPv2: .+ is not an IGMPv2 message \(8 octets\)'):
            IGMPv2(io.BytesIO(v1_report), len(v1_report))
        # An 8-octet Query (the one shape IGMPv1/v2/v3 all share the type
        # value for) reaches the same ``read()``-level refusal; a Report or
        # Leave type is not even Query-shaped, so IGMPv3's schema selector
        # refuses it before ``read()`` -- see
        # ``test_igmpv3_rejects_an_8_octet_v1_or_v2_message``.
        with self.assertRaisesRegex(ProtocolError, r'^IGMPv3: .+ is not an IGMPv3 message \(8 octets\)'):
            IGMPv3(io.BytesIO(v2_query), len(v2_query))

    def test_membership_query_max_resp_time_zero_is_v1(self) -> None:
        from pcapkit.protocols.internet.igmpv1.protocol import IGMPv1

        packet = igmp_packet(0x11, 0, '0.0.0.0')
        parsed = IGMPv1(io.BytesIO(packet), len(packet))
        self.assertEqual(parsed.alias, 'IGMP')

    def test_membership_query_max_resp_time_nonzero_is_v2(self) -> None:
        from pcapkit.protocols.internet.igmpv2.protocol import IGMPv2

        packet = igmp_packet(0x11, 1, '0.0.0.0')
        parsed = IGMPv2(io.BytesIO(packet), len(packet))
        self.assertEqual(parsed.alias, 'IGMPv2')

    def test_classify_rejects_a_non_igmp_type(self) -> None:
        from pcapkit.const.igmp.type import Type
        from pcapkit.protocols.internet.igmp.protocol import IGMP

        self.assertEqual(IGMP._classify(Type.DVMRP, 0, 8), 0)

    def test_classify_reads_a_query_s_version_from_its_length(self) -> None:
        """An 8-octet Membership Query is IGMPv1/v2; one of 12 or more octets
        is IGMPv3; one of 9 to 11 is neither (:rfc:`3376#section-7.1`). A
        Report or Leave keeps its version whatever trails it
        (:rfc:`2236#section-2.5`), and the IGMPv3 Report is always IGMPv3.
        """
        from pcapkit.const.igmp.type import Type
        from pcapkit.protocols.internet.igmp.protocol import IGMP

        query = Type.IGMP_Membership_Query
        self.assertEqual(IGMP._classify(query, 0, 8), 1)
        self.assertEqual(IGMP._classify(query, 100, 8), 2)
        for length in (9, 10, 11):
            for max_resp_time in (0, 100):
                with self.subTest(length=length, max_resp_time=max_resp_time):
                    self.assertEqual(IGMP._classify(query, max_resp_time, length), 0)
        for length in (12, 16):
            for max_resp_time in (0, 100):
                with self.subTest(length=length, max_resp_time=max_resp_time):
                    self.assertEqual(IGMP._classify(query, max_resp_time, length), 3)
        self.assertEqual(IGMP._classify(Type.IGMPv1_Membership_Report, 0, 10), 1)
        self.assertEqual(IGMP._classify(Type.IGMPv2_Membership_Report, 0, 10), 2)
        self.assertEqual(IGMP._classify(Type.IGMPv2_Leave_Group, 0, 10), 2)
        self.assertEqual(IGMP._classify(Type.IGMPv3_Membership_Report, 0, 8), 3)
        self.assertEqual(IGMP._classify(Type.IGMPv3_Membership_Report, 0, 500), 3)


class IGMPVersionedClassTests(unittest.TestCase):
    """The concrete IGMPv1, IGMPv2 and IGMPv3 classes, and the abstract base
    they share."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_base_is_abstract(self) -> None:
        """The base stays abstract; constructing it gives the version class (#2574)."""
        from pcapkit.protocols.internet.igmp.protocol import IGMP
        from pcapkit.protocols.internet.igmpv2.protocol import IGMPv2

        self.assertIn('version', IGMP.__abstractmethods__)
        with self.assertRaises(TypeError):
            object.__new__(IGMP)
        packet = IGMP_PACKETS['v2-report'][0]
        self.assertIs(type(IGMP(io.BytesIO(packet), len(packet))), IGMPv2)

    def test_id_and_version(self) -> None:
        from pcapkit.protocols.internet.igmpv1.protocol import IGMPv1
        from pcapkit.protocols.internet.igmpv2.protocol import IGMPv2
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3

        self.assertEqual(IGMPv1.id(), ('IGMP',))
        self.assertEqual(IGMPv2.id(), ('IGMPv2',))
        self.assertEqual(IGMPv3.id(), ('IGMPv3',))
        self.assertEqual(object.__new__(IGMPv1).version, 1)
        self.assertEqual(object.__new__(IGMPv2).version, 2)
        self.assertEqual(object.__new__(IGMPv3).version, 3)

    def test_name_carries_the_version_its_rfc_names(self) -> None:
        """:rfc:`2236` and :rfc:`3376` name IGMPv2 and IGMPv3 with their versions,
        so their ``name`` carries it; :rfc:`1112` names IGMPv1 without one (#2558)."""
        expected = {
            'IGMPv1': 'Internet Group Management Protocol',
            'IGMPv2': 'Internet Group Management Protocol version 2',
            'IGMPv3': 'Internet Group Management Protocol version 3',
        }
        for name, (packet, version) in {**IGMP_PACKETS, **IGMPV3_PACKETS}.items():
            with self.subTest(packet=name):
                parsed = igmp_class(version)(io.BytesIO(packet), len(packet))
                self.assertEqual(parsed.name, expected[version])

    def test_base_id_covers_all_three_versions(self) -> None:
        """The base lists each version's canonical name, and only those: IGMPv1's
        is the family name itself, so no ``id()`` carries ``'IGMPv1'``."""
        from pcapkit.protocols.internet.igmp.protocol import IGMP

        self.assertEqual(IGMP.id(), ('IGMP', 'IGMPv2', 'IGMPv3'))
        members = (igmp_class('IGMPv1'), igmp_class('IGMPv2'), igmp_class('IGMPv3'))
        self.assertEqual(IGMP.id(), tuple(name for member in members for name in member.id()))
        for klass in (IGMP, *members):
            with self.subTest(klass=klass.__module__):
                self.assertNotIn('IGMPv1', klass.id())

    def test_each_version_narrows_the_base_id(self) -> None:
        v1, v2, v3 = igmp_class('IGMPv1'), igmp_class('IGMPv2'), igmp_class('IGMPv3')
        self.assertEqual(v1.id(), ('IGMP',))
        self.assertEqual(v2.id(), ('IGMPv2',))
        self.assertEqual(v3.id(), ('IGMPv3',))
        self.assertNotIn('IGMPv2', v1.id())
        self.assertNotIn('IGMPv3', v1.id())
        self.assertNotIn('IGMP', v2.id())
        self.assertNotIn('IGMPv3', v2.id())
        self.assertNotIn('IGMP', v3.id())
        self.assertNotIn('IGMPv2', v3.id())

    def test_each_class_takes_its_module_s_name(self) -> None:
        """A protocol, schema or data class is named after its module, whatever
        its ``id()``, so IGMPv1 is ``IGMPv1`` though its ``id()`` is
        ``('IGMP',)`` (#2529). The data model key follows the class name."""
        import importlib

        for module, name in (('internet.igmpv1.protocol', 'IGMPv1'), ('internet.igmpv2.protocol', 'IGMPv2'),
                             ('internet.igmpv3.protocol', 'IGMPv3'), ('internet.igmpv3.schema', 'IGMPv3'),
                             ('internet.igmpv3.data', 'IGMPv3')):
            mod = importlib.import_module(f'pcapkit.protocols.{module}')
            with self.subTest(module=mod.__name__):
                self.assertEqual(getattr(mod, name).__name__, name)
                self.assertEqual(mod.__all__[0], name)
                self.assertNotIn('IGMP', mod.__all__)
        self.assertEqual(igmp_class('IGMPv1').id(), ('IGMP',))
        for name, (packet, version) in {**IGMP_PACKETS, **IGMPV3_PACKETS}.items():
            with self.subTest(packet=name):
                parsed = igmp_class(version)(io.BytesIO(packet), len(packet))
                self.assertEqual(parsed.info_name, version.lower())

    def test_igmpv1_parses_its_own_messages_directly(self) -> None:
        from pcapkit.protocols.internet.igmpv1.protocol import IGMPv1

        for name in ('v1-query', 'v1-report'):
            packet, _version = IGMP_PACKETS[name]
            with self.subTest(packet=name):
                parsed = IGMPv1(io.BytesIO(packet), len(packet))
                self.assertEqual(parsed.alias, 'IGMP')

    def test_igmpv1_rejects_a_v2_only_message(self) -> None:
        from pcapkit.protocols.internet.igmpv1.protocol import IGMPv1
        from pcapkit.utilities.exceptions import ProtocolError

        packet, _version = IGMP_PACKETS['v2-report']
        with self.assertRaises(ProtocolError):
            IGMPv1(io.BytesIO(packet), len(packet))

    def test_igmpv1_rejects_a_query_with_nonzero_max_resp_time(self) -> None:
        from pcapkit.protocols.internet.igmpv1.protocol import IGMPv1
        from pcapkit.utilities.exceptions import ProtocolError

        packet, _version = IGMP_PACKETS['v2-query-general']
        with self.assertRaises(ProtocolError):
            IGMPv1(io.BytesIO(packet), len(packet))

    def test_igmpv2_parses_its_own_messages_directly(self) -> None:
        from pcapkit.protocols.internet.igmpv2.protocol import IGMPv2

        for name in ('v2-query-general', 'v2-query-group', 'v2-report', 'v2-leave'):
            packet, _version = IGMP_PACKETS[name]
            with self.subTest(packet=name):
                parsed = IGMPv2(io.BytesIO(packet), len(packet))
                self.assertEqual(parsed.alias, 'IGMPv2')

    def test_igmpv2_rejects_a_v1_only_message(self) -> None:
        from pcapkit.protocols.internet.igmpv2.protocol import IGMPv2
        from pcapkit.utilities.exceptions import ProtocolError

        packet, _version = IGMP_PACKETS['v1-report']
        with self.assertRaises(ProtocolError):
            IGMPv2(io.BytesIO(packet), len(packet))

    def test_igmpv2_rejects_a_query_with_zero_max_resp_time(self) -> None:
        from pcapkit.protocols.internet.igmpv2.protocol import IGMPv2
        from pcapkit.utilities.exceptions import ProtocolError

        packet, _version = IGMP_PACKETS['v1-query']
        with self.assertRaises(ProtocolError):
            IGMPv2(io.BytesIO(packet), len(packet))

    def test_igmpv2_rejects_a_non_8_octet_query(self) -> None:
        """A 12-octet IGMPv3 General Query or a 10-octet Query is refused by
        the IGMPv2 class, as a v1 message is (:rfc:`3376#section-7.1`).
        """
        from pcapkit.protocols.internet.igmpv2.protocol import IGMPv2
        from pcapkit.utilities.exceptions import ProtocolError

        for name, packet in (('v3-query', IGMPV3_QUERY), ('10-octet-query', IGMP_QUERY_10_OCTETS)):
            with self.subTest(packet=name), self.assertRaises(ProtocolError):
                IGMPv2(io.BytesIO(packet), len(packet))

    def test_igmpv1_rejects_a_non_8_octet_query(self) -> None:
        """Likewise for the IGMPv1 class, with a zero Max Resp Code so the
        length is the only thing refusing it (:rfc:`3376#section-7.1`).
        """
        from pcapkit.protocols.internet.igmpv1.protocol import IGMPv1
        from pcapkit.utilities.exceptions import ProtocolError

        for tail in (bytes(4), bytes(2)):
            packet = igmp_query(0, tail)
            with self.subTest(length=len(packet)), self.assertRaises(ProtocolError):
                IGMPv1(io.BytesIO(packet), len(packet))

    def test_igmpv3_parses_its_own_messages_directly(self) -> None:
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3

        for name, (packet, _version) in IGMPV3_PACKETS.items():
            with self.subTest(packet=name):
                parsed = IGMPv3(io.BytesIO(packet), len(packet))
                self.assertEqual(parsed.alias, 'IGMPv3')

    def test_igmpv3_rejects_an_8_octet_v1_or_v2_message(self) -> None:
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3
        from pcapkit.utilities.exceptions import ProtocolError

        for name in ('v1-query', 'v1-report', 'v2-query-general', 'v2-report', 'v2-leave'):
            packet, _version = IGMP_PACKETS[name]
            with self.subTest(packet=name), self.assertRaises(ProtocolError):
                IGMPv3(io.BytesIO(packet), len(packet))

    def test_igmpv3_rejects_a_9_to_11_octet_query(self) -> None:
        """Neither IGMPv1/v2 (8 octets) nor IGMPv3 (12 or more) claims a
        Membership Query of 9 to 11 octets; the IGMPv3 class refuses it too.
        """
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3
        from pcapkit.utilities.exceptions import ProtocolError

        with self.assertRaises(ProtocolError):
            IGMPv3(io.BytesIO(IGMP_QUERY_10_OCTETS), len(IGMP_QUERY_10_OCTETS))

    def test_versions_take_the_length_from_the_data_when_none_is_given(self) -> None:
        """Without a ``length``, each version reads the whole of ``bytes``
        data: trailing octets become :class:`~pcapkit.protocols.misc.raw.protocol.Raw`.
        """
        from pcapkit.protocols.internet.igmpv1.protocol import IGMPv1
        from pcapkit.protocols.internet.igmpv2.protocol import IGMPv2
        from pcapkit.protocols.misc.raw.protocol import Raw

        cases = (
            (IGMPv1, 'v1-report'),
            (IGMPv2, 'v2-report'),
        )
        for cls, name in cases:
            packet, version = IGMP_PACKETS[name]
            with self.subTest(version=version):
                parsed = cls(packet)
                self.assertEqual(parsed.alias, expected_alias(version))
                self.assertEqual(len(parsed), 8)

                with warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    trailed = cls(packet + b'XY')
                self.assertIsInstance(trailed.payload, Raw)
                self.assertEqual(trailed.payload.info.packet, b'XY')

    def test_igmpv3_takes_the_length_from_the_data_when_none_is_given(self) -> None:
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3
        from pcapkit.protocols.misc.raw.protocol import Raw

        packet, _version = IGMPV3_PACKETS['v3-query']
        parsed = IGMPv3(packet)
        self.assertEqual(parsed.alias, 'IGMPv3')
        self.assertEqual(len(parsed), len(packet))

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            trailed = IGMPv3(packet + b'XY')
        self.assertIsInstance(trailed.payload, Raw)
        self.assertEqual(trailed.payload.info.packet, b'XY')


class IGMPUnitTests(unittest.TestCase):
    """Lower-level unit coverage, mirroring the AH/IPX unit tests."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_igmp_index_length_and_name(self) -> None:
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.igmp.protocol import IGMP
        from pcapkit.protocols.internet.igmpv2.protocol import IGMPv2

        proto = object.__new__(IGMPv2)

        self.assertEqual(IGMP.__index__(), TransType.IGMP)
        self.assertEqual(proto.__length_hint__(), 8)
        self.assertEqual(proto.length, 8)
        self.assertEqual(proto.name, 'Internet Group Management Protocol version 2')
        self.assertEqual(proto.alias, 'IGMPv2')

    def test_igmpv3_length_varies_with_the_message(self) -> None:
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3

        for name, (packet, _version) in IGMPV3_PACKETS.items():
            with self.subTest(packet=name):
                parsed = IGMPv3(io.BytesIO(packet), len(packet))
                self.assertEqual(parsed.length, len(packet))
                self.assertEqual(parsed.__length_hint__(), 8)

    def test_make_data_round_trip(self) -> None:
        from pcapkit.const.igmp.type import Type
        from pcapkit.protocols.internet.igmp.protocol import IGMP

        class DummyDict(dict):
            __getattr__ = dict.__getitem__

        data = DummyDict(
            type=Type.IGMPv2_Leave_Group,
            max_resp_time=0,
            checksum=b'\xab\xcd',
            group=ipaddress.ip_address('239.8.8.8'),
            __next_type__=None,
        )
        values = IGMP._make_data(data)
        self.assertEqual(values['type'], Type.IGMPv2_Leave_Group)
        self.assertEqual(values['max_resp_time'], 0)
        self.assertEqual(values['checksum'], b'\xab\xcd')
        self.assertEqual(values['group'], ipaddress.ip_address('239.8.8.8'))
        self.assertIn('payload', values)

    def test_make_builds_schema(self) -> None:
        from pcapkit.const.igmp.type import Type
        from pcapkit.protocols.internet.igmpv1.protocol import IGMPv1

        proto = object.__new__(IGMPv1)
        schema = proto.make(
            type=Type.IGMPv1_Membership_Report,
            group='224.0.0.1',
        )

        self.assertEqual(schema.type, Type.IGMPv1_Membership_Report)
        self.assertEqual(schema.max_resp_time, 0)
        # A checksum left out is computed (#2618).
        self.assertEqual(schema.checksum, internet_checksum(b'\x12\x00\x00\x00' + bytes(schema)[4:8]))
        self.assertEqual(bytes(schema)[4:8], ipaddress.ip_address('224.0.0.1').packed)

    def test_make_rejects_out_of_range_octets(self) -> None:
        from pcapkit.protocols.internet.igmpv1.protocol import IGMPv1
        from pcapkit.utilities.exceptions import ProtocolError

        proto = object.__new__(IGMPv1)
        for field in ('type', 'max_resp_time'):
            for value in (256, -1):
                with self.subTest(field=field, value=value), \
                        self.assertRaisesRegex(ProtocolError, rf'invalid {field}: {value}'):
                    proto.make(**{field: value})

    def test_make_rejects_non_int_max_resp_time(self) -> None:
        from pcapkit.protocols.internet.igmpv1.protocol import IGMPv1
        from pcapkit.utilities.exceptions import ProtocolError

        proto = object.__new__(IGMPv1)
        for value in (1.5, '3', None, True, False):
            with self.subTest(value=value), \
                    self.assertRaisesRegex(ProtocolError, 'invalid max_resp_time'):
                proto.make(max_resp_time=value)  # type: ignore[arg-type]

    def test_make_rejects_bool_type(self) -> None:
        from pcapkit.protocols.internet.igmpv1.protocol import IGMPv1
        from pcapkit.utilities.exceptions import ProtocolError

        proto = object.__new__(IGMPv1)
        for value in (True, False):
            with self.subTest(value=value), \
                    self.assertRaisesRegex(ProtocolError, 'invalid type'):
                proto.make(type=value)  # type: ignore[arg-type]

    def test_max_resp_time_bounds_round_trip(self) -> None:
        for value, version in ((0, 'IGMPv1'), (255, 'IGMPv2')):
            with self.subTest(max_resp_time=value):
                cls = igmp_class(version)
                built = cls.from_fields(type=0x11, max_resp_time=value)
                packet = built.data
                parsed = cls(io.BytesIO(packet), len(packet))
                self.assertEqual(packet[1], value)
                self.assertEqual(parsed.info.max_resp_time, value)
                self.assertEqual(parsed.alias, expected_alias(version))
                self.assertEqual(cls.from_data(parsed.info).data, packet)


class IGMPv3MaxRespCodeTests(unittest.TestCase):
    """The floating-point Max Resp Code/QQIC decode (:rfc:`3376#section-4.1.1`,
    :rfc:`3376#section-4.1.7`), module-level helpers on
    :mod:`pcapkit.protocols.internet.igmpv3.protocol`.

    :rfc:`3376#section-4.1.1` gives the formula as::

        If Max Resp Code < 128, Max Resp Time = Max Resp Code

        If Max Resp Code >= 128, Max Resp Code represents a floating-point
        value as follows:

            0 1 2 3 4 5 6 7
           +-+-+-+-+-+-+-+-+
           |1| exp | mant  |
           +-+-+-+-+-+-+-+-+

        Max Resp Time = (mant | 0x10) << (exp + 3)

    :rfc:`3376#section-4.1.7` gives the identical formula for QQIC/QQI.

    """

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_0x8c_decodes_to_22_point_4_seconds(self) -> None:
        """Hand computation for code ``0x8c`` (``0b1000_1100``):

        * bit 7 (the floating-point flag) = 1
        * bits 4-6 (``exp``) = ``000`` = 0
        * bits 0-3 (``mant``) = ``1100`` = 12

        ``Max Resp Time = (12 | 0x10) << (0 + 3) = 28 << 3 = 224``

        224 in units of 1/10 second is 22.4 seconds.
        """
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3

        self.assertEqual(object.__new__(IGMPv3)._read_float_code(0x8c, bits=8), 224)
        self.assertEqual(224 / 10, 22.4)

    def test_decode_values_below_128_are_literal(self) -> None:
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3

        proto = object.__new__(IGMPv3)
        for code in (0, 1, 100, 127):
            with self.subTest(code=code):
                self.assertEqual(proto._read_float_code(code, bits=8), code)

    def test_encode_is_the_inverse_of_decode_for_exact_values(self) -> None:
        """Every value a floating-point code can represent exactly --
        ``(mant | 0x10) << (exp + 3)`` for ``mant`` in ``0..15`` and ``exp``
        in ``0..7`` -- round-trips through ``_make_float_code`` and
        ``_read_float_code`` to the same code and the same value.
        """
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3

        proto = object.__new__(IGMPv3)
        for exp in range(8):
            for mant in range(16):
                value = (mant | 0x10) << (exp + 3)
                with self.subTest(exp=exp, mant=mant, value=value):
                    code = proto._make_float_code(value, bits=8, name='qqi')
                    self.assertTrue(0x80 <= code <= 0xFF)
                    self.assertEqual(proto._read_float_code(code, bits=8), value)

    def test_encode_values_below_128_are_literal(self) -> None:
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3

        proto = object.__new__(IGMPv3)
        for value in (0, 1, 100, 127):
            with self.subTest(value=value):
                self.assertEqual(proto._make_float_code(value, bits=8, name='qqi'), value)

    def test_query_with_max_resp_code_0x8c_decodes_max_resp_time_224(self) -> None:
        """An IGMPv3 Query whose Max Resp Code is ``0x8c`` reports
        ``max_resp_time == 224`` (22.4 seconds), not 14.0 seconds, which is
        what reading ``0x8c`` as a plain tenths-of-a-second integer (140)
        would give.
        """
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3

        packet = igmpv3_query(0x8c, '239.1.2.3', qqic=0x8c)
        parsed = IGMPv3(io.BytesIO(packet), len(packet))

        self.assertEqual(parsed.info.max_resp_code, 0x8c)
        self.assertEqual(parsed.info.max_resp_time, 224)
        self.assertNotEqual(parsed.info.max_resp_time, 140)
        self.assertEqual(parsed.info.qqic, 0x8c)
        self.assertEqual(parsed.info.qqi, 224)

        self.assertEqual(IGMPv3.from_data(parsed.info).data, packet)

    def test_8_octet_query_max_resp_code_200_reads_200_not_3072(self) -> None:
        """An IGMPv2 Query has no extension, so its code is literal: 200 is
        20.0 seconds. Read as floating-point it would be 3072.
        """
        from pcapkit.protocols.internet.igmpv2.protocol import IGMPv2

        packet = igmp_packet(0x11, 200, '239.1.2.3')
        parsed = IGMPv2(io.BytesIO(packet), len(packet))

        self.assertEqual(parsed.info.max_resp_time, 200)
        self.assertEqual(IGMPv2.from_data(parsed.info).data, packet)

    def test_12_octet_query_max_resp_code_200_decodes_the_float(self) -> None:
        """A 12-octet IGMPv3 Query carries the extension, so code 200
        (``0xc8``: exp 4, mant 8) decodes to ``(8 | 0x10) << 7 = 3072``.
        """
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3

        packet = igmpv3_query(200, '239.1.2.3')
        self.assertEqual(len(packet), 12)
        parsed = IGMPv3(io.BytesIO(packet), len(packet))

        self.assertEqual(parsed.info.max_resp_time, 3072)
        self.assertEqual(IGMPv3.from_data(parsed.info).data, packet)

    def test_make_v3_query_floating_point_encodes_max_resp_time_200(self) -> None:
        """``make()`` on an IGMPv3 Query encodes ``max_resp_time`` 200 as
        ``0x89`` (``(9 | 0x10) << 3 = 200``), and parsing that octet gives
        200 back.
        """
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3

        proto = object.__new__(IGMPv3)
        self.assertEqual(proto._make_float_code(200, bits=8, name='max_resp_time'), 0x89)
        packet = bytes(proto.make(max_resp_time=200))
        self.assertEqual(len(packet), 12)
        self.assertEqual(packet[1], 0x89)

        parsed = IGMPv3(io.BytesIO(packet), len(packet))
        self.assertEqual(parsed.info.max_resp_time, 200)


class IGMPv3QueryTests(unittest.TestCase):
    """IGMPv3 Membership Query source-list extension (:rfc:`3376#section-4.1`)."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_general_query_with_no_sources_round_trips(self) -> None:
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3

        packet = igmpv3_query(100, '0.0.0.0', s_flag=0, qrv=2, qqic=125)
        parsed = IGMPv3(io.BytesIO(packet), len(packet))

        self.assertEqual(parsed.info.max_resp_time, 100)
        self.assertEqual(str(parsed.info.group), '0.0.0.0')
        self.assertIs(parsed.info.s_flag, False)
        self.assertEqual(parsed.info.qrv, 2)
        self.assertEqual(parsed.info.qqi, 125)
        self.assertEqual(parsed.info.sources, ())

        self.assertEqual(IGMPv3.from_data(parsed.info).data, packet)

    def test_group_and_source_specific_query_round_trips(self) -> None:
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3

        sources = ('10.0.0.1', '10.0.0.2', '10.0.0.3')
        packet = igmpv3_query(50, '239.5.5.5', s_flag=1, qrv=5, qqic=60, sources=sources)
        parsed = IGMPv3(io.BytesIO(packet), len(packet))

        self.assertEqual(str(parsed.info.group), '239.5.5.5')
        self.assertIs(parsed.info.s_flag, True)
        self.assertEqual(parsed.info.qrv, 5)
        self.assertEqual(parsed.info.qqi, 60)
        self.assertEqual(
            tuple(str(src) for src in parsed.info.sources),
            sources,
        )

        self.assertEqual(IGMPv3.from_data(parsed.info).data, packet)

    def test_make_defaults_build_a_12_octet_general_query(self) -> None:
        """Unlike the base's own :meth:`~pcapkit.protocols.internet.igmp.protocol.IGMP.make`,
        this class always writes the extension: it is specifically IGMPv3,
        so there is no plain-8-octet default to fall back to.
        """
        from pcapkit.const.igmp.type import Type
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3

        proto = object.__new__(IGMPv3)
        schema = proto.make(type=Type.IGMP_Membership_Query, group='0.0.0.0')

        self.assertIsNotNone(schema.body.ext)
        self.assertEqual(len(bytes(schema)), 12)

    def test_qqi_alone_is_honoured(self) -> None:
        from pcapkit.const.igmp.type import Type
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3

        proto = object.__new__(IGMPv3)
        schema = proto.make(type=Type.IGMP_Membership_Query, group='0.0.0.0', qqi=125)

        self.assertEqual(schema.body.ext.qqic, 125)

    def test_additional_data_after_the_source_list_is_kept_as_payload(self) -> None:
        """:rfc:`3376#section-4.1.10` permits octets past the source list
        ("Additional Data"). They are kept as payload, outside the source
        list, so they count toward neither
        :attr:`~pcapkit.protocols.internet.igmpv3.protocol.IGMPv3.length` nor the
        source list, and the rebuild reproduces them.
        """
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3
        from pcapkit.protocols.misc.raw.protocol import Raw

        packet = igmpv3_query(0x7d, '239.1.2.3', s_flag=0, qrv=0, qqic=0x7d,
                              sources=('10.0.0.1',)) + b'\xca\xfe'
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            parsed = IGMPv3(io.BytesIO(packet), len(packet))

        self.assertIsInstance(parsed.payload, Raw)
        self.assertEqual(parsed.payload.info.packet, b'\xca\xfe')
        self.assertEqual(parsed.info.length, len(packet) - 2)
        self.assertEqual(IGMPv3.from_data(parsed.info).data, packet)

    def test_resv_nibble_round_trips(self) -> None:
        """The Resv nibble (:rfc:`3376#section-4.1.4`) is read into the data
        model, so a non-conformant sender's value survives the rebuild
        instead of being rewritten to zero.
        """
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3

        packet = bytearray(igmpv3_query(0x7d, '239.1.2.3', s_flag=1, qrv=3, qqic=0x7d))
        # Byte 8 is Resv(4)/S(1)/QRV(3); flip Resv from 0 to 0xA (1010).
        packet[8] = (0xA << 4) | (packet[8] & 0x0F)
        checksum = internet_checksum(bytes([packet[0], packet[1], 0, 0]) + bytes(packet[4:]))
        packet[2:4] = checksum
        packet = bytes(packet)

        parsed = IGMPv3(io.BytesIO(packet), len(packet))
        self.assertEqual(parsed.info.resv, 0xA)
        self.assertEqual(IGMPv3.from_data(parsed.info).data, packet)


class IGMPv3ReportTests(unittest.TestCase):
    """IGMPv3 Membership Report group-record list (:rfc:`3376#section-4.2`)."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_report_with_no_group_records_round_trips(self) -> None:
        from pcapkit.const.igmp.type import Type
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3

        packet = igmpv3_report(())
        parsed = IGMPv3(io.BytesIO(packet), len(packet))

        self.assertEqual(parsed.info.type, Type.IGMPv3_Membership_Report)
        self.assertEqual(parsed.info.num_group_records, 0)
        self.assertEqual(parsed.info.records, ())

        self.assertEqual(IGMPv3.from_data(parsed.info).data, packet)

    def test_report_with_one_record_of_each_type_round_trips(self) -> None:
        """All six :rfc:`3376#section-4.2.12` group record types, one
        record each, with a mix of zero, one and multiple source addresses.
        """
        from pcapkit.const.igmp.record_type import RecordType
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3

        records = (
            ('MODE_IS_INCLUDE', 1, '224.0.1.1', ()),
            ('MODE_IS_EXCLUDE', 2, '224.0.1.2', ('10.0.0.1',)),
            ('CHANGE_TO_INCLUDE_MODE', 3, '224.0.1.3', ()),
            ('CHANGE_TO_EXCLUDE_MODE', 4, '224.0.1.4', ('10.0.0.2',)),
            ('ALLOW_NEW_SOURCES', 5, '224.0.1.5', ('10.0.0.3', '10.0.0.4')),
            ('BLOCK_OLD_SOURCES', 6, '224.0.1.6', ('10.0.0.5',)),
        )
        raw_records = tuple(
            igmpv3_group_record(code, mcast, sources) for _, code, mcast, sources in records
        )
        packet = igmpv3_report(raw_records)
        parsed = IGMPv3(io.BytesIO(packet), len(packet))

        self.assertEqual(parsed.info.num_group_records, 6)
        self.assertEqual(len(parsed.info.records), 6)

        for (name, code, mcast, sources), record in zip(records, parsed.info.records):
            with self.subTest(record_type=name):
                self.assertEqual(record.record_type, RecordType[name])
                self.assertEqual(record.record_type, code)
                self.assertEqual(str(record.multicast_address), mcast)
                self.assertEqual(
                    tuple(str(src) for src in record.sources),
                    sources,
                )
                self.assertEqual(record.aux_data, b'')
                self.assertEqual(record.aux_data_len, 0)

        self.assertEqual(IGMPv3.from_data(parsed.info).data, packet)

    def test_report_with_multiple_records_for_the_same_group(self) -> None:
        """:rfc:`3376#section-4.2.12`: a source-list change that both adds
        and removes sources is sent as two records for the same multicast
        address, one ``ALLOW_NEW_SOURCES`` and one ``BLOCK_OLD_SOURCES``.
        """
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3

        raw_records = (
            igmpv3_group_record(5, '239.9.9.9', ('10.1.1.1',)),
            igmpv3_group_record(6, '239.9.9.9', ('10.1.1.2',)),
        )
        packet = igmpv3_report(raw_records)
        parsed = IGMPv3(io.BytesIO(packet), len(packet))

        self.assertEqual(len(parsed.info.records), 2)
        self.assertEqual(str(parsed.info.records[0].multicast_address), '239.9.9.9')
        self.assertEqual(str(parsed.info.records[1].multicast_address), '239.9.9.9')
        self.assertEqual(parsed.info.records[0].record_type, 5)
        self.assertEqual(parsed.info.records[1].record_type, 6)

        self.assertEqual(IGMPv3.from_data(parsed.info).data, packet)

    def test_unrecognized_record_type_is_kept_not_rejected(self) -> None:
        """:rfc:`3376#section-4.2.12`: "Unrecognized Record Type values MUST
        be silently ignored" -- i.e. parsing continues and the value is
        simply not one of the six named ones, rather than raising.
        """
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3

        raw_records = (igmpv3_group_record(200, '224.0.2.1'),)
        packet = igmpv3_report(raw_records)
        parsed = IGMPv3(io.BytesIO(packet), len(packet))

        self.assertEqual(len(parsed.info.records), 1)
        self.assertEqual(int(parsed.info.records[0].record_type), 200)

        self.assertEqual(IGMPv3.from_data(parsed.info).data, packet)

    def test_additional_data_after_the_last_record_is_kept_as_payload(self) -> None:
        """:rfc:`3376#section-4.2.11` permits octets past the last group
        record ("Additional Data"). :attr:`~pcapkit.protocols.internet.igmpv3.schema.Report.records`
        ends at the records Number of Group Records counts, so those octets
        are kept as this message's trailing payload rather than read as a
        further record (#3452).
        """
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3
        from pcapkit.protocols.misc.raw.protocol import Raw

        raw_records = (igmpv3_group_record(1, '224.0.1.1'),)
        packet = igmpv3_report(raw_records) + b'\xca\xfe'
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            parsed = IGMPv3(io.BytesIO(packet), len(packet))

        self.assertEqual(parsed.info.num_group_records, 1)
        self.assertEqual(len(parsed.info.records), 1)
        self.assertIsInstance(parsed.payload, Raw)
        self.assertEqual(parsed.payload.info.packet, b'\xca\xfe')
        self.assertEqual(parsed.info.length, len(packet) - 2)
        self.assertEqual(IGMPv3.from_data(parsed.info).data, packet)

    def test_reserved_fields_round_trip(self) -> None:
        """The two Reserved fields (:rfc:`3376#section-4.2.1`) are read into
        the data model, so a non-conformant sender's values survive the
        rebuild.
        """
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3

        raw_records = (igmpv3_group_record(1, '224.0.1.1'),)
        packet = bytearray(igmpv3_report(raw_records))
        packet[1] = 0xFF  # Reserved octet after type.
        packet[4:6] = b'\xbe\xef'  # Reserved 16 bits before the record count.
        zeroed = bytes([packet[0], packet[1], 0, 0]) + bytes(packet[4:])
        packet[2:4] = internet_checksum(zeroed)
        packet = bytes(packet)

        parsed = IGMPv3(io.BytesIO(packet), len(packet))
        self.assertEqual(parsed.info.reserved_1, 0xFF)
        self.assertEqual(parsed.info.reserved_2, b'\xbe\xef')
        self.assertEqual(IGMPv3.from_data(parsed.info).data, packet)

    def test_make_builds_report_from_dict_records(self) -> None:
        from pcapkit.const.igmp.record_type import RecordType
        from pcapkit.const.igmp.type import Type
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3

        proto = object.__new__(IGMPv3)
        schema = proto.make(
            type=Type.IGMPv3_Membership_Report,
            records=[
                {'record_type': RecordType.MODE_IS_INCLUDE, 'multicast_address': '224.0.3.1'},
                {'record_type': RecordType.MODE_IS_EXCLUDE, 'multicast_address': '224.0.3.2',
                 'sources': ['10.2.2.1']},
            ],
        )

        self.assertEqual(schema.type, Type.IGMPv3_Membership_Report)
        self.assertEqual(schema.body.num_group_records, 2)
        self.assertEqual(len(schema.body.records), 2)
        self.assertEqual(schema.body.records[0].record_type, RecordType.MODE_IS_INCLUDE)
        self.assertEqual(schema.body.records[1].num_sources, 1)


#: A Report of two group records with source lists: the first record's header
#: is octets 8-15 and its sources 16-23, the second's header 24-31 and its
#: sources 32-43.
IGMPV3_TWO_RECORD_REPORT = igmpv3_report((
    igmpv3_group_record(1, '239.1.1.1', ('10.0.0.1', '10.0.0.2')),
    igmpv3_group_record(2, '239.2.2.2', ('10.0.0.3', '10.0.0.4', '10.0.0.5')),
))


class IGMPv3TruncatedReportTests(unittest.TestCase):
    """A Report the capture cuts inside its record list parses and records the
    cut, as a cut Query does, rather than falling back to ``Raw`` (#2650); the
    records past the data read as zeros (#2686). Each datagram's IPv4 header
    declares the whole Report, so the IGMP layer is handed fewer octets than its
    length."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def parse_cut(self, packet: 'bytes', keep: 'int'):
        """Parse ``packet`` inside an IPv4 datagram cut to ``keep`` octets of it."""
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            outer = IPv4.from_fields(protocol=2, src='10.0.0.1', dst='224.0.0.22', payload=packet).data
            cut = outer[:len(outer) - len(packet) + keep]
            parsed = IPv4(cut)
        return cut, parsed

    def assert_rebuilds(self, cut: 'bytes', parsed) -> None:
        """Both layers rebuild the octets captured, from ``info`` and its dict."""
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        igmp = parsed.payload
        with warnings.catch_warnings():
            # a cut layer warns that its length runs past the data, which is the point
            warnings.simplefilter('ignore')
            self.assertEqual(IGMPv3.from_data(igmp.info).data, igmp.data)
            self.assertEqual(IGMPv3.from_data(igmp.info.to_dict()).data, igmp.data)
            self.assertEqual(IPv4.from_data(parsed.info).data, cut)

    def test_whole_report_is_not_marked(self) -> None:
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3
        from pcapkit.protocols.misc.no_payload.protocol import NoPayload

        packet = IGMPV3_TWO_RECORD_REPORT
        cut, parsed = self.parse_cut(packet, len(packet))
        igmp = parsed.payload

        self.assertIsInstance(igmp, IGMPv3)
        self.assertNotIn('__short_read__', igmp.info)
        self.assertEqual(igmp.info.length, len(packet))
        self.assertEqual(
            [(str(record.multicast_address), tuple(str(src) for src in record.sources))
             for record in igmp.info.records],
            [('239.1.1.1', ('10.0.0.1', '10.0.0.2')),
             ('239.2.2.2', ('10.0.0.3', '10.0.0.4', '10.0.0.5'))],
        )
        self.assertIsInstance(igmp.payload, NoPayload)
        self.assert_rebuilds(cut, parsed)

    def test_report_cut_inside_a_record_header(self) -> None:
        """Cut after the second record's Number of Sources, before its
        Multicast Address: the first record is whole, the second is kept as
        far as it was read."""
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3
        from pcapkit.protocols.misc.no_payload.protocol import NoPayload

        packet = IGMPV3_TWO_RECORD_REPORT
        cut, parsed = self.parse_cut(packet, 28)
        igmp = parsed.payload

        self.assertIsInstance(igmp, IGMPv3)
        self.assertEqual(igmp.info['__short_read__'], ('body', 27))
        self.assertEqual(igmp.info.length, 28)
        self.assertEqual(igmp.data, packet[:28])
        self.assertEqual(igmp.info.num_group_records, 2)
        self.assertEqual(len(igmp.info.records), 2)
        first, second = igmp.info.records
        self.assertEqual(str(first.multicast_address), '239.1.1.1')
        self.assertEqual(tuple(str(src) for src in first.sources), ('10.0.0.1', '10.0.0.2'))
        self.assertEqual(second.record_type, 2)
        self.assertEqual(second.num_sources, 3)
        self.assertIsInstance(igmp.payload, NoPayload)
        self.assert_rebuilds(cut, parsed)

    def test_report_cut_inside_a_source_list(self) -> None:
        """Cut inside the first record's second source: the source reads as far
        as it was captured, and the second record the count declares, of which
        no octet was captured, is not made up of zeros (#2756)."""
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3
        from pcapkit.protocols.misc.no_payload.protocol import NoPayload

        packet = IGMPV3_TWO_RECORD_REPORT
        cut, parsed = self.parse_cut(packet, 22)
        igmp = parsed.payload

        self.assertIsInstance(igmp, IGMPv3)
        self.assertEqual(igmp.info['__short_read__'], ('body', 21))
        self.assertEqual(igmp.info.length, 22)
        self.assertEqual(igmp.info.num_group_records, 2)
        self.assertEqual(
            [(int(record.record_type), str(record.multicast_address), tuple(map(str, record.sources)))
             for record in igmp.info.records],
            [(1, '239.1.1.1', ('10.0.0.1', '10.0.0.0'))],
        )
        self.assertIsInstance(igmp.payload, NoPayload)
        self.assert_rebuilds(cut, parsed)

    def test_cut_additional_data_goes_to_the_next_layer(self) -> None:
        """Octets past the counted records still go to the payload when the
        capture ends inside them (:rfc:`3376#section-4.2.11`)."""
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3
        from pcapkit.protocols.misc.raw.protocol import Raw

        packet = igmpv3_report((igmpv3_group_record(1, '224.0.1.1', ('10.0.0.1',)),)) + b'\xca\xfe\xba\xbe'
        cut, parsed = self.parse_cut(packet, len(packet) - 2)
        igmp = parsed.payload

        self.assertIsInstance(igmp, IGMPv3)
        self.assertEqual(len(igmp.info.records), 1)
        self.assertIsInstance(igmp.payload, Raw)
        self.assertEqual(igmp.payload.info.packet, b'\xca\xfe')
        self.assertEqual(igmp.info.length, len(packet) - 4)
        self.assert_rebuilds(cut, parsed)

    def test_record_list_reads_bytes_and_a_live_stream_alike(self) -> None:
        """The record list reads the octets present zero-filled to its length,
        from a buffer or a stream part-way through, and keeps that length (#2686);
        the record the data ends inside reads none of the sources it counts past
        the data from the zeros (#2760)."""
        from pcapkit.protocols.internet.igmpv3.schema import Report

        records = IGMPV3_TWO_RECORD_REPORT[8:28]
        field = Report.__fields__['records']({'__length__': 36})
        stream = io.BytesIO(b'\xde\xad' + records)
        stream.seek(2)

        for name, buffer in (('bytes', records), ('stream', stream)):
            with self.subTest(buffer=name), warnings.catch_warnings():
                # the record cut short warns that its length runs past the data
                warnings.simplefilter('ignore')
                parsed = field.unpack(buffer, {})
                self.assertEqual([str(record.multicast_address) for record in parsed],
                                 ['239.1.1.1', '0.0.0.0'])
                self.assertEqual(parsed[1].num_sources, 3)
                self.assertEqual(parsed[1].sources, [])
                self.assertEqual(field.length, 36)


#: An IGMPv3 Group-and-Source-Specific Query for 239.1.2.3 with S set, QRV 2,
#: QQIC 125 and two sources: the fixed fields are octets 0-11, the sources 12-19.
IGMPV3_TWO_SOURCE_QUERY = igmpv3_query(100, '239.1.2.3', s_flag=1, qrv=2, qqic=125,
                                       sources=('10.0.0.1', '10.0.0.2'))


class IGMPv3DirectCutTests(unittest.TestCase):
    """A message cut short and parsed on its own, as ``IGMPv3(raw, len(raw))``,
    rebuilds as captured, as it does inside IPv4 (#2660). IGMP has no length
    field, so the body's own read is never short there: the cut is recorded on
    the body, after the octets it holds, wherever the data ends inside a field
    or before the records a Report counts (#2711)."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def parse(self, raw: 'bytes'):
        """Parse ``raw`` with the IGMPv3 class, its length as the message's."""
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3

        with warnings.catch_warnings():
            # a cut field warns that its length runs past the data, which is the point
            warnings.simplefilter('ignore')
            return IGMPv3(raw, len(raw))

    def assert_rebuilds(self, raw: 'bytes', igmp, record: 'object') -> None:
        """``igmp`` records ``record`` and rebuilds ``raw``, from ``info`` and its dict."""
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3

        self.assertEqual(igmp.info.get('__short_read__'), record)
        self.assertEqual(igmp.data, raw)
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            self.assertEqual(IGMPv3.from_data(igmp.info).data, raw)
            self.assertEqual(IGMPv3.from_data(igmp.info.to_dict()).data, raw)

    def test_whole_messages_are_not_marked(self) -> None:
        query = self.parse(IGMPV3_TWO_SOURCE_QUERY)
        self.assertEqual((str(query.info.group), query.info.s_flag, query.info.qrv, query.info.qqic),
                         ('239.1.2.3', True, 2, 125))
        self.assertEqual(tuple(map(str, query.info.sources)), ('10.0.0.1', '10.0.0.2'))
        report = self.parse(IGMPV3_TWO_RECORD_REPORT)
        self.assertEqual([(str(record.multicast_address), len(record.sources))
                          for record in report.info.records], [('239.1.1.1', 2), ('239.2.2.2', 3)])

        for name, packet, igmp in (('query', IGMPV3_TWO_SOURCE_QUERY, query),
                                   ('report', IGMPV3_TWO_RECORD_REPORT, report)):
            with self.subTest(name):
                self.assertEqual(igmp.info.length, len(packet))
                self.assert_rebuilds(packet, igmp, None)

    def test_a_query_cut_at_every_offset(self) -> None:
        """Fewer than 12 octets is no IGMPv3 Query (:rfc:`3376#section-7.1`), so
        those cuts are refused; every longer one ends inside the source list, which
        holds the sources the cut begins under the Number of Sources declared (#2760)."""
        from pcapkit.utilities.exceptions import ProtocolError

        packet = IGMPV3_TWO_SOURCE_QUERY
        for keep in range(1, len(packet)):
            raw = packet[:keep]
            with self.subTest(keep=keep):
                if keep < 12:
                    with self.assertRaisesRegex(ProtocolError, r'is not an IGMPv3 message'):
                        self.parse(raw)
                    continue
                igmp = self.parse(raw)
                self.assertEqual((str(igmp.info.group), igmp.info.qqic, igmp.info.num_sources,
                                  len(igmp.info.sources)), ('239.1.2.3', 125, 2, -(-(keep - 12) // 4)))
                self.assert_rebuilds(raw, igmp, ('body', keep - 1))

    def test_a_report_cut_at_every_offset(self) -> None:
        """Every cut is marked: one at the end of the header or of the first
        record ends inside no field, but before the records the count declares
        (#2711), and the count as parsed rebuilds it (#2650)."""
        packet = IGMPV3_TWO_RECORD_REPORT
        for keep in range(1, len(packet)):
            raw = packet[:keep]
            with self.subTest(keep=keep):
                igmp = self.parse(raw)
                if keep >= 8:
                    self.assertEqual(igmp.info.num_group_records, 2)
                self.assert_rebuilds(raw, igmp, ('body', keep - 1))

    def test_a_cut_is_recorded_as_inside_ipv4(self) -> None:
        """The record a direct parse makes is the one the enclosing IPv4 layer's
        longer length gives the body."""
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        for name, packet, keep in (('query', IGMPV3_TWO_SOURCE_QUERY, 17),
                                   ('report', IGMPV3_TWO_RECORD_REPORT, 30)):
            with self.subTest(name), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                outer = IPv4.from_fields(protocol=2, src='10.0.0.1', dst='224.0.0.22', payload=packet).data
                carried = IPv4(outer[:len(outer) - len(packet) + keep]).payload
                direct = self.parse(packet[:keep])
                self.assertEqual(direct.info['__short_read__'], carried.info['__short_read__'])
                ours, theirs = direct.info.to_dict(), carried.info.to_dict()
                # each read at its own width, the octets given and IPv4's length (#2761)
                self.assertEqual((ours.pop('__short_width__'), theirs.pop('__short_width__')), (keep, len(packet)))
                self.assertEqual(ours, theirs)


class IGMPv3RecordCountTests(unittest.TestCase):
    """``IGMPv3.make`` writes the ``num_group_records`` it is given only as an
    :obj:`int` from the length of ``records`` to 65535; any other is refused
    rather than written altered or losing records or payload, as ruled on #2617
    (#2650)."""

    RECORDS = (
        {'record_type': 1, 'multicast_address': '239.1.1.1'},
        {'record_type': 2, 'multicast_address': '239.2.2.2'},
    )

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_a_count_the_records_or_the_field_cannot_carry_is_refused(self) -> None:
        import re

        from pcapkit.const.igmp.type import Type
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3
        from pcapkit.utilities.exceptions import ProtocolError

        proto = object.__new__(IGMPv3)
        for count, payload in ((65536, b''), (-1, b''), (1, b'XYZW'), (0, b'XYZW'),
                               (True, b''), (2.0, b''), ('2', b'')):
            with self.subTest(count=count, payload=payload), self.assertRaisesRegex(
                    ProtocolError, rf'^IGMPv3: invalid num_group_records: {re.escape(repr(count))} for 2 record'):
                proto.make(type=Type.IGMPv3_Membership_Report, records=self.RECORDS,
                           num_group_records=count, payload=payload)

        # True equals one record's count, so only the bool check refuses it
        with self.subTest(count=True, records=1), self.assertRaisesRegex(
                ProtocolError, r'^IGMPv3: invalid num_group_records: True for 1 record'):
            proto.make(type=Type.IGMPv3_Membership_Report, records=self.RECORDS[:1],
                       num_group_records=True)

    def test_a_count_from_the_records_to_the_field_maximum_is_written(self) -> None:
        from pcapkit.const.igmp.type import Type
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3
        from pcapkit.utilities import config

        records = igmpv3_group_record(1, '239.1.1.1') + igmpv3_group_record(2, '239.2.2.2')
        for count, wire in ((None, 2), (2, 2), (3, 3), (0xFFFF, 0xFFFF)):
            # a fresh Report is refused Additional Data unless built as Scapy builds it (#3452)
            with self.subTest(count=count), mock.patch.object(config, 'MIMIC', 'scapy'):
                built = IGMPv3.from_fields(type=Type.IGMPv3_Membership_Report, records=self.RECORDS,
                                           num_group_records=count, payload=b'XYZW').data
                self.assertEqual(built[6:8], wire.to_bytes(2, 'big'))
                self.assertEqual(built[8:], records + b'XYZW')
            # and one past the records built only as Scapy builds it (#3458)
            with self.subTest(count=count, payload=False), mock.patch.object(config, 'MIMIC',
                                                                             'scapy' if wire > 2 else None):
                built = IGMPv3.from_fields(type=Type.IGMPv3_Membership_Report, records=self.RECORDS,
                                           num_group_records=count).data
                self.assertEqual((built[6:8], built[8:]), (wire.to_bytes(2, 'big'), records))


class IGMPDispatchTests(unittest.TestCase):
    """The IP protocol 2 registry entry is the abstract base, which picks the
    version class per message (#2439, #2448)."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_registry_entry_is_the_abstract_base(self) -> None:
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.igmp.protocol import IGMP
        from pcapkit.protocols.internet.internet import Internet

        self.assertIs(Internet.__proto__[TransType.IGMP].klass, IGMP)

    def test_dispatch_selects_version_per_message(self) -> None:
        from pcapkit.protocols.internet.igmp.protocol import IGMP
        from pcapkit.protocols.misc.raw.protocol import Raw

        for name, (packet, version) in {**IGMP_PACKETS, **IGMPV3_PACKETS}.items():
            with self.subTest(packet=name):
                self.assertIs(IGMP._dispatch(packet, len(packet)), igmp_class(version))
        with self.subTest(packet='10-octet-query'):
            self.assertIs(IGMP._dispatch(IGMP_QUERY_10_OCTETS, len(IGMP_QUERY_10_OCTETS)), Raw)
        self.assertIs(IGMP._dispatch(b'', 0), Raw)

    def test_parsing_through_the_base_gives_the_version_class(self) -> None:
        """``IGMP(octets)`` is the class ``_dispatch`` picks, and keeps the octets (#2574)."""
        from pcapkit.protocols.internet.igmp.protocol import IGMP

        for name, (packet, version) in {**IGMP_PACKETS, **IGMPV3_PACKETS}.items():
            for source in ('bytes', 'stream'):
                with self.subTest(packet=name, source=source):
                    layer = (IGMP(packet) if source == 'bytes'
                             else IGMP(io.BytesIO(packet), len(packet)))
                    self.assertIs(type(layer), igmp_class(version))
                    self.assertIsInstance(layer, IGMP)
                    self.assertEqual(layer.data, packet)
                    self.assertEqual(IGMP.from_data(layer.info).data, packet)

    def test_octets_no_version_reads_raise(self) -> None:
        from pcapkit.protocols.internet.igmp.protocol import IGMP
        from pcapkit.utilities.exceptions import ProtocolError

        for label, octets in (('10-octet-query', IGMP_QUERY_10_OCTETS),
                              ('unknown type', igmp_packet(0x30, 0, '0.0.0.0')),
                              ('empty', b'')):
            with self.subTest(octets=label):
                with self.assertRaisesRegex(ProtocolError, '^IGMP: unknown version$'):
                    IGMP(octets)

    def test_version_picks_the_class_from_octets(self) -> None:
        """``IGMP(octets, version=N)`` parses as that class, and only as it (#2574)."""
        from pcapkit.protocols.internet.igmp.protocol import IGMP
        from pcapkit.utilities.exceptions import ProtocolError

        packets = {**IGMP_PACKETS, **IGMPV3_PACKETS}
        for name, (packet, version) in packets.items():
            for source in ('bytes', 'stream'):
                with self.subTest(packet=name, source=source):
                    number = int(version[-1])
                    layer = (IGMP(packet, version=number) if source == 'bytes'
                             else IGMP(io.BytesIO(packet), len(packet), version=number))
                    self.assertIs(type(layer), igmp_class(version))
                    self.assertEqual(layer.data, packet)
            # NOTE: No cross-check against the octets: the class ``version``
            # names parses them, and its own ``read`` refuses another version's.
            for other in (1, 2, 3):
                if other == int(version[-1]):
                    continue
                with self.subTest(packet=name, version=other):
                    with self.assertRaisesRegex(ProtocolError, f'IGMPv{other}'):
                        IGMP(packet, version=other)

    def test_version_picks_the_class_from_fields(self) -> None:
        """Each build is byte-exact against the class's own and parses back unchanged (#2574)."""
        from pcapkit.const.igmp.type import Type
        from pcapkit.protocols.internet.igmp.protocol import IGMP

        cases = {
            'v1 defaults': ({}, 'IGMPv1'),
            'v1 report': ({'type': Type.IGMPv1_Membership_Report, 'group': '224.0.0.1'}, 'IGMPv1'),
            'v2 query': ({'type': Type.IGMP_Membership_Query, 'max_resp_time': 100}, 'IGMPv2'),
            'v2 leave by name': ({'type': IGMP.resolve_index('IGMPv2_Leave_Group', namespace=Type),
                                  'group': '239.1.2.3'}, 'IGMPv2'),
            'v3 report by type': ({'type': Type.IGMPv3_Membership_Report}, 'IGMPv3'),
            'v3 query by field': ({'type': Type.IGMP_Membership_Query, 'qrv': 2, 'qqic': 125}, 'IGMPv3'),
        }
        for label, (fields, version) in cases.items():
            with self.subTest(fields=label):
                layer = IGMP.from_fields(version=int(version[-1]), **fields)
                klass = igmp_class(version)
                self.assertIs(type(layer), klass)
                self.assertEqual(layer.data, klass.from_fields(**fields).data)
                parsed = IGMP(layer.data)
                self.assertIs(type(parsed), klass)
                self.assertEqual(parsed.data, layer.data)

    def test_fields_without_version_raise(self) -> None:
        """Even a field only IGMPv3 takes picks nothing (#2574)."""
        from pcapkit.const.igmp.type import Type
        from pcapkit.protocols.internet.igmp.protocol import IGMP
        from pcapkit.utilities.exceptions import ProtocolError

        cases = {
            'no fields': {},
            'v2 query': {'type': Type.IGMP_Membership_Query, 'max_resp_time': 100},
            'v3 report by type': {'type': Type.IGMPv3_Membership_Report},
            'v3 query by field': {'type': Type.IGMP_Membership_Query, 'qrv': 2, 'qqic': 125},
            'unknown type': {'type': 0x30},
            'unknown field': {'no_such_field': 1},
        }
        for label, fields in cases.items():
            with self.subTest(fields=label):
                with self.assertRaisesRegex(ProtocolError,
                                            r'^IGMP: no version to build with; pass version=1, 2 or 3$'):
                    IGMP.from_fields(**fields)

    def test_version_is_the_only_check(self) -> None:
        """The class ``version`` names refuses what it does not build, by its own checks."""
        from pcapkit.protocols.internet.igmp.protocol import IGMP
        from pcapkit.utilities.exceptions import ProtocolError, UnsupportedCall

        for version in (0, 4, True, '2', 1.0, 3.0):
            with self.subTest(version=version):
                with self.assertRaisesRegex(ProtocolError, f'^IGMP: invalid version: {version!r}$'):
                    IGMP.from_fields(version=version)
        with self.assertRaisesRegex(ProtocolError, 'invalid type'):
            IGMP.from_fields(version=2, type=300)
        with self.assertRaisesRegex(ProtocolError, 'is not an IGMPv2 message'):
            IGMP.from_fields(version=2)
        with self.assertRaises(UnsupportedCall):
            IGMP.from_fields(version=1, no_such_field=1)
        with self.assertRaisesRegex(UnsupportedCall, "^IGMPv1: unexpected keyword\\(s\\): 'qqic', 'qrv'"):
            IGMP.from_fields(version=1, qrv=2, qqic=125)

    def test_a_version_class_takes_version_only_as_its_own(self) -> None:
        """Building or parsing, ``version`` must be the class's (#2840)."""
        from pcapkit.protocols.internet.igmpv1.protocol import IGMPv1
        from pcapkit.protocols.internet.igmpv2.protocol import IGMPv2
        from pcapkit.utilities.exceptions import ProtocolError

        self.assertEqual(IGMPv1.from_fields(version=1).data, IGMPv1.from_fields().data)
        with self.assertRaisesRegex(ProtocolError, '^IGMPv1: version=2 names another member$'):
            IGMPv1.from_fields(version=2)
        with self.assertRaisesRegex(ProtocolError, '^IGMPv2: version=3 names another member$'):
            IGMPv2.from_fields(version=3, max_resp_time=100)
        packet = IGMP_PACKETS['v2-report'][0]
        with self.assertRaisesRegex(ProtocolError, '^IGMP: invalid version: 4$'):
            IGMPv2(packet, version=4)
        with self.assertRaisesRegex(ProtocolError, '^IGMPv2: version=3 names another member$'):
            IGMPv2(packet, version=3)
        self.assertEqual(IGMPv2(packet, version=2).data, packet)
        # NOTE: The enclosing IP layer's own version, ``4``, takes the private channel,
        # as ``test_ipv4_dispatches_igmp_to_each_version`` relies on.
        self.assertEqual(IGMPv2._from_parent(packet, len(packet), version=4).data, packet)  # pylint: disable=protected-access

    def test_version_is_in_the_data_model_only(self) -> None:
        """Each data model carries ``version``; no octet does, and every round trip keeps it (#2574)."""
        from pcapkit.protocols.internet.igmp.protocol import IGMP

        for name, (packet, version) in {**IGMP_PACKETS, **IGMPV3_PACKETS}.items():
            with self.subTest(packet=name):
                klass, number = igmp_class(version), int(version[-1])
                parsed = IGMP(packet)
                self.assertEqual(parsed.info.version, number)
                self.assertEqual(list(parsed.info.to_dict())[0], 'version')
                self.assertEqual(parsed.data, packet)
                rebuilt = klass.from_data(parsed.info)
                self.assertEqual(rebuilt.info.version, number)
                self.assertEqual(rebuilt.data, packet)
                fields = klass._make_data(parsed.info)
                self.assertEqual(fields['version'], number)
                made = IGMP.from_fields(**fields)
                self.assertEqual(made.info.version, number)
                self.assertEqual(made.data, packet)
                self.assertEqual(IGMP(made.data).info, parsed.info)

    def test_from_data_on_the_base_dispatches_on_the_data_s_version(self) -> None:
        """Not on its type, max response time or length (#2574)."""
        from pcapkit.protocols.internet.igmp.protocol import IGMP
        from pcapkit.utilities.exceptions import ProtocolError

        for name, (packet, version) in {**IGMP_PACKETS, **IGMPV3_PACKETS}.items():
            parsed = igmp_class(version)(packet)
            for form in ('info', 'dict'):
                with self.subTest(packet=name, form=form):
                    data = parsed.info if form == 'info' else parsed.info.to_dict()
                    rebuilt = IGMP.from_data(data)
                    self.assertIs(type(rebuilt), igmp_class(version))
                    self.assertEqual(rebuilt.data, packet)
        report = igmp_class('IGMPv2')(IGMP_PACKETS['v2-report'][0]).info.to_dict()
        # NOTE: An IGMPv2 Report relabelled ``1`` goes to IGMPv1, whose own read
        # then refuses the message its type describes.
        with self.assertRaisesRegex(ProtocolError, 'is not an IGMPv1 message'):
            IGMP.from_data({**report, 'version': 1})
        for data in ({'type': 0x30}, {key: val for key, val in report.items() if key != 'version'}):
            with self.subTest(data=sorted(data)):
                with self.assertRaisesRegex(ProtocolError,
                                            '^IGMP: invalid data: must carry a version of 1, 2 or 3$'):
                    IGMP.from_data(data)
        with self.assertRaisesRegex(ProtocolError, '^IGMP: invalid version: 4$'):
            IGMP.from_data({**report, 'version': 4})
        with self.assertRaisesRegex(ProtocolError, '^IGMPv2: version=1 names another member$'):
            IGMP.from_data(igmp_class('IGMPv2')(IGMP_PACKETS['v2-report'][0]).info, version=1)

    def test_only_the_base_dispatches(self) -> None:
        """A subclass of the base is constructed as itself, on every path."""
        from pcapkit.protocols.internet.igmp.data import IGMP as Data_IGMP
        from pcapkit.protocols.internet.igmp.protocol import IGMP
        from pcapkit.protocols.internet.igmpv2.protocol import IGMPv2
        from pcapkit.protocols.internet.igmp.schema import IGMP as Schema_IGMP
        from pcapkit.utilities.exceptions import ProtocolError

        class Custom(IGMP, schema=Schema_IGMP, data=Data_IGMP):  # type: ignore[type-arg]
            """An IGMPv2-shaped subclass of the base, outside the family."""

            @property
            def version(self) -> 'int':
                return 2

        packet = IGMP_PACKETS['v2-report'][0]
        self.assertIs(type(IGMP(packet)), IGMPv2)
        self.assertIs(type(Custom(packet)), Custom)
        self.assertIs(type(Custom.from_data(Custom(packet).info)), Custom)
        self.assertIs(type(Custom.from_fields(type=0x16, group='239.1.2.3', version=2)), Custom)
        # NOTE: A subclass outside the members states a version of its own, as
        # every IGMP class does, and takes no other in ``version``.
        with self.assertRaisesRegex(ProtocolError, '^Custom: version=1 names another member$'):
            Custom.from_fields(type=0x16, group='239.1.2.3', version=1)

    def test_ipv4_dispatches_igmp_to_each_version(self) -> None:
        from pcapkit.protocols.internet.igmpv1.protocol import IGMPv1
        from pcapkit.protocols.internet.igmpv2.protocol import IGMPv2
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        expected_classes = {'IGMPv1': IGMPv1, 'IGMPv2': IGMPv2, 'IGMPv3': IGMPv3}
        for name, (packet, version) in {**IGMP_PACKETS, **IGMPV3_PACKETS}.items():
            with self.subTest(packet=name):
                outer = IPv4.from_fields(protocol=2, src='10.0.0.1', dst='224.0.0.1', payload=packet).data
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    parsed = IPv4(io.BytesIO(outer), len(outer))
                self.assertIsInstance(parsed.payload, expected_classes[version])
                self.assertEqual(parsed.payload.alias, expected_alias(version))


class IGMPSelectorTests(unittest.TestCase):
    """Selectors on parsed IGMP layers, per the *Selector Matching* section of
    ``protocol-family-grouping.rst``: the family name selects every version, and
    each version name selects its own (#2512)."""

    #: Every IGMP selector: the family name, then each version's registry key.
    SELECTORS = ('IGMP', 'IGMPv1', 'IGMPv2', 'IGMPv3')

    def setUp(self) -> None:
        reimport_once_per_class(self)

    @staticmethod
    def parse(packet: 'bytes'):
        """Return ``(frame, layer)``: ``packet`` carried by IPv4, and the IGMP
        layer IP protocol 2 dispatched it to."""
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        outer = IPv4.from_fields(protocol=2, src='10.0.0.1', dst='224.0.0.1', payload=packet).data
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            frame = IPv4(io.BytesIO(outer), len(outer))
        return frame, frame.payload

    def test_in_and_getitem_select_the_family_and_the_own_version(self) -> None:
        """``in`` and ``[]`` expand the selector, a registry key or its class
        alike: ``'IGMP'`` reaches every version, a version key only its own --
        ``'IGMPv1'`` through its registry key, since no ``id()`` carries it.
        The protochain also compares each alias, which here is the same name."""
        from pcapkit.protocols.protocol import ProtocolBase
        from pcapkit.utilities.exceptions import ProtocolNotFound

        for name, (packet, version) in {**IGMP_PACKETS, **IGMPV3_PACKETS}.items():
            frame, layer = self.parse(packet)
            self.assertIsInstance(layer, igmp_class(version))
            for selector in self.SELECTORS:
                expected = selector in ('IGMP', version)
                for key in (selector, ProtocolBase.get_protocol(selector)):
                    with self.subTest(packet=name, selector=key):
                        self.assertIs(key in layer, expected)
                        self.assertIs(key in frame, expected)
                        self.assertIs(key in frame.protochain, expected)
                        if expected:
                            self.assertIs(frame[key], layer)
                        else:
                            with self.assertRaises(ProtocolNotFound):
                                frame[key]  # pylint: disable=pointless-statement

    def test_string_eq_matches_the_layer_s_own_name_only(self) -> None:
        """String ``==`` is not expanded, so a layer equals its own canonical
        name alone: ``'IGMP'`` only on IGMPv1, ``'IGMPv3'`` only on IGMPv3."""
        for name, (packet, version) in {**IGMP_PACKETS, **IGMPV3_PACKETS}.items():
            _, layer = self.parse(packet)
            for selector in self.SELECTORS:
                with self.subTest(packet=name, selector=selector):
                    self.assertIs(layer == selector, selector == expected_alias(version))


if __name__ == '__main__':
    unittest.main()
