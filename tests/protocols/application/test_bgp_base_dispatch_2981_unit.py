# -*- coding: utf-8 -*-
"""The BGP family base dispatches on both paths. C.f. #2981, #3749, #3945 and #3948.

A versioned family's base never yields an instance of itself: parsing octets
through :class:`~pcapkit.protocols.application.bgp.protocol.BGP`, constructing it
from fields, and its ``from_data`` all give a member. The ``version`` keyword names
it from fields, and is the only thing that does. A BGP-1 header carries its
version (RFC 1105, section 3.1), unless a ``BGPContext`` names a later one; from
BGP-2 on, octets carry it in an OPEN alone
(RFC 1163, RFC 1267 and RFC 4271, section 4.2), so an OPEN gives the member of
its Version, which refuses an OPEN of another (section 6.2), and another message
the member a ``BGPContext`` names, else ``BGPv4``. ``from_data`` reads the
class of its data model and refuses a ``dict``, as no key of one names a version,
and the base an empty packet, as it names none.

The checks are :mod:`tests.protocols._versioned_base`'s; this module holds the
family's tables, and checks the octets on its own, as only an OPEN carries a
version. Every case builds its own octets in memory and reads no capture.

"""

import io
import struct
import unittest

from tests.protocols._versioned_base import SOURCES, FromDataByModel, parse

MARKER = b'\xff' * 16


def msg(type_: 'int', body: 'bytes' = b'') -> 'bytes':
    """A message of ``type_`` carrying ``body`` (RFC 4271, section 4.1)."""
    return MARKER + struct.pack('!HB', 19 + len(body), type_) + body


def open_(version: 'int' = 4) -> 'bytes':
    """An OPEN of ``version`` from AS 65001, of no Optional Parameters (RFC 4271, section 4.2).

    BGP-3 lays its OPEN out alike, the Authentication Code where BGP-4 has its Opt
    Parm Len (RFC 1267, section 4.2).

    """
    return msg(1, bytes((version,)) + struct.pack('!HHIB', 65001, 180, 0x0A000001, 0))


#: A BGP-1 KEEPALIVE of a Hold Time of 0, and an OPEN from AS 65001 over a link of
#: Link Type 2, of a Hold Time of 180 and no Authentication Code (RFC 1105, section 3).
KEEPALIVE_1 = bytes.fromhex('ffff0008' '01040000')
OPEN_1 = bytes.fromhex('ffff000c' '010100b4' 'fde90200')
#: A BGP-2 OPEN from AS 65001, of no Authentication Code (RFC 1163, section 4.2).
OPEN_2 = msg(1, struct.pack('!BHHB', 2, 65001, 180, 0))
#: A BGP-2 or BGP-3 UPDATE of ORIGIN, an AS_PATH of AS 65001 and NEXT_HOP, and the
#: network 192.0.2.0 (RFC 1163 and RFC 1267, section 4.3).
UPDATE_2 = msg(2, struct.pack('!H', 16) + bytes.fromhex('40010100' '400202fde9' '4003040a000001')
               + bytes((192, 0, 2, 0)))


def segment(payload: 'bytes', srcport: 'int', dstport: 'int') -> 'bytes':
    """A TCP segment carrying ``payload``, with no options."""
    return struct.pack('!HHIIBBHHH', srcport, dstport, 1, 0, 5 << 4, 0x18, 65535, 0, 0) + payload


#: A KEEPALIVE, the header alone (RFC 4271, section 4.4).
KEEPALIVE = msg(4)
#: An UPDATE of ORIGIN, an AS_PATH of AS 65001 and NEXT_HOP, and a route to
#: 192.0.2.0/24 (RFC 4271, section 4.3).
UPDATE = msg(2, struct.pack('!HH', 0, 18) + bytes.fromhex('40010100' '4002040201fde9' '4003040a000001')
             + bytes((24, 192, 0, 2)))
#: A NOTIFICATION of Hold Timer Expired (RFC 4271, section 4.5).
NOTIFICATION = msg(3, bytes((4, 0)))
#: A ROUTE-REFRESH of IPv4 unicast (RFC 2918, section 3).
ROUTE_REFRESH = msg(5, bytes.fromhex('00010001'))
#: The fields of the OPEN :func:`open_` builds, but its parameters.
OPEN = {'my_as': 65001, 'hold_time': 180, 'bgp_identifier': 0x0A000001}


class BGPBaseDispatchTests(FromDataByModel, unittest.TestCase):
    """``BGP(...)`` and ``BGP.from_data`` give the member, never the base."""

    BASE = 'pcapkit.protocols.application.bgp.protocol:BGP'
    MEMBERS = {1: 'pcapkit.protocols.application.bgpv1.protocol:BGPv1',
               2: 'pcapkit.protocols.application.bgpv2.protocol:BGPv2',
               3: 'pcapkit.protocols.application.bgpv3.protocol:BGPv3',
               4: 'pcapkit.protocols.application.bgpv4.protocol:BGPv4'}
    OCTETS = {
        'BGP-1 OPEN': (OPEN_1, 1),
        'BGP-1 KEEPALIVE': (KEEPALIVE_1, 1),
        'BGP-2 OPEN': (OPEN_2, 2),
        'BGP-2 UPDATE': (UPDATE_2, 2),
        'BGP-3 OPEN': (open_(3), 3),
        'BGP-3 UPDATE': (UPDATE_2, 3),
        'KEEPALIVE': (KEEPALIVE, 4),
        'OPEN': (open_(), 4),
        'UPDATE': (UPDATE, 4),
        'NOTIFICATION': (NOTIFICATION, 4),
        'ROUTE-REFRESH': (ROUTE_REFRESH, 4),
    }
    BAD_VERSIONS = (0, 5, True, '4', 4.0)
    CUSTOM = (4, 'pcapkit.protocols.application.bgpv4.schema:BGPv4',
              'pcapkit.protocols.application.bgpv4.data:BGPv4', {})
    NOT_A_DATA_MODEL = '^BGP: invalid data: must be a data model of BGPv1, BGPv2, BGPv3 or BGPv4$'

    def cases_from_fields(self) -> 'dict[str, tuple[dict[str, object], int, object]]':
        update_2 = {'path_attributes': [{'type': 1, 'value': {'origin': 0}}, {'type': 2, 'value': {'asns': [65001]}},
                                        {'type': 3, 'value': {'address': '10.0.0.1'}}], 'networks': ['192.0.2.0']}
        return {
            'defaults': ({}, 4, KEEPALIVE),
            'BGP-1 defaults': ({}, 1, KEEPALIVE_1),
            'BGP-1 OPEN': ({'type': 1, 'hold_time': 180, 'message': {'my_as': 65001, 'link_type': 2}}, 1, OPEN_1),
            'BGP-2 defaults': ({}, 2, KEEPALIVE),
            'BGP-3 defaults': ({}, 3, KEEPALIVE),
            'OPEN': ({'type': 1, 'message': OPEN}, 4, open_()),
            'BGP-2 OPEN': ({'type': 1, 'message': {'my_as': 65001, 'hold_time': 180}}, 2, OPEN_2),
            'BGP-3 OPEN': ({'type': 1, 'message': OPEN}, 3, open_(3)),
            'UPDATE': ({'type': 2, 'message': {
                'path_attributes': [{'type': 1, 'value': {'origin': 0}},
                                    {'type': 2, 'value': {'segments': [{'asns': [65001]}]}},
                                    {'type': 3, 'value': {'address': '10.0.0.1'}}],
                'nlri': [{'prefix': '192.0.2.0/24'}]}}, 4, UPDATE),
            'BGP-2 UPDATE': ({'type': 2, 'message': update_2}, 2, UPDATE_2),
            'BGP-3 UPDATE': ({'type': 2, 'message': update_2}, 3, UPDATE_2),
            'NOTIFICATION': ({'type': 3, 'message': {'code': 4}}, 4, NOTIFICATION),
            'BGP-2 NOTIFICATION': ({'type': 3, 'message': {'code': 4}}, 2, NOTIFICATION),
            'BGP-3 NOTIFICATION': ({'type': 3, 'message': {'code': 4}}, 3, NOTIFICATION),
            'ROUTE-REFRESH': ({'type': 5, 'message': {'afi': 1, 'safi': 1}}, 4, ROUTE_REFRESH),
        }

    def versionless_fields(self) -> 'dict[str, dict[str, object]]':
        """Even an OPEN, the one message that carries a version."""
        return {'no fields': {}, 'KEEPALIVE': {'type': 4}, 'OPEN': {'type': 1, 'message': OPEN},
                'BGP-2 OPEN': {'type': 1, 'message': {'my_as': 65001, 'hold_time': 180}},
                'BGP-1 OPEN': {'type': 1, 'hold_time': 180, 'message': {'my_as': 65001}}}

    def foreign_fields(self) -> 'dict[int, dict[str, object]]':
        """``hold_time``, which an OPEN carries in its message rather than its header from BGP-2 on."""
        return {version: {'hold_time': 180} for version in self.MEMBERS if version != 1}

    def test_octets_give_the_member_of_their_version(self) -> None:
        """A BGP-1 header's Version, an OPEN's, else a context's, else 4; and so does each message after it."""
        from pcapkit.protocols.application.bgp.protocol import BGPContext

        base = self.base()
        for label, (octets, version) in self.OCTETS.items():
            member = self.member(version)
            given = [{'version': version}, {'context': BGPContext(version=version)}]
            if version in (1, 4) or octets[18] == 1:
                given.append({})
            for raw in (octets, octets + (KEEPALIVE_1 if version == 1 else KEEPALIVE)):
                direct = member(raw)
                for source in SOURCES:
                    for kwargs in given:
                        with self.subTest(octets=label, chained=raw != octets, source=source, **kwargs):
                            layer = parse(base, raw, source, **kwargs)
                            self.assertIs(type(layer), member)
                            self.assertIsInstance(layer, base)
                            self.assertEqual((layer.data, str(layer.protochain)), (raw, str(direct.protochain)))
                            if raw != octets:
                                self.assertIs(type(layer.payload), member)

    def test_an_open_of_another_version_is_the_member_s_refusal(self) -> None:
        """One of no member's Version is the base's; one another member's, that member's (section 6.2)."""
        from pcapkit.utilities.exceptions import ProtocolError

        base = self.base()
        for version in (1, 5):
            with self.subTest(open_version=version):
                with self.assertRaisesRegex(ProtocolError, rf'^BGP: invalid version: {version}$'):
                    base(open_(version))
        for octets, version in ((OPEN_2, 2), (open_(3), 3), (open_(), 4)):
            for other in self.others(version):
                with self.subTest(open_version=version, version=other):
                    # NOTE: BGP-1 reads the Length at the third octet, inside a later Marker.
                    refusal = (rf'^BGP-1: length 65535 past the {len(octets)} octet\(s\) on the wire' if other == 1
                               else rf'^BGP-{other}: \[Type 1\] '
                               + ('invalid length: 25' if version == 2 else f'unsupported version: {version}'))
                    with self.assertRaisesRegex(ProtocolError, refusal + '$'):
                        base(octets, version=other)

    def test_the_class_call_constructs_as_from_fields_does(self) -> None:
        """Keywords alone construct, the base the member ``version`` names (#3081).

        A member builds without the keyword, and :obj:`None` is a parse of no
        octets, refused.

        """
        from pcapkit.protocols.application.bgp.protocol import BGP
        from pcapkit.utilities.exceptions import ProtocolError

        for version in self.MEMBERS:
            member = self.member(version)
            for layer in (BGP(version=version), member(), member(version=version)):
                self.assertIs(type(layer), member)
                self.assertEqual(layer.data, KEEPALIVE_1 if version == 1 else KEEPALIVE)
        self.assertEqual(BGP(version=4, type=5, message={'afi': 1, 'safi': 1}).data, ROUTE_REFRESH)
        with self.assertRaisesRegex(ProtocolError, f'^BGP: no version to build with; pass {self.versions}$'):
            BGP(type=4)
        for cls in (BGP, *(self.member(version) for version in self.MEMBERS)):
            with self.subTest(cls=cls.__name__), self.assertRaisesRegex(
                    TypeError, rf'^{cls.__name__}: nothing to parse; build one with {cls.__name__}\.from_fields\(\)$'):
                cls(None)  # type: ignore[arg-type]

    def test_an_empty_packet_names_no_member(self) -> None:
        """Whatever a context names, and within a ``length`` of 0 too (#3948)."""
        from pcapkit.protocols.application.bgp.protocol import BGPContext
        from pcapkit.utilities.exceptions import ProtocolError

        base = self.base()
        for version in (None, *self.MEMBERS):
            kwargs = {} if version is None else {'context': BGPContext(version=version)}
            for label, args in (('empty octets', (b'',)), ('an empty stream', (io.BytesIO(),)),
                                ('a length of 0', (KEEPALIVE, 0)), ('a stream of a length of 0',
                                                                    (io.BytesIO(KEEPALIVE), 0))):
                with self.subTest(context=version, octets=label), self.assertRaisesRegex(
                        ProtocolError, '^BGP: an empty packet names no member$'):
                    base(*args, **kwargs)

    def test_the_base_reads_its_version_from_the_head_alone(self) -> None:
        """On the shared base, up to an OPEN's Version within ``length``, the stream left in place (#3945).

        A shorter message, a KEEPALIVE or a BGP-1 one, still names its member.

        """
        from pcapkit.protocols.application.bgp.protocol import BGP
        from pcapkit.protocols.family import VersionedBase

        self.assertTrue(issubclass(BGP, VersionedBase))
        self.assertIs(BGP._family_base(), BGP)  # pylint: disable=protected-access
        octets = OPEN_2 + KEEPALIVE
        stream = io.BytesIO(octets)
        self.assertEqual(BGP._peek(stream, None), octets[:20])  # pylint: disable=protected-access
        self.assertEqual(BGP._peek(stream, len(octets)), octets[:20])  # pylint: disable=protected-access
        self.assertEqual(BGP._peek(stream, 3), octets[:3])  # pylint: disable=protected-access
        self.assertEqual(stream.tell(), 0)
        for raw, member in ((KEEPALIVE, 4), (KEEPALIVE_1, 1)):
            with self.subTest(octets=raw.hex()):
                self.assertIs(type(BGP(io.BytesIO(raw + bytes(20)), len(raw))), self.member(member))

    def test_tcp_port_179_gives_the_member(self) -> None:
        """As the receiver's port or the sender's (RFC 4271, section 8.2.1), through the base TCP binds."""
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4
        from pcapkit.protocols.transport.tcp.protocol import TCP

        for ports in ((40000, 179), (179, 40000)):
            with self.subTest(ports=ports):
                tcp = TCP(segment(KEEPALIVE + UPDATE, *ports))
                layer = tcp.payload
                self.assertEqual((type(layer), type(layer.payload)), (BGPv4, BGPv4))
                self.assertEqual(str(tcp.protochain), 'TCP:BGP-4:BGP-4')
                self.assertTrue('BGP' in tcp and 'BGP-4' in tcp and 'BGPv4' in tcp)
                self.assertEqual((layer == 'BGP-4', layer == 'BGP'), (True, False))
                self.assertEqual(TCP.from_data(tcp.info).data, tcp.data)

    def test_a_context_reaches_the_member(self) -> None:
        """Given to the base on its own, or keyed by the member's ``id()``, which the context names."""
        from pcapkit.protocols.application.bgp.protocol import BGP, BGPContext

        # an AS_PATH both AS number widths lay out, two segments or one (RFC 6793, section 4)
        either = bytes.fromhex('40010100' '40020a0202fde9fdea0201fdeb' '4003040a000001')
        raw = msg(2, struct.pack('!HH', 0, len(either)) + either + bytes((24, 192, 0, 2)))
        self.assertEqual(BGPContext.protocol(), BGP.id())
        for four, width in ((False, 2), (True, 4)):
            context = BGPContext(four_octet_as=four)
            for given in (context, {'BGP-4': context}, [context]):
                with self.subTest(four_octet_as=four, given=type(given).__name__):
                    layer = BGP(raw, context=given)
                    self.assertEqual(layer.info.message.path_attributes[1].value.asn_length, width)
                    self.assertEqual(BGP.from_data(layer.info, context=given).data, raw)


if __name__ == '__main__':
    unittest.main()
