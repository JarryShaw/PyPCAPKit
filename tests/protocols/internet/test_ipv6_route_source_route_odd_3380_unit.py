# -*- coding: utf-8 -*-
"""An IPv6 Source Route header of an odd Hdr Ext Len keeps its trailing octets (GitHub issue #3380).

RFC 2460 section 4.4 has a Type 0 Routing header's Hdr Ext Len two times its number of
addresses, so an odd one leaves eight octets past the whole addresses, kept as
``padding``: unset, it warns on a parse, reads on, rebuilds byte-exactly and is refused on
a construction (#3234). ``wireshark`` is as unset, as ``dissect_routing6_rt0`` flags it with
``ei_ipv6_routing_invalid_length`` and reads on (#3316); ``dpkt`` reads and builds it
silently, as DPKT 1.9.8's ``IP6RoutingHeader.unpack`` reads ``Hdr Ext Len // 2``
addresses and steps over the header; ``scapy`` reads them as Scapy 2.8.0's
``IP6ListField.getfield`` does, leaving the eight octets past them to the next layer. A
capture cut before Routing Type reads it as 0, so the rule is not checked there. Every
case builds its own octets, so this is the unit tier.

"""
from __future__ import annotations

import contextlib
import importlib.util
import re
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class
from tests.foundation import _roundtrip as wire

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): one rule of one protocol, case by case.
__tier__ = 'LATEST'

#: Whether DPKT and Scapy are installed, for the tests checking each engine itself.
HAS_DPKT = importlib.util.find_spec('dpkt') is not None
HAS_SCAPY = importlib.util.find_spec('scapy') is not None

#: A TCP segment of 20 octets.
TCP = wire.tcp(b'', seq=1, ack=1)

#: Odd Hdr Ext Len values, the largest included.
ODD = (1, 3, 5, 255)


def source_route(hdr_ext_len: int) -> bytes:
    """A Source Route header, next header TCP, Segments Left at most ``n``, its data counting up."""
    return (bytes([6, hdr_ext_len, 0, min(hdr_ext_len // 2, 2)]) + bytes(4)
            + bytes(i % 256 for i in range(1, 8 * hdr_ext_len + 1)))


def odd(hdr_ext_len: int) -> str:
    """What an odd Hdr Ext Len is warned of or refused."""
    return f'IPv6-Route: [TypeNo 0] invalid format: Hdr Ext Len {hdr_ext_len} is odd'


@contextlib.contextmanager
def mimic(value: 'Optional[str]') -> 'Iterator[None]':
    """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
    from pcapkit.utilities import config

    with mock.patch.object(config, 'MIMIC', value):
        yield


@contextlib.contextmanager
def reported() -> 'Iterator[list[str]]':
    """Collect what the block warns of."""
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        messages = []  # type: list[str]
        yield messages
    messages.extend(str(item.message) for item in caught)


def read(cls: 'Any', data: bytes) -> 'tuple[Any, list[str], bytes, list[str]]':
    """Parse ``data`` as ``cls`` and rebuild it, each with what it warned of."""
    with reported() as parsed:
        proto = cls(data)
    with reported() as rebuilt:
        octets = cls.from_data(proto.info).data
    return proto, parsed, octets, rebuilt


def construct(route: bytes) -> 'tuple[Any, list[str]]':
    """Construct ``route`` from its fields and octets, with what it warned of."""
    from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

    with reported() as made:
        built = IPv6_Route.from_fields(next=6, type=0, seg_left=route[3], data=route[4:], payload=TCP)
    return built, made


class SourceRouteOddHdrExtLenTests(unittest.TestCase):
    """Each value's parse, rebuild and construction of an odd Source Route header."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_a_parse_keeps_the_octets_past_the_addresses(self) -> None:
        from ipaddress import IPv6Address

        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        for length in ODD:
            route = source_route(length)
            with self.subTest(hdr_ext_len=length), mimic(None):
                proto, parsed, octets, rebuilt = read(IPv6_Route, route + TCP)
                self.assertEqual((parsed, rebuilt), ([odd(length)], [odd(length)]))
                self.assertEqual(octets.hex(), (route + TCP).hex())
                # RFC 2460 section 4.4: ``Hdr Ext Len // 2`` whole addresses, then the last eight octets
                self.assertEqual(proto.info.ip, tuple(IPv6Address(route[8 + 16 * index:24 + 16 * index])
                                                      for index in range(length // 2)))
                self.assertEqual(proto.info.padding, route[-8:])
                self.assertEqual((proto.info.length, str(proto.protochain)), (8 + 8 * length, 'IPv6-Route:TCP'))

    def test_under_ipv6_it_reads_on(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for length in ODD:
            data = wire.ipv6(source_route(length) + TCP, nxt=43)
            with self.subTest(hdr_ext_len=length), mimic(None):
                with self.assertNoLogs('pcapkit', level='ERROR'):
                    proto, parsed, octets, _ = read(IPv6, data)
                self.assertEqual((str(proto.protochain), parsed), ('IPv6:IPv6-Route:TCP', [odd(length)]))
                self.assertEqual(octets.hex(), data.hex())

    def test_a_construction_is_refused(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.utilities.exceptions import FieldValueError, ProtocolError

        for value in (None, 'wireshark'):
            for length in ODD:
                with self.subTest(mimic=value, hdr_ext_len=length, data='octets'), mimic(value):
                    with self.assertRaisesRegex(ProtocolError, f'^{re.escape(odd(length))}$') as context:
                        construct(source_route(length))
                    self.assertNotIsInstance(context.exception, FieldValueError)
            with self.subTest(mimic=value, data='fields'), mimic(value):
                with self.assertRaisesRegex(ProtocolError, f'^{re.escape(odd(3))}$'):
                    IPv6_Route.from_fields(next=6, type=0, seg_left=1, payload=TCP,
                                           data={'ip': ['2001:db8::1'], 'padding': b'\xaa' * 8})

    def test_wireshark_is_as_unset(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        for length in ODD:
            data = source_route(length) + TCP
            with self.subTest(hdr_ext_len=length), mimic('wireshark'):
                proto, parsed, octets, rebuilt = read(IPv6_Route, data)
                self.assertEqual((parsed, rebuilt, octets.hex()), ([odd(length)], [odd(length)], data.hex()))
                self.assertEqual(proto.info.padding, data[-28:-20])

    def test_dpkt_reads_and_builds_it_silently(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        for length in ODD:
            route = source_route(length)
            with self.subTest(hdr_ext_len=length), mimic('dpkt'):
                proto, parsed, octets, rebuilt = read(IPv6_Route, route + TCP)
                built, made = construct(route)
                self.assertEqual((parsed, rebuilt, made), ([], [], []))
                # DPKT's rebuild drops the eight octets, which a rebuild here keeps
                self.assertEqual((octets.hex(), built.data.hex()), ((route + TCP).hex(), (route + TCP).hex()))
                self.assertEqual((proto.info.padding, built.info.padding), (route[-8:], route[-8:]))
        with mimic('dpkt'), reported() as made:
            built = IPv6_Route.from_fields(next=6, type=0, seg_left=1, payload=TCP,
                                           data={'ip': ['2001:db8::1'], 'padding': b'\xaa' * 8})
        self.assertEqual((made, built.info.length, built.info.padding), ([], 32, b'\xaa' * 8))

    @unittest.skipUnless(HAS_DPKT, 'dpkt not installed')
    def test_the_installed_dpkt_agrees(self) -> None:
        from dpkt.ip6 import IP6RoutingHeader

        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        for length in ODD:
            route = source_route(length)
            with self.subTest(hdr_ext_len=length), mimic('dpkt'):
                theirs, ours = IP6RoutingHeader(route + TCP), IPv6_Route(route + TCP).info
                self.assertEqual((theirs.addresses, theirs.length), ([ip.packed for ip in ours.ip], ours.length))
                self.assertEqual(bytes(theirs).hex(), route[:-8].hex())

    def test_scapy_hands_the_octets_past_the_addresses_on(self) -> None:
        from ipaddress import IPv6Address

        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        # as Scapy 2.8.0's IPv6ExtHdrRouting: ``Hdr Ext Len // 2`` addresses, the eight octets
        # past them read by the next layer, all silently
        for length in ODD:
            route = source_route(length)
            data = route + TCP
            with self.subTest(hdr_ext_len=length), mimic('scapy'):
                proto, parsed, octets, rebuilt = read(IPv6_Route, data)
                built, made = construct(route)
                self.assertEqual((parsed, rebuilt, made), ([], [], []))
                self.assertEqual((octets.hex(), built.data.hex()), (data.hex(), data.hex()))
                self.assertEqual(proto.info.ip, tuple(IPv6Address(route[8 + 16 * index:24 + 16 * index])
                                                      for index in range(length // 2)))
                self.assertNotIn('padding', proto.info)
                self.assertEqual((proto.length, proto.info.length), (8 * length, 8 + 8 * length))
                self.assertEqual(proto.payload.data.hex(), (route[-8:] + TCP).hex())

                packet = wire.ipv6(data, nxt=43)
                ipv6, parsed, octets, rebuilt = read(IPv6, packet)
                self.assertEqual((parsed, rebuilt, octets.hex()), ([], [], packet.hex()))
                layer, = (ext for _, ext in ipv6.extension_headers.items(multi=True))
                self.assertEqual((layer.length, str(ipv6.protochain)), (8 * length, 'IPv6:IPv6-Route:TCP'))

    @unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
    def test_the_installed_scapy_agrees(self) -> None:
        from scapy.layers.inet6 import IPv6, IPv6ExtHdrRouting

        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        # Scapy 2.8.0's dissection, against this one under the mimic
        for length in ODD:
            data = source_route(length) + TCP
            with self.subTest(hdr_ext_len=length), mimic('scapy'):
                theirs = IPv6ExtHdrRouting(data)
                with reported():
                    ours = IPv6_Route(data)
                self.assertEqual(theirs.addresses, [str(ip) for ip in ours.info.ip])
                self.assertEqual(len(bytes(theirs)) - len(bytes(theirs.payload)), ours.length)
                self.assertEqual(bytes(theirs.payload).hex(), ours.payload.data.hex())
                self.assertIs(type(IPv6(wire.ipv6(data, nxt=43)).payload), IPv6ExtHdrRouting)

    def test_a_cut_routing_type_is_not_checked(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        # a cut before Routing Type reads it, and one before Hdr Ext Len that, as 0
        for value in (None, 'wireshark', 'dpkt'):
            for length in ODD:
                for cut in (1, 2):
                    data = source_route(length)[:cut]
                    with self.subTest(mimic=value, hdr_ext_len=length, cut=cut), mimic(value):
                        proto, parsed, octets, rebuilt = read(IPv6_Route, data)
                        self.assertEqual((parsed, rebuilt, octets.hex()), ([], [], data.hex()))
                        self.assertEqual(proto.info.get('__short_read__'), (('length', 'type')[cut - 1], 0))

    def test_a_cut_past_routing_type_is_checked_and_round_trips(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        route = source_route(3)
        for cut in range(3, len(route)):
            data = route[:cut]
            with self.subTest(cut=cut), mimic(None):
                proto, parsed, octets, rebuilt = read(IPv6_Route, data)
                self.assertEqual((parsed, rebuilt, octets.hex()), ([odd(3)], [odd(3)], data.hex()))
                with reported():
                    self.assertEqual(IPv6_Route.from_data(proto.info).info, proto.info)
                self.assertEqual(proto.info.get('padding', b''), route[24:cut])

    def test_an_even_one_is_the_control(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        for value in (None, 'wireshark', 'dpkt', 'scapy'):
            for length in (0, 2, 4):
                route = source_route(length)
                with self.subTest(mimic=value, hdr_ext_len=length), mimic(value):
                    proto, parsed, octets, rebuilt = read(IPv6_Route, route + TCP)
                    built, made = construct(route)
                    self.assertEqual((parsed, rebuilt, made), ([], [], []))
                    self.assertEqual((octets.hex(), built.data.hex()), ((route + TCP).hex(), (route + TCP).hex()))
                    self.assertNotIn('padding', proto.info)

    def test_padding_must_be_bytes(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.utilities.exceptions import ProtocolError

        with self.assertRaisesRegex(ProtocolError, r"^IPv6-Route: invalid padding: must be bytes, not 'x'$"):
            IPv6_Route.from_fields(next=6, type=0, data={'ip': [], 'padding': 'x'})

    def test_padding_must_be_empty_or_eight_octets(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.utilities.exceptions import ProtocolError

        # a parse reads eight octets past the addresses or none; another length declares a Hdr Ext
        # Len its octets do not fill, or reads back as an address
        def make(size: int) -> 'Any':
            return IPv6_Route.from_fields(next=59, type=0, seg_left=1,
                                          data={'ip': ['::1'], 'padding': b'\xaa' * size})

        for value in (None, 'wireshark', 'dpkt', 'scapy'):
            for size in (1, 3, 4, 12, 16):
                with self.subTest(mimic=value, size=size), mimic(value), reported():
                    with self.assertRaisesRegex(ProtocolError, f'^IPv6-Route: invalid padding: must be empty or 8 '
                                                               f'octets, not {size}$'):
                        make(size)
            with self.subTest(mimic=value, size=0), mimic(value), reported() as made:
                self.assertEqual((make(0).data.hex(), made), ((bytes([59, 2, 0, 1]) + bytes(4)
                                                               + bytes(15) + b'\x01').hex(), []))
            with self.subTest(mimic=value, size=8), mimic(value), reported():
                if value in (None, 'wireshark'):
                    with self.assertRaisesRegex(ProtocolError, f'^{re.escape(odd(3))}$'):
                        make(8)
                else:
                    self.assertEqual(make(8).data[-8:], b'\xaa' * 8)


class PseudoHeaderWalkTests(unittest.TestCase):
    """The IPv6 pseudo-header takes no final destination from an odd Source Route header (#3439)."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def pseudo(self, route: bytes, **kwargs: 'Any') -> 'Any':
        """The pseudo-header of an IPv6 packet carrying ``route`` and a TCP segment."""
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo

        with reported():
            ip = IPv6(wire.ipv6(route + TCP, nxt=43))
        self.assertEqual(str(ip.protochain), 'IPv6:IPv6-Route:TCP')
        return IP_Pseudo.from_fields(ip=ip, **kwargs)

    def test_the_last_whole_address_is_no_final_destination(self) -> None:
        from ipaddress import IPv6Address

        from pcapkit.utilities.exceptions import ProtocolError

        # RFC 8200 section 8.1 takes the final destination from the last address, of which the
        # eight octets past the whole ones are a cut (#3439)
        for value in (None, 'wireshark', 'dpkt'):
            for length in ODD[1:]:
                route = source_route(length)
                with self.subTest(mimic=value, hdr_ext_len=length), mimic(value):
                    with self.assertRaisesRegex(ProtocolError, r'^IP_Pseudo: final destination of Routing type 0 '
                                                               r'not parsed; give dst$'):
                        self.pseudo(route)
                    pseudo = self.pseudo(route, dst='2001:db8::99')
                    # source, given destination, upper-layer length 20, three zeros, Next Header TCP
                    expected = wire.IPV6_A + IPv6Address('2001:db8::99').packed + bytes([0, 0, 0, 20, 0, 0, 0, 6])
                    self.assertEqual(pseudo.data.hex(), expected.hex())

    def test_with_no_whole_address_it_is_to_be_given(self) -> None:
        from ipaddress import IPv6Address

        from pcapkit.utilities.exceptions import ProtocolError

        # as for an even Hdr Ext Len of 0 with a segment left
        for length in (0, 1):
            route = bytes([6, length, 0, 1]) + bytes(4 + 8 * length)
            with self.subTest(hdr_ext_len=length):
                with self.assertRaisesRegex(ProtocolError, r'^IP_Pseudo: final destination of Routing type 0 '
                                                           r'not parsed; give dst$'):
                    self.pseudo(route)
                self.assertEqual(self.pseudo(route, dst='2001:db8::99').dst, IPv6Address('2001:db8::99'))

    def test_with_no_segment_left_it_is_the_header_destination(self) -> None:
        from ipaddress import IPv6Address

        route = bytes([6, 3, 0, 0]) + source_route(3)[4:]
        self.assertEqual(self.pseudo(route).dst, IPv6Address(wire.IPV6_B))


if __name__ == '__main__':
    unittest.main()
