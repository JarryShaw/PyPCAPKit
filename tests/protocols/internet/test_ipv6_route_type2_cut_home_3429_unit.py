# -*- coding: utf-8 -*-
"""A Type 2 Routing header cutting its home address gives the IP pseudo-header no destination (GitHub issue #3429).

RFC 6275 section 6.4.1 fixes a Type 2 header's Hdr Ext Len at 2, and RFC 8200 section 8.1
takes the pseudo-header destination from the Routing header's last address. Under 2, or
under 1 where Scapy 2.8.0 hands its last 8 octets on, the home address is the routing data's
short read: the info records it, so ``IP_Pseudo`` takes no final destination from a header
with segments left, rather than the zeros the read filled it in with. The parse and its
byte-exact rebuild are otherwise unchanged, and ``wireshark`` refuses such a header. Neither
dpkt's nor Scapy's pseudo-header derivation is followed. Every case builds its own octets,
so this is the unit tier.

"""
from __future__ import annotations

import contextlib
import importlib.util
import ipaddress
import re
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class, skip_unless_pinned
from tests.foundation import _roundtrip as wire

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): one rule of one protocol, case by case.
__tier__ = 'LATEST'

#: Whether Scapy and dpkt are installed, for the tests checking them themselves.
HAS_SCAPY = importlib.util.find_spec('scapy') is not None
HAS_DPKT = importlib.util.find_spec('dpkt') is not None

#: A TCP segment of 20 octets, its checksum zero.
TCP = wire.tcp(b'', seq=1, ack=1)
#: A home address.
HOME = bytes.fromhex('20010db8000000000000000000000009')
#: The values that read such a header on.
READ_ON = (None, 'dpkt', 'scapy')
#: What the pseudo-header refuses a home address not held with.
NO_FINAL = '^IP_Pseudo: final destination of Routing type 2 not parsed; give dst$'
#: What it refuses an unparsed Routing header with.
NOT_PARSED = '^IP_Pseudo: Routing header of IPv6 not parsed; give dst$'


def type2(hdr_ext_len: int, seg_left: int = 1, home: bytes = HOME) -> bytes:
    """A Type 2 Routing header, next header TCP, its home address cut by ``hdr_ext_len`` or then padding."""
    return bytes([6, hdr_ext_len, 2, seg_left]) + bytes(4) + (home + b'\xab' * (8 * hdr_ext_len))[:8 * hdr_ext_len]


def held(value: 'Optional[str]', hdr_ext_len: int) -> int:
    """Octets of the home address the routing data holds: Scapy hands an odd header's last 8 on."""
    return 0 if value == 'scapy' else 8 * hdr_ext_len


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


def parse(data: bytes) -> 'Any':
    """Parse ``data`` as IPv6, quietly."""
    from pcapkit.protocols.internet.ipv6.protocol import IPv6

    with reported():
        return IPv6(data)


def tcp_checksum(dst: bytes, segment: bytes) -> bytes:
    """``segment`` with its checksum over the IPv6 pseudo-header to ``dst`` (RFC 8200 section 8.1)."""
    pseudo = wire.IPV6_A + dst + len(segment).to_bytes(4, 'big') + bytes([0, 0, 0, 6])
    zeroed = segment[:16] + bytes(2) + segment[18:]
    return segment[:16] + wire.checksum(pseudo + zeroed).to_bytes(2, 'big') + segment[18:]


class CutHomeAddressTests(unittest.TestCase):
    """The pseudo-header takes no final destination from a home address its Hdr Ext Len cuts."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_it_takes_no_final_destination(self) -> None:
        from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo
        from pcapkit.utilities.exceptions import ProtocolError

        # the zeros past the octets held were taken as the address
        for value in READ_ON:
            for hdr_ext_len in (0, 1):
                for seg_left in (1, 2):
                    with self.subTest(mimic=value, hdr_ext_len=hdr_ext_len, seg_left=seg_left), mimic(value):
                        ip = parse(wire.ipv6(type2(hdr_ext_len, seg_left) + TCP, nxt=43))
                        with self.assertRaisesRegex(ProtocolError, NO_FINAL):
                            IP_Pseudo.from_fields(ip=ip)

    def test_behind_another_routing_header_too(self) -> None:
        from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo
        from pcapkit.utilities.exceptions import ProtocolError

        # a Source Route header ahead of it names an address of its own
        outer = bytes([43, 2, 0, 1]) + bytes(4) + bytes.fromhex('20010db80000000000000000000000aa')
        for value in READ_ON:
            for hdr_ext_len in (0, 1):
                with self.subTest(mimic=value, hdr_ext_len=hdr_ext_len), mimic(value):
                    ip = parse(wire.ipv6(outer + type2(hdr_ext_len) + TCP, nxt=43))
                    self.assertEqual(str(ip.protochain).split(':')[:3], ['IPv6', 'IPv6-Route', 'IPv6-Route'])
                    with self.assertRaisesRegex(ProtocolError, NO_FINAL):
                        IP_Pseudo.from_fields(ip=ip)

    def test_a_whole_home_address_is_the_final_destination(self) -> None:
        from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo

        for value in (*READ_ON, 'wireshark'):
            for hdr_ext_len in (2, 3, 4):
                with self.subTest(mimic=value, hdr_ext_len=hdr_ext_len), mimic(value):
                    ip = parse(wire.ipv6(type2(hdr_ext_len) + TCP, nxt=43))
                    self.assertEqual(IP_Pseudo.from_fields(ip=ip).dst, ipaddress.IPv6Address(HOME))

    def test_with_no_segments_left_it_is_the_ipv6_destination(self) -> None:
        from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo

        # RFC 8200 section 8.1: at the recipient it is in the IPv6 header, so nothing is missing
        for value in READ_ON:
            for hdr_ext_len in (0, 1):
                with self.subTest(mimic=value, hdr_ext_len=hdr_ext_len), mimic(value):
                    ip = parse(wire.ipv6(type2(hdr_ext_len, seg_left=0) + TCP, nxt=43))
                    self.assertEqual(IP_Pseudo.from_fields(ip=ip).dst, ipaddress.IPv6Address(wire.IPV6_B))

    def test_a_given_destination_is_taken(self) -> None:
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo

        # the header is walked past, so the upper layer and its length are still found
        given = ipaddress.IPv6Address('2001:db8::77')
        for value in READ_ON:
            for hdr_ext_len in (0, 1):
                with self.subTest(mimic=value, hdr_ext_len=hdr_ext_len), mimic(value):
                    ip = parse(wire.ipv6(type2(hdr_ext_len) + TCP, nxt=43))
                    pseudo = IP_Pseudo.from_fields(ip=ip, dst=given)
                    route = 8 if value == 'scapy' else 8 + 8 * hdr_ext_len
                    self.assertEqual((pseudo.dst, pseudo.protocol, pseudo.info.len),
                                     (given, TransType.TCP, 8 + 8 * hdr_ext_len + len(TCP) - route))

    def test_wireshark_refuses_the_header(self) -> None:
        from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo
        from pcapkit.utilities.exceptions import ProtocolError

        for hdr_ext_len in (0, 1):
            with self.subTest(hdr_ext_len=hdr_ext_len), mimic('wireshark'):
                ip = parse(wire.ipv6(type2(hdr_ext_len) + TCP, nxt=43))
                self.assertEqual(str(ip.protochain), 'IPv6:IPv6_Route')
                with self.assertRaisesRegex(ProtocolError, NOT_PARSED):
                    IP_Pseudo.from_fields(ip=ip)


class ShortReadTests(unittest.TestCase):
    """The info records the routing data's short read, and the rebuild is unchanged."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_the_info_records_it(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        for value in READ_ON:
            for hdr_ext_len in (0, 1):
                data = type2(hdr_ext_len) + TCP
                with self.subTest(mimic=value, hdr_ext_len=hdr_ext_len), mimic(value), reported():
                    info = IPv6_Route(data).info
                    ext, = (header.info for _, header in parse(wire.ipv6(data, nxt=43)).extension_headers.items(
                        multi=True))
                    expected = (('ip', held(value, hdr_ext_len)), len(data))
                    self.assertEqual((info.get('__short_read__'), info.get('__short_width__')), expected)
                    self.assertEqual(ext.get('__short_read__'), expected[0])

    def test_a_capture_cut_keeps_the_header_record(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        # the capture ends inside the routing data, which the header records itself
        for value in (None, 'dpkt'):
            with self.subTest(mimic=value), mimic(value), reported():
                info = IPv6_Route(type2(1)[:12]).info
                self.assertEqual(info.get('__short_read__'), ('data', 8))

    def test_a_whole_home_address_records_nothing(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        for value in (*READ_ON, 'wireshark'):
            for hdr_ext_len in (2, 3):
                with self.subTest(mimic=value, hdr_ext_len=hdr_ext_len), mimic(value), reported():
                    info = IPv6_Route(type2(hdr_ext_len) + TCP).info
                    self.assertEqual((info.get('__short_read__'), info.get('__short_width__')), (None, None))

    def test_the_rebuild_is_byte_exact(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        for value in READ_ON:
            for hdr_ext_len in (0, 1):
                data = type2(hdr_ext_len) + TCP
                with self.subTest(mimic=value, hdr_ext_len=hdr_ext_len), mimic(value):
                    with reported() as parsed:
                        proto = IPv6_Route(data)
                    with reported() as rebuilt:
                        again = IPv6_Route.from_data(proto.info)
                    with reported():
                        octets = IPv6_Route.from_data(proto.info.to_dict()).data
                    self.assertEqual((again.data.hex(), octets.hex(), rebuilt), (data.hex(), data.hex(), parsed))
                    self.assertEqual((again.info, again.length), (proto.info, proto.length))
                    self.assertEqual(again.payload.data.hex(), proto.payload.data.hex())
                    packet = wire.ipv6(data, nxt=43)
                    with reported():
                        self.assertEqual(IPv6.from_data(IPv6(packet).info).data.hex(), packet.hex())

    def test_scapy_reads_and_rebuilds_it_silently(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        # the rebuild is handed the routing data's record, which is no cut of the odd header
        for hdr_ext_len in (0, 1):
            with self.subTest(hdr_ext_len=hdr_ext_len), mimic('scapy'):
                with reported() as parsed:
                    proto = IPv6_Route(type2(hdr_ext_len) + TCP)
                with reported() as rebuilt:
                    IPv6_Route.from_data(proto.info)
                self.assertEqual((parsed, rebuilt), ([], []))


class ChecksumTests(unittest.TestCase):
    """A checksum behind such a header has no pseudo-header, on a parse or a construction."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_a_parse_verifies_none(self) -> None:
        from pcapkit.corekit.checksum.internet import ChecksumStatus
        from pcapkit.utilities import config

        # computed over the zeros that filled the home address in, which verified
        for value in READ_ON:
            for hdr_ext_len in (0, 1):
                filled = (HOME[:held(value, hdr_ext_len)]).ljust(16, b'\x00')
                packet = wire.ipv6(type2(hdr_ext_len) + tcp_checksum(filled, TCP), nxt=43)
                with self.subTest(mimic=value, hdr_ext_len=hdr_ext_len), mimic(value), \
                        mock.patch.object(config, 'CHECKSUM_VERIFY', True):
                    ip = parse(packet)
                    if value == 'scapy' and hdr_ext_len:
                        # the next layer starts with the eight octets handed on
                        continue
                    self.assertEqual(ip.payload.info.checksum_status, ChecksumStatus.NO_PSEUDO_HEADER)

    def test_with_no_segments_left_a_parse_verifies_it(self) -> None:
        from pcapkit.corekit.checksum.internet import ChecksumStatus
        from pcapkit.utilities import config

        for value in READ_ON:
            packet = wire.ipv6(type2(0, seg_left=0) + tcp_checksum(wire.IPV6_B, TCP), nxt=43)
            with self.subTest(mimic=value), mimic(value), mock.patch.object(config, 'CHECKSUM_VERIFY', True):
                self.assertEqual(parse(packet).payload.info.checksum_status, ChecksumStatus.VALID)

    def test_a_construction_leaves_it_pending(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.protocols.transport.tcp.protocol import TCP as Proto_TCP

        # dpkt and Scapy build such a header; one with no segments left computes over the IPv6 destination,
        # but where Scapy hands an odd header's last 8 octets on, which leaves the segment built unparsed
        for value in ('dpkt', 'scapy'):
            for hdr_ext_len in (0, 1):
                for seg_left in (0, 1):
                    with self.subTest(mimic=value, hdr_ext_len=hdr_ext_len, seg_left=seg_left), mimic(value):
                        segment = Proto_TCP.from_fields(srcport=1, dstport=2, payload=b'hi')
                        route = IPv6_Route.from_fields(next=6, type=2, seg_left=seg_left,
                                                       data=bytes(4) + HOME[:8 * hdr_ext_len], payload=segment)
                        made = IPv6.from_fields(next=43, src=wire.IPV6_A, dst=wire.IPV6_B, payload=route).data
                        upper = made[48 + 8 * hdr_ext_len:]
                        pending = seg_left or (value == 'scapy' and hdr_ext_len)
                        expected = upper[:16] + bytes(2) + upper[18:] if pending else tcp_checksum(wire.IPV6_B, upper)
                        self.assertEqual(upper.hex(), expected.hex())


class TheEnginesTests(unittest.TestCase):
    """dpkt and Scapy derive the pseudo-header otherwise, as the Mimic Mode rows say."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    @unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
    def test_scapy_falls_back_to_the_ipv6_destination(self) -> None:
        from scapy import VERSION
        from scapy.layers.inet import TCP as Scapy_TCP
        from scapy.layers.inet6 import IPv6 as Scapy_IPv6
        from scapy.layers.inet6 import in6_pseudoheader

        from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo

        skip_unless_pinned(self, 'scapy', VERSION)
        for hdr_ext_len, dst in ((0, wire.IPV6_B), (1, wire.IPV6_B), (2, HOME)):
            with self.subTest(hdr_ext_len=hdr_ext_len):
                theirs = Scapy_IPv6(wire.ipv6(type2(hdr_ext_len) + TCP, nxt=43))
                pseudo = in6_pseudoheader(6, theirs[Scapy_TCP], len(TCP))
                self.assertEqual(ipaddress.IPv6Address(pseudo.dst), ipaddress.IPv6Address(dst))

        # an RPL header's last 16 octets, CmprI and CmprE 8, are two compressed addresses, not one
        rpl = bytes([6, 2, 3, 2, 0x88, 0, 0, 0]) + bytes(7) + b'\xaa' + bytes(7) + b'\xbb'
        packet = wire.ipv6(rpl + TCP, nxt=43)
        theirs = Scapy_IPv6(packet)
        pseudo = in6_pseudoheader(6, theirs[Scapy_TCP], len(TCP))
        with mimic('scapy'):
            ours = IP_Pseudo.from_fields(ip=parse(packet)).dst
        self.assertEqual((ipaddress.IPv6Address(pseudo.dst), ours),
                         (ipaddress.IPv6Address(bytes(7) + b'\xaa' + bytes(7) + b'\xbb'),
                          ipaddress.IPv6Address(wire.IPV6_B[:8] + bytes(7) + b'\xbb')))

    @unittest.skipUnless(HAS_DPKT, 'dpkt not installed')
    def test_dpkt_takes_the_ipv6_destination(self) -> None:
        import dpkt

        # behind a whole home address too, with segments left
        packet = wire.ipv6(type2(2) + TCP, nxt=43)
        theirs = dpkt.ip6.IP6(packet)
        theirs.data.sum = 0
        self.assertEqual(bytes(theirs)[-len(TCP):].hex(), tcp_checksum(wire.IPV6_B, TCP).hex())


if __name__ == '__main__':
    unittest.main()
