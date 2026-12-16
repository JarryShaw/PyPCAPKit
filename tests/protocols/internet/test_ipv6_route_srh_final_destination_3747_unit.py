# -*- coding: utf-8 -*-
"""A Segment Routing Header gives the IP pseudo-header its final destination, Segment List[0] (GitHub issue #3747).

RFC 8754 section 2 lists an SRH's last segment first, as Segment List[0], and RFC 8200
section 8.1 takes the pseudo-header destination from the final destination, so behind an
SRH with segments left a checksum is verified and computed over Segment List[0], under
every mimic value and whatever Segments Left counts against Last Entry. A Segment List the
capture or Hdr Ext Len cuts gives none. A CRH's SIDs name CRH-FIB entries, not addresses
(RFC 9631 section 4), so it gives none either and ``dst`` stays to be given. dpkt's
derivation, the IPv6 Destination Address, is followed behind neither header, nor Scapy's
behind a CRH. Every case builds its own octets, so this is the unit tier.

"""
from __future__ import annotations

import ipaddress
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import HAS_DPKT, HAS_SCAPY, collect_warnings, mimic, skip_unless_pinned
from tests.foundation import _roundtrip as wire

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): one rule of one protocol, case by case.
__tier__ = 'LATEST'

#: Every value of PCAPKIT_MIMIC.
VALUES = (None, 'wireshark', 'dpkt', 'scapy')
#: Segment List[0], the last segment; Segment List[1] is the IPv6 Destination Address.
SEG0 = bytes.fromhex('20010db8000000000000000000000099')
#: A UDP datagram, its checksum zero.
UDP = wire.udp(b'hello!')
#: What the pseudo-header refuses an unparsed Routing header with.
NOT_PARSED = '^IP_Pseudo: Routing header of IPv6 not parsed; give dst$'
#: What it refuses a CRH with segments left with.
CRH_DST = (r'^IP_Pseudo: final destination of Routing type {} is in the CRH-FIB, not the packet '
           r'\(RFC 9631 s4\); give dst$')


def srh(seg_left: int, segments: 'tuple[bytes, ...]' = (SEG0, wire.IPV6_B)) -> bytes:
    """A Segment Routing Header, next header UDP, of ``segments`` and no TLV."""
    return bytes([17, 2 * len(segments), 4, seg_left, len(segments) - 1, 0, 0, 0]) + b''.join(segments)


def crh(type_: int, seg_left: int, sids: bytes) -> bytes:
    """A CRH-16 (type 5) or CRH-32 (type 6), next header UDP, ``sids`` padded with zeros to a whole header."""
    padded = sids.ljust((len(sids) + 11) // 8 * 8 - 4, b'\x00')
    return bytes([17, (len(padded) + 4) // 8 - 1, type_, seg_left]) + padded


def udp_checksum(dst: bytes, datagram: bytes = UDP) -> bytes:
    """``datagram`` with its checksum over the IPv6 pseudo-header to ``dst`` (RFC 8200 section 8.1)."""
    pseudo = wire.IPV6_A + dst + len(datagram).to_bytes(4, 'big') + bytes([0, 0, 0, 17])
    value = wire.checksum(pseudo + datagram[:6] + bytes(2) + datagram[8:]) or 0xFFFF
    return datagram[:6] + value.to_bytes(2, 'big') + datagram[8:]


def parse(data: bytes) -> 'Any':
    """Parse ``data`` as IPv6, quietly."""
    from pcapkit.protocols.internet.ipv6.protocol import IPv6

    with collect_warnings():
        return IPv6(data)


def construct(type_: int, seg_left: int, data: 'dict[str, Any]') -> bytes:
    """The octets of an IPv6 packet constructed with a Routing header of ``type_`` ahead of :data:`UDP`."""
    from pcapkit.protocols.internet.ipv6.protocol import IPv6
    from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
    from pcapkit.protocols.transport.udp.protocol import UDP as Proto_UDP

    with collect_warnings():
        upper = Proto_UDP.from_fields(srcport=40000, dstport=9, payload=b'hello!')
        route = IPv6_Route.from_fields(next=17, type=type_, seg_left=seg_left, data=data, payload=upper)
        return IPv6.from_fields(next=43, src=wire.IPV6_A, dst=wire.IPV6_B, payload=route).data


class FinalDestinationTests(unittest.TestCase):
    """Segment List[0] is the final destination of an SRH with segments left."""

    def test_it_is_segment_list_0_while_segments_are_left(self) -> None:
        from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo

        # Segments Left above Last Entry plus 1 warns on a parse, and still names it; with none left,
        # RFC 8200 section 8.1 has it in the IPv6 header, whatever Segment List[0] holds
        cases = {'Last Entry 1, Segments Left 1': (srh(1), SEG0), 'Last Entry 1, Segments Left 2': (srh(2), SEG0),
                 'Last Entry 0, Segments Left 1': (srh(1, (SEG0,)), SEG0),
                 'Last Entry 1, Segments Left 5': (srh(5), SEG0),
                 'Last Entry 1, Segments Left 0': (srh(0, (wire.IPV6_A, SEG0)), wire.IPV6_B)}
        for value in VALUES:
            for label, (route, dst) in cases.items():
                with self.subTest(mimic=value, case=label), mimic(value):
                    ip = parse(wire.ipv6(route + UDP, nxt=43))
                    self.assertEqual(IP_Pseudo.from_fields(ip=ip).dst, ipaddress.IPv6Address(dst))

    def test_a_cut_segment_list_gives_none(self) -> None:
        from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo
        from pcapkit.utilities.exceptions import ProtocolError

        # from no segment held to Segment List[0] whole and Segment List[1] cut; whole, it names it
        packet = wire.ipv6(srh(1) + UDP, nxt=43)
        for value in VALUES:
            for cut in range(8, 40):
                with self.subTest(mimic=value, cut=cut), mimic(value):
                    with self.assertRaisesRegex(ProtocolError, NOT_PARSED):
                        IP_Pseudo.from_fields(ip=parse(packet[:40 + cut]))
            with self.subTest(mimic=value, cut=40), mimic(value):
                self.assertEqual(IP_Pseudo.from_fields(ip=parse(packet[:80])).dst, ipaddress.IPv6Address(SEG0))

    def test_a_segment_list_past_hdr_ext_len_gives_none(self) -> None:
        from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo
        from pcapkit.utilities.exceptions import ProtocolError

        # Last Entry 1 in a header of 24 octets, the layer kept as Raw; one of 40 holds the list
        short = bytes([17, 2, 4, 1, 1, 0, 0, 0]) + SEG0
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                ip = parse(wire.ipv6(short + UDP, nxt=43))
                self.assertEqual(str(ip.protochain), 'IPv6:IPv6_Route')
                with self.assertRaisesRegex(ProtocolError, NOT_PARSED):
                    IP_Pseudo.from_fields(ip=ip)
                whole = parse(wire.ipv6(srh(1) + UDP, nxt=43))
                self.assertEqual(IP_Pseudo.from_fields(ip=whole).dst, ipaddress.IPv6Address(SEG0))


class CRHTests(unittest.TestCase):
    """A CRH with segments left gives no final destination, which is to be given."""

    def test_its_final_destination_is_to_be_given(self) -> None:
        from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo
        from pcapkit.utilities.exceptions import ProtocolError

        # SIDs 1 to 3, so wireshark reads SID[Segments Left] whole
        cases = {5: b''.join(n.to_bytes(2, 'big') for n in (1, 2, 3)),
                 6: b''.join(n.to_bytes(4, 'big') for n in (1, 2, 3))}
        for value in VALUES:
            for type_, sids in cases.items():
                for seg_left in (1, 2):
                    with self.subTest(mimic=value, type=type_, seg_left=seg_left), mimic(value):
                        ip = parse(wire.ipv6(crh(type_, seg_left, sids) + UDP, nxt=43))
                        with self.assertRaisesRegex(ProtocolError, CRH_DST.format(type_)):
                            IP_Pseudo.from_fields(ip=ip)
                        given = ipaddress.IPv6Address(SEG0)
                        self.assertEqual(IP_Pseudo.from_fields(ip=ip, dst=given).dst, given)
                with self.subTest(mimic=value, type=type_, seg_left=0), mimic(value):
                    ip = parse(wire.ipv6(crh(type_, 0, sids) + UDP, nxt=43))
                    self.assertEqual(IP_Pseudo.from_fields(ip=ip).dst, ipaddress.IPv6Address(wire.IPV6_B))


class ChecksumTests(unittest.TestCase):
    """A checksum behind an SRH is verified and computed over Segment List[0], and behind a CRH over none."""

    def test_a_parse_verifies_it(self) -> None:
        from pcapkit.corekit.checksum.internet import ChecksumStatus
        from pcapkit.utilities import config

        # over Segment List[0] behind an SRH with segments left, and over none behind a CRH with any;
        # with none left, over the IPv6 Destination Address
        cases = {'SRH, Segments Left 1': (srh(1), SEG0, ChecksumStatus.VALID),
                 'SRH, Segments Left 1, over the IPv6 destination': (srh(1), wire.IPV6_B, ChecksumStatus.INVALID),
                 'SRH, Segments Left 5': (srh(5), SEG0, ChecksumStatus.VALID),
                 'SRH, Segments Left 0': (srh(0), wire.IPV6_B, ChecksumStatus.VALID),
                 'CRH-16, Segments Left 1': (crh(5, 1, bytes([0, 1, 0, 2])), wire.IPV6_B,
                                             ChecksumStatus.NO_PSEUDO_HEADER),
                 'CRH-16, Segments Left 0': (crh(5, 0, bytes([0, 1, 0, 2])), wire.IPV6_B, ChecksumStatus.VALID)}
        for value in VALUES:
            for label, (route, dst, status) in cases.items():
                packet = wire.ipv6(route + udp_checksum(dst), nxt=43)
                with self.subTest(mimic=value, case=label), mimic(value), \
                        mock.patch.object(config, 'CHECKSUM_VERIFY', True):
                    self.assertEqual(parse(packet).payload.info.checksum_status, status)

    def test_a_construction_computes_it(self) -> None:
        # over Segment List[0] behind an SRH with segments left; behind a CRH with any, it is left pending
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                self.assertEqual(construct(4, 1, {'segments': [SEG0, wire.IPV6_B]})[-len(UDP):].hex(),
                                 udp_checksum(SEG0).hex())
                self.assertEqual(construct(4, 0, {'segments': [SEG0, wire.IPV6_B]})[-len(UDP):].hex(),
                                 udp_checksum(wire.IPV6_B).hex())
                self.assertEqual(construct(5, 1, {'sids': [1, 2]})[-len(UDP):].hex(), UDP.hex())
                self.assertEqual(construct(5, 0, {'sids': [1, 2]})[-len(UDP):].hex(),
                                 udp_checksum(wire.IPV6_B).hex())


class TheEnginesTests(unittest.TestCase):
    """dpkt and Scapy derive the pseudo-header otherwise, as the Mimic Mode rows say."""

    @unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
    def test_scapy_takes_addresses_0_or_a_crh_s_sids(self) -> None:
        from scapy import VERSION
        from scapy.layers.inet import UDP as Scapy_UDP
        from scapy.layers.inet6 import IPv6 as Scapy_IPv6
        from scapy.layers.inet6 import IPv6ExtHdrSegmentRouting, in6_pseudoheader
        from scapy.packet import raw

        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo
        from pcapkit.utilities.exceptions import ProtocolError

        skip_unless_pinned(self, 'scapy', VERSION)

        def theirs(packet: bytes) -> 'ipaddress.IPv6Address':
            parsed = Scapy_IPv6(packet)
            return ipaddress.IPv6Address(in6_pseudoheader(17, parsed[Scapy_UDP], len(UDP)).dst)

        # addresses[0] where segleft is not 0, whatever it counts against lastentry
        for seg_left, dst in ((1, SEG0), (5, SEG0), (0, wire.IPV6_B)):
            with self.subTest(seg_left=seg_left):
                packet = wire.ipv6(srh(seg_left) + UDP, nxt=43)
                with mimic('scapy'):
                    ours = IP_Pseudo.from_fields(ip=parse(packet)).dst
                self.assertEqual((theirs(packet), ours), (ipaddress.IPv6Address(dst),) * 2)

        # a CRH read as IPv6ExtHdrRouting: 16 octets of SIDs as one address from Hdr Ext Len 2, else none
        sids = b''.join(n.to_bytes(2, 'big') for n in range(1, 11))
        for packet, dst in ((wire.ipv6(crh(5, 1, sids) + UDP, nxt=43), ipaddress.IPv6Address(sids[4:20])),
                            (wire.ipv6(crh(5, 1, sids[:12]) + UDP, nxt=43), ipaddress.IPv6Address(wire.IPV6_B))):
            with self.subTest(hdr_ext_len=packet[41]):
                self.assertEqual(theirs(packet), dst)
                with mimic('scapy'), self.assertRaisesRegex(ProtocolError, CRH_DST.format(5)):
                    IP_Pseudo.from_fields(ip=parse(packet))

        # the IPv6 Destination Address for addresses=[], a header pcapkit neither builds nor reads
        with collect_warnings():
            built = raw(Scapy_IPv6(src=str(ipaddress.IPv6Address(wire.IPV6_A)),
                                   dst=str(ipaddress.IPv6Address(wire.IPV6_B)))
                        / IPv6ExtHdrSegmentRouting(addresses=[], segleft=1) / Scapy_UDP(sport=40000, dport=9)
                        / b'hello!')
        self.assertEqual((built[40:48].hex(), built[48:].hex()), ('1100040100000000', udp_checksum(wire.IPV6_B).hex()))
        with mimic('scapy'):
            ip = parse(built)
            self.assertEqual(str(ip.protochain), 'IPv6:IPv6_Route')
            with self.assertRaisesRegex(ProtocolError, NOT_PARSED):
                IP_Pseudo.from_fields(ip=ip)
            with self.assertRaisesRegex(ProtocolError, 'Segment Routing Header needs at least one segment$'):
                IPv6_Route.from_fields(next=17, type=4, seg_left=1, data={'segments': []})

    @unittest.skipUnless(HAS_DPKT, 'dpkt not installed')
    def test_dpkt_takes_the_ipv6_destination(self) -> None:
        import dpkt

        from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo

        for label, route in {'SRH': srh(1), 'CRH-16': crh(5, 1, bytes([0, 1, 0, 2]))}.items():
            with self.subTest(case=label):
                packet = wire.ipv6(route + UDP, nxt=43)
                theirs = dpkt.ip6.IP6(packet)
                theirs.data.sum = 0
                self.assertEqual(bytes(theirs)[-len(UDP):].hex(), udp_checksum(wire.IPV6_B).hex())
        with mimic('dpkt'):
            ours = IP_Pseudo.from_fields(ip=parse(wire.ipv6(srh(1) + UDP, nxt=43))).dst
        self.assertEqual(ours, ipaddress.IPv6Address(SEG0))


if __name__ == '__main__':
    unittest.main()
