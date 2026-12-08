# -*- coding: utf-8 -*-
"""A Type 0 Routing header cutting its last address gives the IP pseudo-header no destination (GitHub issue #3439).

RFC 2460 section 4.4 makes a Type 0 header's Hdr Ext Len twice its address count, and RFC
8200 section 8.1 takes the pseudo-header destination from the Routing header's last address.
An odd Hdr Ext Len holds whole addresses and half of one more, read as ``padding``: that is
the routing data's short read, so the info records it and ``IP_Pseudo`` takes no final
destination from a header with segments left, rather than its last whole address. The parse
and its byte-exact rebuild are otherwise unchanged. ``wireshark`` and ``dpkt`` are as unset,
and ``scapy``, which hands the eight octets on, takes the last whole address. Every case
builds its own octets, so this is the unit tier.

"""
from __future__ import annotations

import contextlib
import importlib.util
import ipaddress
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
#: Four addresses, the last of which an odd Hdr Ext Len cuts.
ADDRESSES = b''.join(bytes.fromhex(f'20010db80000000000000000000000{n:02x}') for n in (0xa1, 0xa2, 0xa3, 0xa4))
#: The values that read the eight octets past the whole addresses as ``padding``.
AS_PADDING = (None, 'wireshark', 'dpkt')
#: What the pseudo-header refuses an address not held with.
NO_FINAL = '^IP_Pseudo: final destination of Routing type 0 not parsed; give dst$'


def type0(hdr_ext_len: int, seg_left: int = 1) -> bytes:
    """A Type 0 Routing header, next header TCP, of ``hdr_ext_len // 2`` whole addresses and half of an odd one."""
    return bytes([6, hdr_ext_len, 0, seg_left]) + bytes(4) + ADDRESSES[:8 * hdr_ext_len]


def last_whole(hdr_ext_len: int) -> 'ipaddress.IPv6Address':
    """The last whole address of :func:`type0`."""
    count = hdr_ext_len // 2
    return ipaddress.IPv6Address(ADDRESSES[16 * (count - 1):16 * count])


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


class CutLastAddressTests(unittest.TestCase):
    """The pseudo-header takes no final destination from a last address its Hdr Ext Len cuts."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_it_takes_no_final_destination(self) -> None:
        from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo
        from pcapkit.utilities.exceptions import ProtocolError

        # the last whole address was taken as the final destination
        for value in AS_PADDING:
            for hdr_ext_len in (3, 5, 7):
                for seg_left in (1, 2):
                    with self.subTest(mimic=value, hdr_ext_len=hdr_ext_len, seg_left=seg_left), mimic(value):
                        ip = parse(wire.ipv6(type0(hdr_ext_len, seg_left) + TCP, nxt=43))
                        with self.assertRaisesRegex(ProtocolError, NO_FINAL):
                            IP_Pseudo.from_fields(ip=ip)

    def test_nor_one_holding_half_an_address(self) -> None:
        from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo
        from pcapkit.utilities.exceptions import ProtocolError

        for value in (*AS_PADDING, 'scapy'):
            with self.subTest(mimic=value), mimic(value):
                ip = parse(wire.ipv6(type0(1) + TCP, nxt=43))
                with self.assertRaisesRegex(ProtocolError, NO_FINAL):
                    IP_Pseudo.from_fields(ip=ip)

    def test_behind_another_routing_header_too(self) -> None:
        from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo
        from pcapkit.utilities.exceptions import ProtocolError

        # a whole Source Route header ahead of it names an address of its own
        outer = bytes([43, 2, 0, 1]) + bytes(4) + bytes.fromhex('20010db80000000000000000000000aa')
        for value in AS_PADDING:
            with self.subTest(mimic=value), mimic(value):
                ip = parse(wire.ipv6(outer + type0(3) + TCP, nxt=43))
                self.assertEqual(str(ip.protochain).split(':')[:3], ['IPv6', 'IPv6-Route', 'IPv6-Route'])
                with self.assertRaisesRegex(ProtocolError, NO_FINAL):
                    IP_Pseudo.from_fields(ip=ip)

    def test_a_whole_last_address_is_the_final_destination(self) -> None:
        from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo

        for value in (*AS_PADDING, 'scapy'):
            for hdr_ext_len in (2, 4, 6):
                with self.subTest(mimic=value, hdr_ext_len=hdr_ext_len), mimic(value):
                    ip = parse(wire.ipv6(type0(hdr_ext_len) + TCP, nxt=43))
                    self.assertEqual(IP_Pseudo.from_fields(ip=ip).dst, last_whole(hdr_ext_len))

    def test_scapy_takes_the_last_whole_address(self) -> None:
        from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo

        # the eight octets past the whole addresses are the next layer's, so nothing is cut
        for hdr_ext_len in (3, 5, 7):
            with self.subTest(hdr_ext_len=hdr_ext_len), mimic('scapy'):
                ip = parse(wire.ipv6(type0(hdr_ext_len) + TCP, nxt=43))
                self.assertEqual(IP_Pseudo.from_fields(ip=ip).dst, last_whole(hdr_ext_len))

    def test_with_no_segments_left_it_is_the_ipv6_destination(self) -> None:
        from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo

        # RFC 8200 section 8.1: at the recipient it is in the IPv6 header, so nothing is missing
        for value in AS_PADDING:
            for hdr_ext_len in (1, 3, 5):
                with self.subTest(mimic=value, hdr_ext_len=hdr_ext_len), mimic(value):
                    ip = parse(wire.ipv6(type0(hdr_ext_len, seg_left=0) + TCP, nxt=43))
                    self.assertEqual(IP_Pseudo.from_fields(ip=ip).dst, ipaddress.IPv6Address(wire.IPV6_B))

    def test_a_given_destination_is_taken(self) -> None:
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo

        # the header is walked past, so the upper layer and its length are still found
        given = ipaddress.IPv6Address('2001:db8::77')
        for value in AS_PADDING:
            with self.subTest(mimic=value), mimic(value):
                pseudo = IP_Pseudo.from_fields(ip=parse(wire.ipv6(type0(3) + TCP, nxt=43)), dst=given)
                self.assertEqual((pseudo.dst, pseudo.protocol, pseudo.info.len), (given, TransType.TCP, len(TCP)))


class ShortReadTests(unittest.TestCase):
    """The info records the routing data's short read, and the parse and its rebuild are unchanged."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_the_info_records_it(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        for value in AS_PADDING:
            for hdr_ext_len in (1, 3, 5, 7):
                data = type0(hdr_ext_len) + TCP
                with self.subTest(mimic=value, hdr_ext_len=hdr_ext_len), mimic(value), reported():
                    info = IPv6_Route(data).info
                    ext, = (header.info for _, header in parse(wire.ipv6(data, nxt=43)).extension_headers.items(
                        multi=True))
                    self.assertEqual((info.get('__short_read__'), info.get('__short_width__')),
                                     (('padding', 8), len(data)))
                    self.assertEqual(ext.get('__short_read__'), ('padding', 8))

    def test_the_parse_is_unchanged(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        for value in AS_PADDING:
            for hdr_ext_len in (3, 5):
                with self.subTest(mimic=value, hdr_ext_len=hdr_ext_len), mimic(value), reported():
                    proto = IPv6_Route(type0(hdr_ext_len) + TCP)
                    count = hdr_ext_len // 2
                    self.assertEqual(
                        (proto.info.ip, proto.info.padding, proto.length, str(proto.protochain)),
                        (tuple(ipaddress.IPv6Address(ADDRESSES[16 * i:16 * i + 16]) for i in range(count)),
                         ADDRESSES[16 * count:16 * count + 8], 8 + 8 * hdr_ext_len, 'IPv6-Route:TCP'),
                    )

    def test_scapy_and_an_even_hdr_ext_len_record_nothing(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        cases = [('scapy', hdr_ext_len) for hdr_ext_len in (1, 3, 5)]
        cases += [(value, hdr_ext_len) for value in (*AS_PADDING, 'scapy') for hdr_ext_len in (0, 2, 4)]
        for value, hdr_ext_len in cases:
            with self.subTest(mimic=value, hdr_ext_len=hdr_ext_len), mimic(value), reported():
                info = IPv6_Route(type0(hdr_ext_len) + TCP).info
                self.assertEqual((info.get('__short_read__'), info.get('__short_width__')), (None, None))

    def test_a_capture_cut_keeps_the_header_record(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo
        from pcapkit.utilities.exceptions import ProtocolError

        # the capture ends inside the half-address, which the header records itself
        for value in AS_PADDING:
            with self.subTest(mimic=value), mimic(value), reported():
                data = type0(3)[:28]
                proto = IPv6_Route(data)
                self.assertEqual(proto.info.get('__short_read__'), ('data', 24))
                self.assertEqual(IPv6_Route.from_data(proto.info).data.hex(), data.hex())
                with self.assertRaisesRegex(ProtocolError, 'Routing header of IPv6 not parsed'):
                    IP_Pseudo.from_fields(ip=parse(wire.ipv6(data, nxt=43)))

    def test_the_rebuild_is_byte_exact(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        for value in AS_PADDING:
            for hdr_ext_len in (1, 3, 5):
                data = type0(hdr_ext_len) + TCP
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

    def test_a_rebuild_still_refuses_other_padding(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.utilities.exceptions import ProtocolError

        # the record names the routing data's field, not a capture cut, so it excuses no other length
        with mimic('dpkt'), reported():
            info = IPv6_Route(type0(3) + TCP).info.to_dict()
        info['padding'] = info['padding'][:5]
        with mimic('dpkt'), reported(), self.assertRaisesRegex(ProtocolError, 'must be empty or 8 octets, not 5$'):
            IPv6_Route.from_data(info)


class ChecksumTests(unittest.TestCase):
    """A checksum behind such a header has no pseudo-header, on a parse or a construction."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_a_parse_verifies_none(self) -> None:
        from pcapkit.corekit.checksum.internet import ChecksumStatus
        from pcapkit.utilities import config

        # computed over the last whole address, which verified
        for value in AS_PADDING:
            for hdr_ext_len in (3, 5):
                packet = wire.ipv6(type0(hdr_ext_len) + tcp_checksum(last_whole(hdr_ext_len).packed, TCP), nxt=43)
                with self.subTest(mimic=value, hdr_ext_len=hdr_ext_len), mimic(value), \
                        mock.patch.object(config, 'CHECKSUM_VERIFY', True):
                    self.assertEqual(parse(packet).payload.info.checksum_status, ChecksumStatus.NO_PSEUDO_HEADER)

    def test_with_no_segments_left_a_parse_verifies_it(self) -> None:
        from pcapkit.corekit.checksum.internet import ChecksumStatus
        from pcapkit.utilities import config

        for value in AS_PADDING:
            packet = wire.ipv6(type0(3, seg_left=0) + tcp_checksum(wire.IPV6_B, TCP), nxt=43)
            with self.subTest(mimic=value), mimic(value), mock.patch.object(config, 'CHECKSUM_VERIFY', True):
                self.assertEqual(parse(packet).payload.info.checksum_status, ChecksumStatus.VALID)

    def test_a_construction_leaves_it_pending(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.protocols.transport.tcp.protocol import TCP as Proto_TCP

        # dpkt builds such a header, from fields or octets; one with no segments left computes
        # over the IPv6 destination
        whole = ADDRESSES[:16]
        for form in ('fields', 'octets'):
            for seg_left in (0, 1):
                data = {'ip': [whole], 'padding': ADDRESSES[16:24]} if form == 'fields' else \
                    bytes(4) + ADDRESSES[:24]
                with self.subTest(form=form, seg_left=seg_left), mimic('dpkt'):
                    segment = Proto_TCP.from_fields(srcport=1, dstport=2, payload=b'hi')
                    route = IPv6_Route.from_fields(next=6, type=0, seg_left=seg_left, data=data, payload=segment)
                    self.assertEqual(route.info.get('__short_read__'), ('padding', 8))
                    made = IPv6.from_fields(next=43, src=wire.IPV6_A, dst=wire.IPV6_B, payload=route).data
                    upper = made[72:]
                    expected = upper[:16] + bytes(2) + upper[18:] if seg_left else tcp_checksum(wire.IPV6_B, upper)
                    self.assertEqual(upper.hex(), expected.hex())

    def test_scapy_constructs_it_as_before(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo
        from pcapkit.protocols.transport.tcp.protocol import TCP as Proto_TCP

        for form in ('fields', 'octets'):
            data = {'ip': [ADDRESSES[:16]], 'padding': ADDRESSES[16:24]} if form == 'fields' else \
                bytes(4) + ADDRESSES[:24]
            with self.subTest(form=form), mimic('scapy'):
                segment = Proto_TCP.from_fields(srcport=1, dstport=2, payload=b'hi')
                route = IPv6_Route.from_fields(next=6, type=0, seg_left=1, data=data, payload=segment)
                self.assertIsNone(route.info.get('__short_read__'))
                ip = IPv6.from_fields(next=43, src=wire.IPV6_A, dst=wire.IPV6_B, payload=route)
                self.assertEqual(IP_Pseudo.from_fields(ip=ip).dst, last_whole(3))


class TheEnginesTests(unittest.TestCase):
    """Scapy and dpkt derive the pseudo-header as the Mimic Mode rows say."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    @unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
    def test_scapy_takes_the_last_whole_address(self) -> None:
        from scapy import VERSION
        from scapy.layers.inet6 import IPv6 as Scapy_IPv6
        from scapy.layers.inet6 import IPv6ExtHdrRouting, in6_pseudoheader

        skip_unless_pinned(self, 'scapy', VERSION)
        for hdr_ext_len in (3, 5):
            with self.subTest(hdr_ext_len=hdr_ext_len):
                theirs = Scapy_IPv6(wire.ipv6(type0(hdr_ext_len) + TCP, nxt=43))
                route = theirs[IPv6ExtHdrRouting]
                self.assertEqual(len(route.addresses), hdr_ext_len // 2)
                pseudo = in6_pseudoheader(6, route.payload, len(TCP))
                self.assertEqual(ipaddress.IPv6Address(pseudo.dst), last_whole(hdr_ext_len))

    @unittest.skipUnless(HAS_DPKT, 'dpkt not installed')
    def test_dpkt_takes_the_ipv6_destination(self) -> None:
        import dpkt

        packet = wire.ipv6(type0(3) + TCP, nxt=43)
        theirs = dpkt.ip6.IP6(packet)
        self.assertEqual(len(theirs.extension_hdrs[43].addresses), 1)
        theirs.data.sum = 0
        self.assertEqual(bytes(theirs)[-len(TCP):].hex(), tcp_checksum(wire.IPV6_B, TCP).hex())


if __name__ == '__main__':
    unittest.main()
