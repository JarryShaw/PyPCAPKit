# -*- coding: utf-8 -*-
"""An IPv6 Payload Length of 0 with no Hop-by-Hop Options header reads no payload, under ``dpkt`` too, and
warns under ``wireshark`` beside a Next Header other than No Next Header (GitHub issues #3532, #3536).

Found in #3529's cross-review: IPv6 of Payload Length 0 and Next Header UDP, then ``03e807d000080000``,
reads ``NoPayload`` and an 8-octet trailer under every ``PCAPKIT_MIMIC`` value, while dpkt 1.9.8's
``IP6.unpack`` cuts its data only ``if self.plen``, so it reads the octets past the header as UDP.
RFC 8200 section 3 has the Payload Length count the rest of the packet past the header, so a zero one
gives it none, a jumbogram's aside (RFC 2675); reading the trailer as a payload would decode past it.
So pcapkit keeps its read under ``dpkt``, a departure the ``mimic-mode-ipv6`` row states, as one from
an engine needs a reason (#3298). Scapy 2.8.0 reads those octets as ``Padding``, as pcapkit reads them
as the trailer. Where installed, each engine's read is checked, Scapy on the release CI pins alone
(#3404).

Found in #3535's cross-review: tshark 5.0.0 flags that packet with ``ipv6.plen_zero`` at Chat severity,
beside any Next Header but Hop-by-Hop Options and No Next Header. The RFC allows the value, so under
``wireshark`` it warns on a parse, a rebuild and a construction, and is built, as ruled in review of
#3359 (#3354). Every octet string is built here.

"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import struct
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class, skip_unless_pinned
from tests.foundation import _roundtrip as wire
from tests.protocols._rebuild import reported

if TYPE_CHECKING:
    from typing import Iterator, Optional

#: Test tier (#1958): one process variable's switch at one site.
__tier__ = 'LATEST'

#: Whether each engine is installed.
HAS_DPKT = importlib.util.find_spec('dpkt') is not None
HAS_SCAPY = importlib.util.find_spec('scapy') is not None

#: Every value.
VALUES = (None, 'wireshark', 'dpkt', 'scapy')

#: The issue's octets past the header: a UDP datagram.
UDP = bytes.fromhex('03e807d000080000')
#: The issue's packet: Payload Length 0, Next Header UDP, then :data:`UDP`.
PACKET = b'\x60\x00\x00\x00\x00\x00\x11\x40' + wire.IPV6_A + wire.IPV6_B + UDP

#: Measured against tshark 5.0.0 behind Ethernet: Next Header, the octets past the header, the octets
#: the capture cut off the frame, and whether it flags ``ipv6.plen_zero``.
NEXT_HEADERS = {
    'UDP': (17, UDP, 0, True),
    'UDP, nothing past': (17, b'', 0, True),
    'TCP': (6, bytes.fromhex('0001000200000001000000005002200000000000'), 0, True),
    'ICMPv6 Echo Request': (58, bytes.fromhex('8000000000010001'), 0, True),
    'IPv6': (41, PACKET[:5] + b'\x08' + PACKET[6:], 0, True),
    'Routing header': (43, bytes([17, 0, 0, 0, 0, 0, 0, 0]) + UDP, 0, True),
    'Fragment header': (44, bytes([17, 0, 0, 0, 0, 0, 0, 1]) + UDP, 0, True),
    'Destination Options header': (60, bytes([17, 0, 1, 4, 0, 0, 0, 0]) + UDP, 0, True),
    'Reserved': (255, UDP, 0, True),
    'No Next Header': (59, UDP, 0, False),
    'Hop-by-Hop Options, no Jumbo Payload option': (0, bytes([17, 0, 1, 4, 0, 0, 0, 0]) + UDP, 0, False),
    'Hop-by-Hop Options, Jumbo Payload Length 70000': (0, bytes([17, 0, 0xC2, 4]) + (70000).to_bytes(4, 'big')
                                                       + UDP, 70000 - 16, False),
}


def ipv6(nxt: int, body: bytes) -> bytes:
    """An IPv6 packet of Payload Length 0 and Next Header ``nxt``, then ``body``."""
    return b'\x60\x00\x00\x00\x00\x00' + bytes([nxt, 64]) + wire.IPV6_A + wire.IPV6_B + body


def pcap(frame: bytes, cut: int) -> bytes:
    """A PCAP savefile of one Ethernet record holding ``frame``, ``cut`` octets more on the wire."""
    return (struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 0xFFFF, 1)
            + struct.pack('<IIII', 1, 0, len(frame), len(frame) + cut) + frame)


@contextlib.contextmanager
def mimic(value: 'Optional[str]') -> 'Iterator[None]':
    """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
    from pcapkit.utilities import config

    with mock.patch.object(config, 'MIMIC', value):
        yield


def warned(messages: 'list[str]') -> 'list[str]':
    """The warnings of a zero Payload Length among ``messages``."""
    return [item for item in messages if item.startswith('warned:') and 'leaves no payload' in item]


def expected(value: 'Optional[str]', flagged: bool = True, nxt: int = 17) -> 'list[str]':
    """What a parse, a rebuild or a construction under ``value`` warns of, given whether tshark flags it."""
    if value != 'wireshark' or not flagged:
        return []
    return [f'warned: IPv6: Payload Length 0 leaves no payload for Next Header {nxt}']


class ReadTests(unittest.TestCase):
    """The octets past a zero Payload Length are the trailer under every value, and rebuild byte-exactly."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_on_its_own(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.misc.no_payload.protocol import NoPayload

        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                with reported() as parsed:
                    read = IPv6(PACKET)
                with reported() as rebuilt:
                    again = IPv6.from_data(read.info)
                self.assertEqual([item for item in parsed if item.startswith('warned:')], expected(value))
                self.assertEqual(rebuilt, parsed)
                self.assertIsInstance(read.payload, NoPayload)
                self.assertEqual(read.info.payload, 0)
                self.assertEqual(read.info.trailer, UDP)
                self.assertEqual(str(read.protochain), 'IPv6')
                self.assertEqual(again.data, PACKET)

    def test_behind_ethernet(self) -> None:
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        frame = wire.ethernet(PACKET, 0x86DD)
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                with reported() as parsed:
                    read = Ethernet(frame)
                with reported() as rebuilt:
                    again = Ethernet.from_data(read.info)
                self.assertEqual([item for item in parsed if item.startswith('warned:')], expected(value))
                self.assertEqual(rebuilt, parsed)
                self.assertEqual(str(read.protochain), 'Ethernet:IPv6')
                self.assertEqual(read['IPv6'].info.trailer, UDP)
                self.assertEqual(again.data, frame)


class NextHeaderTests(unittest.TestCase):
    """``wireshark`` warns beside each Next Header tshark flags a zero Payload Length beside (#3536)."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_each_next_header(self) -> None:
        import pcapkit
        from pcapkit.protocols.misc.pcap.frame.protocol import Frame

        for label, (nxt, body, cut, flagged) in NEXT_HEADERS.items():
            capture = pcap(wire.ethernet(ipv6(nxt, body), 0x86DD), cut)
            for value in VALUES:
                with self.subTest(case=label, mimic=value), mimic(value):
                    with reported() as parsed:
                        read = pcapkit.extract(fin=io.BytesIO(capture)).frame[0]
                    with reported() as rebuilt:
                        again = Frame.from_data(read.info, num=read.info.number, header=read.header)
                    self.assertEqual(warned(parsed), expected(value, flagged, nxt))
                    self.assertEqual(warned(rebuilt), warned(parsed))
                    self.assertEqual(again.data, capture[24:])
                    if cut:
                        self.assertEqual(read.protochain.chain, 'Ethernet:IPv6:HOPOPT:UDP')
                    else:
                        self.assertEqual(read.protochain.chain, 'Ethernet:IPv6')
                        self.assertEqual(read['IPv6'].info.get('trailer', b''), body)

    def test_a_header_cut_on_its_own(self) -> None:
        # a cut at or before its Next Header leaves it 0, which is not flagged; past it, tshark 5.0.0 flags the frame
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for keep, flagged in ((5, False), (6, False), (7, True), (39, True)):
            for value in VALUES:
                with self.subTest(keep=keep, mimic=value):
                    with mimic(value), reported() as messages:
                        IPv6(PACKET[:keep])
                    self.assertEqual(warned(messages), expected(value, flagged))

    def test_a_header_cut_inside_a_frame(self) -> None:
        # tshark 5.0.0 flags each but the first, once it holds the Next Header; pcapkit keeps the cut layer as
        # Raw, a structural failure, so reads no Payload Length to check, the departure the row states
        import pcapkit
        from pcapkit.protocols.misc.raw.protocol import Raw

        for keep in (6, 7, 20, 39):
            capture = pcap(wire.ethernet(PACKET[:keep], 0x86DD), len(PACKET) - keep)
            for value in VALUES:
                with self.subTest(keep=keep, mimic=value):
                    with mimic(value), reported() as messages:
                        read = pcapkit.extract(fin=io.BytesIO(capture)).frame[0]
                    self.assertIsInstance(read.payload.payload, Raw)
                    self.assertEqual(warned(messages), [])


class ConstructionTests(unittest.TestCase):
    """A fresh construction of a zero Payload Length warns under ``wireshark`` and builds (#3536)."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_it_warns_and_builds(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for nxt, flagged in ((17, True), (6, True), (59, False)):
            for plen in (0, None):
                for value in VALUES:
                    with self.subTest(next=nxt, plen=plen, mimic=value):
                        with mimic(value), reported() as messages:
                            made = IPv6.from_fields(payload_length=plen, next=nxt, src=wire.IPV6_A,
                                                    dst=wire.IPV6_B, trailer=UDP)
                        self.assertEqual([item for item in messages if item.startswith('warned:')],
                                         expected(value, flagged, nxt))
                        self.assertEqual(made.data, ipv6(nxt, UDP))


class TheInstalledEnginesTests(unittest.TestCase):
    """dpkt reads the trailer as the payload, the departure the row states; Scapy reads it as padding."""

    @unittest.skipUnless(HAS_DPKT, 'dpkt not installed')
    def test_dpkt(self) -> None:
        from dpkt.ip6 import IP6
        from dpkt.udp import UDP as Dpkt_UDP

        with warnings.catch_warnings():
            warnings.simplefilter('error')
            read = IP6(PACKET)
        self.assertEqual(read.plen, 0)
        self.assertIsInstance(read.data, Dpkt_UDP)
        self.assertEqual(len(read.data), len(UDP))
        self.assertEqual((read.data.sport, read.data.dport), (1000, 2000))

    @unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
    def test_scapy(self) -> None:
        from scapy import VERSION
        from scapy.layers.inet import UDP as Scapy_UDP
        from scapy.layers.inet6 import IPv6 as Scapy_IPv6
        from scapy.packet import Padding

        skip_unless_pinned(self, 'scapy', VERSION)
        with warnings.catch_warnings():
            warnings.simplefilter('error')
            read = Scapy_IPv6(PACKET)
        self.assertFalse(read.haslayer(Scapy_UDP))
        self.assertEqual(bytes(read[Padding]), UDP)


if __name__ == '__main__':
    unittest.main()
