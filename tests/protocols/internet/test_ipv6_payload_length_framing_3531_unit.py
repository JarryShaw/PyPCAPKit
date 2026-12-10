# -*- coding: utf-8 -*-
"""Under ``PCAPKIT_MIMIC=wireshark``, an IPv6 Payload Length past the octets on the wire warns, and a
capture cut does not (GitHub issue #3531).

Found in #3529's cross-review: Ethernet, then IPv6 of Payload Length 12 and an 8-octet UDP datagram,
read as ``UDP`` silently under every value, while tshark 5.0.0 flags ``ipv6.plen_exceeds_framing``
(Warning/Protocol), "IPv6 payload length exceeds framing length (8 bytes)". ``dissect_ipv6`` compares
the length with ``tvb_reported_length``, the octets on the wire, so a capture cut counts: a record whose
original length covers the Payload Length reads silently, one short of it flags the octets it holds.
Under a value the engine reads on but flags, ruled (B) on #3316, ``wireshark`` warns on a parse and a
rebuild and refuses a fresh construction. Unset, ``dpkt`` and ``scapy`` read and build it silently, as
dpkt 1.9.8 and Scapy 2.8.0 do; Scapy on the release CI pins alone (#3404).

What pcapkit knows of the octets on the wire: inside a frame, its PCAP record's or PCAP-NG block's
lengths, and inside another IP layer, the length that layer declares. Parsed on its own, the data's end
is a cut (#2880), and nothing is checked. Every octet string is built here.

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
    from typing import Any, Iterator, Optional

#: Test tier (#1958): one process variable's switch at one site.
__tier__ = 'LATEST'

#: Whether each engine is installed.
HAS_DPKT = importlib.util.find_spec('dpkt') is not None
HAS_SCAPY = importlib.util.find_spec('scapy') is not None

#: Every value.
VALUES = (None, 'wireshark', 'dpkt', 'scapy')

#: The issue's UDP datagram, and a Hop-by-Hop Options header of one Jumbo Payload option of 70,000.
UDP = bytes.fromhex('03e807d000080000')
JUMBO = bytes([17, 0, 0xC2, 4]) + (70000).to_bytes(4, 'big')

#: Frames behind Ethernet, measured against tshark 5.0.0: Payload Length, Next Header, the octets
#: after the header, the octets the capture cut off the frame, and the framing length it flags, if any.
FRAMES = {
    'the issue': (12, 17, UDP, 0, 8),
    'one octet past': (9, 17, UDP, 0, 8),
    'Ethernet padding counted': (8, 17, UDP[:4] + bytes(2), 0, 6),
    'a cut short of it': (12, 17, UDP, 2, 10),
    'a cut reaching it': (12, 17, UDP, 4, None),
    'a cut past it': (12, 17, UDP, 8, None),
    'a whole datagram': (8, 17, UDP, 0, None),
    'a whole datagram cut after it': (8, 17, UDP, 4, None),
}


def ipv6(plen: int, nxt: int, body: bytes) -> bytes:
    """An IPv6 packet, its Payload Length as given, then ``body``."""
    return b'\x60\x00\x00\x00' + plen.to_bytes(2, 'big') + bytes([nxt, 64]) + wire.IPV6_A + wire.IPV6_B + body


def ipv4(total: int, body: bytes) -> bytes:
    """An IPv4 packet of Total Length ``total`` carrying IPv6, then ``body``."""
    header = bytearray(wire.ipv4(body, proto=41)[:20])
    header[2:4], header[10:12] = total.to_bytes(2, 'big'), bytes(2)
    header[10:12] = wire.checksum(bytes(header)).to_bytes(2, 'big')
    return bytes(header) + body


def message(framing: int, plen: int = 12, name: str = 'Payload Length') -> str:
    """What ``wireshark`` reports a ``name`` of ``plen`` past ``framing`` octets with."""
    return f'IPv6: {name} {plen} exceeds the framing length of {framing} octets'


def pcap(frame: bytes, cut: int) -> bytes:
    """A PCAP savefile of one Ethernet record holding ``frame``, ``cut`` octets more on the wire."""
    return (struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 0xFFFF, 1)
            + struct.pack('<IIII', 1, 0, len(frame), len(frame) + cut) + frame)


def pcapng(frame: bytes, cut: int) -> bytes:
    """A PCAP-NG file of one Ethernet interface and one Enhanced Packet Block, as :func:`pcap`."""
    def block(kind: int, body: bytes) -> bytes:
        body += bytes(-len(body) % 4)
        return struct.pack('<II', kind, 12 + len(body)) + body + struct.pack('<I', 12 + len(body))

    return (block(0x0A0D0D0A, struct.pack('<IHHq', 0x1A2B3C4D, 1, 0, -1))
            + block(1, struct.pack('<HHI', 1, 0, 0xFFFF))
            + block(6, struct.pack('<IIIII', 0, 0, 0, len(frame), len(frame) + cut) + frame))


@contextlib.contextmanager
def mimic(value: 'Optional[str]') -> 'Iterator[None]':
    """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
    from pcapkit.utilities import config

    with mock.patch.object(config, 'MIMIC', value):
        yield


def extract(capture: bytes) -> 'tuple[Any, list[str]]':
    """The first frame of ``capture``, and the protocol warnings reading it gave."""
    import pcapkit
    from pcapkit.utilities.warnings import ProtocolWarning

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        frame = pcapkit.extract(fin=io.BytesIO(capture)).frame[0]
    return frame, [str(item.message) for item in caught if issubclass(item.category, ProtocolWarning)]


def expected(value: 'Optional[str]', framing: 'Optional[int]', plen: int = 12,
             name: str = 'Payload Length') -> 'list[str]':
    """What a parse under ``value`` warns of, given the framing length tshark flags, if any."""
    return [] if value != 'wireshark' or framing is None else [message(framing, plen, name)]


class FrameTests(unittest.TestCase):
    """Inside a frame, the record's original length tells a capture cut from a length past the wire."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_pcap_and_pcapng(self) -> None:
        for label, (plen, nxt, body, cut, framing) in FRAMES.items():
            frame = wire.ethernet(ipv6(plen, nxt, body), 0x86DD)
            for writer in (pcap, pcapng):
                for value in VALUES:
                    with self.subTest(case=label, capture=writer.__name__, mimic=value), mimic(value):
                        read, caught = extract(writer(frame, cut))
                        self.assertEqual(caught, expected(value, framing, plen))
                        # read alike under every value: every octet past the header the payload, no trailer
                        self.assertEqual(read['IPv6'].info.get('trailer', b''), b'')
                        self.assertEqual(bytes(read['IPv6'].payload), body)

    def test_a_jumbogram(self) -> None:
        # tshark 5.0.0 sizes it by its Jumbo Payload Length and flags "exceeds framing length (16 bytes)"
        frame = wire.ethernet(ipv6(0, 0, JUMBO + UDP), 0x86DD)
        for cut, framing in ((0, 16), (69984, None)):
            for value in VALUES:
                with self.subTest(cut=cut, mimic=value), mimic(value):
                    read, caught = extract(pcap(frame, cut))
                    self.assertEqual(caught, expected(value, framing, 70000, 'Jumbo Payload Length'))
                    self.assertEqual(read.protochain.chain, 'Ethernet:IPv6:HOPOPT:UDP')

    def test_a_header_the_capture_cuts_is_not_checked(self) -> None:
        # tshark 5.0.0 reads "Packet size limited during capture: IPv6 truncated", flagging nothing
        frame = wire.ethernet(ipv6(12, 17, UDP), 0x86DD)
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                _, caught = extract(pcap(frame[:34], len(frame) - 34))
                self.assertEqual(caught, [])

    def test_a_rebuild_reports_what_its_parse_did(self) -> None:
        from pcapkit.protocols.misc.pcap.frame.protocol import Frame

        for label, (plen, nxt, body, cut, framing) in FRAMES.items():
            frame = wire.ethernet(ipv6(plen, nxt, body), 0x86DD)
            for value in VALUES:
                with self.subTest(case=label, mimic=value), mimic(value):
                    read, _ = extract(pcap(frame, cut))
                    with reported() as rebuilt:
                        again = Frame.from_data(read.info, num=read.info.number, header=read.header)
                    self.assertEqual(again.data, pcap(frame, cut)[24:])
                    self.assertEqual([item for item in rebuilt if item.startswith('warned:')],
                                     [f'warned: {item}' for item in expected(value, framing, plen)])


class NestedTests(unittest.TestCase):
    """Inside another IP layer, that layer's length and the octets it had on the wire bound the inner one's."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_behind_ipv6_and_ipv4(self) -> None:
        # tshark 5.0.0 flags the inner packet's (8 bytes) where the outer length ends at the datagram,
        # and nothing where the capture cut the outer layer's last 4 octets
        inner = ipv6(12, 17, UDP)
        cases = {
            'IPv6, whole': (wire.ethernet(ipv6(len(inner), 41, inner), 0x86DD), 0, 8),
            'IPv6, cut': (wire.ethernet(ipv6(len(inner) + 4, 41, inner), 0x86DD), 4, None),
            'IPv4, whole': (wire.ethernet(wire.ipv4(inner, proto=41), 0x0800), 0, 8),
        }
        for label, (frame, cut, framing) in cases.items():
            for value in VALUES:
                with self.subTest(case=label, mimic=value), mimic(value):
                    read, caught = extract(pcap(frame, cut))
                    self.assertEqual(caught, expected(value, framing))
                    self.assertTrue(read.protochain.chain.endswith(':IPv6:UDP'))

    def test_an_outer_layer_past_its_octets_bounds_the_inner_one(self) -> None:
        # tshark 5.0.0 counts the octets each outer layer has, no more than it declares, and flags every IPv6 layer
        # past them, as (framing length, Payload Length) below; the IPv4 layer's own flag is #3537's
        middle = ipv6(60, 41, ipv6(16, 17, UDP))
        cases = {
            'IPv6 past the frame, inner fitting': (ipv6(60, 41, ipv6(8, 17, UDP)), 0x86DD, ((48, 60),)),
            'IPv6 past the frame': (ipv6(60, 41, ipv6(16, 17, UDP)), 0x86DD, ((48, 60), (8, 16))),
            'IPv6 past the layer enclosing it': (ipv6(88, 41, middle), 0x86DD, ((48, 60), (8, 16))),
            'IPv6 past the frame, three deep': (ipv6(100, 41, middle), 0x86DD, ((88, 100), (48, 60), (8, 16))),
            'IPv4 past the frame': (ipv4(100, ipv6(16, 17, UDP)), 0x0800, ((8, 16),)),
        }
        for label, (packet, kind, flags) in cases.items():
            for value in VALUES:
                with self.subTest(case=label, mimic=value), mimic(value):
                    _, caught = extract(pcap(wire.ethernet(packet, kind), 0))
                    self.assertCountEqual([item for item in caught if item.startswith('IPv6:')],
                                          [message(*flag) for flag in flags] if value == 'wireshark' else [])


class OnItsOwnTests(unittest.TestCase):
    """Parsed on its own, the data's end is a cut (#2880); behind a link layer, the frame's end."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_parsed_and_rebuilt_on_its_own(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        packet = ipv6(12, 17, UDP)
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                with reported() as messages:
                    read = IPv6(packet)
                    again = IPv6.from_data(read.info)
                self.assertEqual(messages, [])
                self.assertEqual(again.data, packet)

    def test_behind_ethernet(self) -> None:
        # no record lengths, so the frame's octets are those on the wire
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        frame = wire.ethernet(ipv6(12, 17, UDP), 0x86DD)
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                with reported() as parsed:
                    read = Ethernet(frame)
                with reported() as rebuilt:
                    again = Ethernet.from_data(read.info)
                self.assertEqual([item for item in parsed if item.startswith('warned:')],
                                 [f'warned: {item}' for item in expected(value, 8)])
                self.assertEqual(rebuilt, parsed)
                self.assertEqual(again.data, frame)

    def test_behind_ipv6_on_its_own(self) -> None:
        # the outer layer is parsed on its own, but bounds the inner one, as inside a frame
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        inner = ipv6(12, 17, UDP)
        for plen, framing in ((len(inner), 8), (len(inner) + 4, None)):
            packet = ipv6(plen, 41, inner)
            for value in VALUES:
                with self.subTest(plen=plen, mimic=value), mimic(value):
                    with reported() as parsed:
                        read = IPv6(packet)
                    with reported() as rebuilt:
                        again = IPv6.from_data(read.info)
                    self.assertEqual([item for item in parsed if item.startswith('warned:')],
                                     [f'warned: {item}' for item in expected(value, framing)])
                    self.assertEqual(rebuilt, parsed)
                    self.assertEqual(again.data, packet)


class ConstructionTests(unittest.TestCase):
    """A fresh construction whose length runs past the octets it builds is refused under ``wireshark``."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def make(self, **fields: 'Any') -> 'Any':
        """``IPv6.from_fields`` between the two addresses."""
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        return IPv6.from_fields(src=wire.IPV6_A, dst=wire.IPV6_B, **fields)

    def test_the_issues_construction(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for plen, framing in ((12, 8), (9, 8)):
            for value in VALUES:
                with self.subTest(plen=plen, mimic=value):
                    with mimic(value), reported() as messages:
                        if value == 'wireshark':
                            with self.assertRaises(ProtocolError) as caught:
                                self.make(payload_length=plen, next=17, payload=UDP)
                            self.assertEqual(str(caught.exception), message(framing, plen))
                        else:
                            self.assertEqual(self.make(payload_length=plen, next=17, payload=UDP).data,
                                             ipv6(plen, 17, UDP))
                    self.assertEqual([item for item in messages if item.startswith('warned:')], [])

    def test_a_jumbogram(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for value in VALUES:
            with self.subTest(mimic=value), mimic(value), reported():
                if value == 'wireshark':
                    with self.assertRaises(ProtocolError) as caught:
                        self.make(payload_length=0, next=0, payload=JUMBO + UDP)
                    self.assertEqual(str(caught.exception), message(16, 70000, 'Jumbo Payload Length'))
                else:
                    self.assertEqual(self.make(payload_length=0, next=0, payload=JUMBO + UDP).data,
                                     ipv6(0, 0, JUMBO + UDP))

    def test_one_its_octets_hold_builds(self) -> None:
        # the trailer is on the wire, read back as the payload; an equal or computed length is a control
        for plen, trailer in ((12, bytes(4)), (8, b''), (None, b'')):
            for value in VALUES:
                with self.subTest(plen=plen, trailer=trailer, mimic=value):
                    with mimic(value), reported() as messages:
                        made = self.make(payload_length=plen, next=17, payload=UDP, trailer=trailer)
                    self.assertEqual(made.data, ipv6(plen or 8, 17, UDP + trailer))
                    self.assertEqual(messages, [])


class TheInstalledEnginesTests(unittest.TestCase):
    """dpkt and Scapy read the issue's packet as UDP silently, and build its length as given."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def ours(self, value: str) -> bytes:
        """The issue's packet, as :mod:`pcapkit` builds it under ``value``."""
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        with mimic(value), reported() as messages:
            made = IPv6.from_fields(payload_length=12, next=17, src=wire.IPV6_A, dst=wire.IPV6_B, payload=UDP)
        self.assertEqual(messages, [])
        return made.data

    @unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
    def test_scapy(self) -> None:
        from scapy import VERSION
        from scapy.layers.inet import UDP as Scapy_UDP
        from scapy.layers.inet6 import IPv6 as Scapy_IPv6
        from scapy.packet import Padding, Raw

        skip_unless_pinned(self, 'scapy', VERSION)
        theirs = bytes(Scapy_IPv6(plen=12, nh=17, hlim=64, src='2001:db8::1', dst='2001:db8::2') / Raw(UDP))
        self.assertEqual(theirs, self.ours('scapy'))
        with warnings.catch_warnings():
            warnings.simplefilter('error')
            read = Scapy_IPv6(theirs)
        self.assertEqual(bytes(read[Scapy_UDP]), UDP)
        self.assertFalse(read.haslayer(Padding))

    @unittest.skipUnless(HAS_DPKT, 'dpkt not installed')
    def test_dpkt(self) -> None:
        from dpkt.ip6 import IP6
        from dpkt.udp import UDP as Dpkt_UDP

        theirs = bytes(IP6(v_fc_flow=0x60000000, plen=12, nxt=17, hlim=64, src=wire.IPV6_A, dst=wire.IPV6_B,
                           data=UDP))
        self.assertEqual(theirs, self.ours('dpkt'))
        with warnings.catch_warnings():
            warnings.simplefilter('error')
            read = IP6(theirs)
        self.assertIsInstance(read.data, Dpkt_UDP)
        self.assertEqual(len(read.data), len(UDP))


if __name__ == '__main__':
    unittest.main()
