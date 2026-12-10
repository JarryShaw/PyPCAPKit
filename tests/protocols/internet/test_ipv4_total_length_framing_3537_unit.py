# -*- coding: utf-8 -*-
"""Under ``PCAPKIT_MIMIC=wireshark``, an IPv4 Total Length past the octets on the wire warns, and a
capture cut does not (GitHub issue #3537).

The IPv4 twin of #3531, found in #3535's cross-review: Ethernet, then IPv4 of Total Length 40 over 28
octets, read as ``UDP`` silently under every value, while tshark 5.0.0 flags ``ip.bogus_ip_length``
(Error/Protocol, severity 8388608), "IPv4 total length exceeds packet length (28 bytes)".
``dissect_ip_v4`` compares the Total Length, which counts the header (RFC 791 section 3.1), with
``tvb_reported_length``, the octets on the wire, so a capture cut counts as it does for IPv6. Under a
value the engine reads on but flags, ruled (B) on #3316, ``wireshark`` warns on a parse and a rebuild
and refuses a fresh construction. Unset, ``dpkt`` and ``scapy`` read and build it silently, as dpkt
1.9.8 and Scapy 2.8.0 do; Scapy on the release CI pins alone (#3404).

IPv4 and IPv6 count the octets on the wire through one helper,
:func:`~pcapkit.corekit.schema.short_read.framing_length`: inside a frame, its PCAP record's or
PCAP-NG block's lengths, and inside another IP layer, the length that layer declares, but no more
than it had on the wire, as :func:`~pcapkit.corekit.schema.short_read.carry_framing` carries them,
so pcapkit flags each layer of a nested pair that tshark does. Parsed on its own, the data's end is
a cut (#2880), and nothing is checked. Every octet string is built here.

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

#: The issue's IPv4 packet, Total Length 40 over a 20-octet header and an 8-octet UDP datagram.
ISSUE = bytes.fromhex('450000280000000040116ab201020304050607080001000200080000')
UDP = ISSUE[20:]

#: Frames behind Ethernet, measured against tshark 5.0.0: Total Length, the octets after the header,
#: the octets the capture cut off the frame, and the framing length it flags, if any.
FRAMES = {
    'the issue': (40, UDP, 0, 28),
    'one octet past': (29, UDP, 0, 28),
    'Ethernet padding counted': (30, UDP[:4] + bytes(2), 0, 26),
    'a cut short of it': (40, UDP, 4, 32),
    'a cut reaching it': (40, UDP, 12, None),
    'a cut past it': (40, UDP, 20, None),
    'a whole datagram': (28, UDP, 0, None),
    'a whole datagram cut after it': (28, UDP, 4, None),
}


#: IP inside IP behind Ethernet, measured against tshark 5.0.0: the framing length it flags of the
#: outer layer and of the inner one, if any, with the outer, the inner or both past the datagram, by
#: 32 and 12 octets, or the inner with 12 octets captured after the outer, read as each of
#: :data:`CAPTURES`.
NESTED = {
    ('IPv4', 'IPv4'): {
        'outer past': ((48, None), (48, None), (52, None), (68, None)),
        'inner past': ((None, 28), (None, 28), (None, 28), (None, 28)),
        'both past': ((48, 28), (48, 28), (52, 32), (68, None)),
        'inner past, a trailer after the outer': ((None, 28), (None, 28), (None, 28), (None, 28)),
    },
    ('IPv4', 'IPv6'): {
        'outer past': ((68, None), (68, None), (72, None), (88, None)),
        'inner past': ((None, 8), (None, 8), (None, 8), (None, 8)),
        'both past': ((68, 8), (68, 8), (72, 12), (88, None)),
        'inner past, a trailer after the outer': ((None, 8), (None, 8), (None, 8), (None, 8)),
    },
    ('IPv6', 'IPv4'): {
        'outer past': ((28, None), (28, None), (32, None), (48, None)),
        'inner past': ((None, 28), (None, 28), (None, 28), (None, 28)),
        'both past': ((28, 28), (28, 28), (32, 32), (48, None)),
        'inner past, a trailer after the outer': ((None, 28), (None, 28), (None, 28), (None, 28)),
    },
    ('IPv6', 'IPv6'): {
        'outer past': ((48, None), (48, None), (52, None), (68, None)),
        'inner past': ((None, 8), (None, 8), (None, 8), (None, 8)),
        'both past': ((48, 8), (48, 8), (52, 12), (68, None)),
        'inner past, a trailer after the outer': ((None, 8), (None, 8), (None, 8), (None, 8)),
    },
}

#: How :data:`NESTED` reads each packet: its label, the octets the capture leaves off its end, and
#: the octets the record's original length counts past those captured.
CAPTURES = (('whole', 0, 0), ('cut 4 octets short', 4, 4), ('4 octets more on the wire', 0, 4),
            ('20 octets more on the wire', 0, 20))


def ipv4(total: int, body: bytes, *, proto: int = 17, flags: int = 0) -> bytes:
    """An IPv4 packet as the issue's, its Total Length, Protocol and flags word as given, then ``body``."""
    header = bytearray(struct.pack('!BBHHHBBH4s4s', 0x45, 0, total, 0, flags, 64, proto, 0,
                                   bytes([1, 2, 3, 4]), bytes([5, 6, 7, 8])))
    header[10:12] = wire.checksum(bytes(header)).to_bytes(2, 'big')
    return bytes(header) + body


def ipv6(plen: int, nxt: int, body: bytes) -> bytes:
    """An IPv6 packet, its Payload Length as given, then ``body``."""
    return b'\x60\x00\x00\x00' + plen.to_bytes(2, 'big') + bytes([nxt, 64]) + wire.IPV6_A + wire.IPV6_B + body


def message(framing: int, total: int = 40, alias: str = 'IPv4') -> str:
    """What ``wireshark`` reports a Total Length, or IPv6's Payload Length, ``total`` past ``framing`` octets with."""
    name = 'Total Length' if alias == 'IPv4' else 'Payload Length'
    return f'{alias}: {name} {total} exceeds the framing length of {framing} octets'


def nested(outer: str, inner: str, past: str) -> 'tuple[bytes, list[tuple[str, int]]]':
    """IP inside IP in an Ethernet frame, as :data:`NESTED` reads it, and each layer's alias and length."""
    over = 12 if past.startswith(('inner', 'both')) else 0
    body = ipv4(28 + over, UDP) if inner == 'IPv4' else ipv6(8 + over, 17, UDP)
    extra = 32 if past.startswith(('outer', 'both')) else 0
    trailer = bytes(12) if 'trailer' in past else b''
    proto = 4 if inner == 'IPv4' else 41
    if outer == 'IPv4':
        packet, length = ipv4(20 + len(body) + extra, body, proto=proto), 20 + len(body) + extra
    else:
        packet, length = ipv6(len(body) + extra, proto, body), len(body) + extra
    return (wire.ethernet(packet + trailer, 0x0800 if outer == 'IPv4' else 0x86DD),
            [(outer, length), (inner, (28 if inner == 'IPv4' else 8) + over)])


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


def expected(value: 'Optional[str]', framing: 'Optional[int]', total: int = 40) -> 'list[str]':
    """What a parse under ``value`` warns of, given the framing length tshark flags, if any."""
    return [] if value != 'wireshark' or framing is None else [message(framing, total)]


class FrameTests(unittest.TestCase):
    """Inside a frame, the record's original length tells a capture cut from a length past the wire."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_the_issues_packet(self) -> None:
        self.assertEqual(ipv4(40, UDP), ISSUE)

    def test_pcap_and_pcapng(self) -> None:
        for label, (total, body, cut, framing) in FRAMES.items():
            frame = wire.ethernet(ipv4(total, body), 0x0800)
            for writer in (pcap, pcapng):
                for value in VALUES:
                    with self.subTest(case=label, capture=writer.__name__, mimic=value), mimic(value):
                        read, caught = extract(writer(frame, cut))
                        self.assertEqual(caught, expected(value, framing, total))
                        # read alike under every value: every octet past the header the payload, no trailer
                        self.assertEqual(read['IPv4'].info.get('trailer', b''), b'')
                        self.assertEqual(bytes(read['IPv4'].payload), body)

    def test_a_fragment(self) -> None:
        # tshark 5.0.0 flags either alike, the later one's octets read as data
        for flags, chain in ((0x2000, 'Ethernet:IPv4:UDP'), (1, 'Ethernet:IPv4:Raw')):
            frame = wire.ethernet(ipv4(40, UDP, flags=flags), 0x0800)
            for value in VALUES:
                with self.subTest(flags=flags, mimic=value), mimic(value):
                    read, caught = extract(pcap(frame, 0))
                    self.assertEqual(caught, expected(value, 28))
                    self.assertEqual(read.protochain.chain, chain)

    def test_a_header_the_capture_cuts_is_not_checked(self) -> None:
        # tshark 5.0.0 flags 28 bytes once the header holds the Total Length; pcapkit keeps a header the
        # capture cuts as Raw, and checks one it holds whole, as the row states
        frame = wire.ethernet(ISSUE, 0x0800)
        for held, framing in ((4, None), (12, None), (19, None), (20, 28)):
            for value in VALUES:
                with self.subTest(held=held, mimic=value), mimic(value):
                    read, caught = extract(pcap(frame[:14 + held], len(ISSUE) - held))
                    self.assertEqual(caught, expected(value, framing))
                    self.assertEqual(read.protochain.chain.split(':')[1],
                                     'IPv4' if framing else 'Internet_Protocol_version_4')

    def test_a_rebuild_reports_what_its_parse_did(self) -> None:
        from pcapkit.protocols.misc.pcap.frame.protocol import Frame

        for label, (total, body, cut, framing) in FRAMES.items():
            frame = wire.ethernet(ipv4(total, body), 0x0800)
            for value in VALUES:
                with self.subTest(case=label, mimic=value), mimic(value):
                    read, _ = extract(pcap(frame, cut))
                    with reported() as rebuilt:
                        again = Frame.from_data(read.info, num=read.info.number, header=read.header)
                    self.assertEqual(again.data, pcap(frame, cut)[24:])
                    self.assertEqual([item for item in rebuilt if item.startswith('warned:')],
                                     [f'warned: {item}' for item in expected(value, framing, total)])


class NestedTests(unittest.TestCase):
    """Inside another IP layer, that layer's length and the octets it had on the wire bound the inner one's."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_behind_ipv4_and_ipv6(self) -> None:
        # tshark 5.0.0 flags the inner packet's framing length where the outer length ends at the
        # datagram, the capture's cut counted, and nothing where the cut reaches the inner Total Length
        inner = ipv4(40, UDP)
        cases = {
            'IPv4, whole': (wire.ethernet(ipv4(20 + len(inner), inner, proto=4), 0x0800), 0, 28),
            'IPv4, cut': (wire.ethernet(ipv4(20 + len(inner) + 12, inner, proto=4), 0x0800), 12, None),
            'IPv6, whole': (wire.ethernet(ipv6(len(inner), 4, inner), 0x86DD), 0, 28),
            'IPv6, cut short of it': (wire.ethernet(ipv6(len(inner) + 4, 4, inner), 0x86DD), 4, 32),
        }
        for label, (frame, cut, framing) in cases.items():
            for value in VALUES:
                with self.subTest(case=label, mimic=value), mimic(value):
                    read, caught = extract(pcap(frame, cut))
                    self.assertEqual(caught, expected(value, framing))
                    self.assertTrue(read.protochain.chain.endswith(':IPv4:UDP'))

    def test_an_outer_layer_past_its_octets(self) -> None:
        # tshark 5.0.0 flags each layer past the octets it has, no more than the outer one declares, a cut
        # counted, so a declared length past the wire hides no flag of the layer inside it
        hopopt = bytes([4, 0, 1, 4, 0, 0, 0, 0])
        cases = {
            "the issue's, IPv6 in IPv4": ((wire.ethernet(ipv4(100, ipv6(16, 17, UDP), proto=41), 0x0800), 0),
                                          [message(68, 100), message(8, 16, 'IPv6')]),
            'IPv4 behind a Hop-by-Hop Options header': (
                (wire.ethernet(ipv6(68, 0, hopopt + ipv4(60, UDP)), 0x86DD), 0),
                [message(36, 68, 'IPv6'), message(28, 60)]),
        }
        for (outer, inner), rows in NESTED.items():
            cases[f'{inner} in {outer}, neither past'] = ((nested(outer, inner, 'neither past')[0], 0), [])
            for past, flags in rows.items():
                frame, layers = nested(outer, inner, past)
                for (capture, short, cut), framings in zip(CAPTURES, flags):
                    cases[f'{inner} in {outer}, {past}, {capture}'] = (
                        (frame[:len(frame) - short], cut),
                        [message(framing, length, alias)
                         for (alias, length), framing in zip(layers, framings) if framing is not None])
        for label, ((frame, cut), flagged) in cases.items():
            for value in VALUES:
                with self.subTest(case=label, mimic=value), mimic(value):
                    _, caught = extract(pcap(frame, cut))
                    self.assertCountEqual([item for item in caught if 'framing length' in item],
                                          flagged if value == 'wireshark' else [])

    def test_a_header_an_enclosing_length_cuts_is_not_checked(self) -> None:
        # tshark 5.0.0 flags the inner layer past the octets the outer length leaves it once they hold its
        # Total Length, beside "Malformed Packet"; pcapkit keeps a header they cut as Raw, as the row states
        from pcapkit.protocols.misc.raw.protocol import Raw

        inner = ipv4(40, UDP)
        cases = {f'IPv6 of Payload Length {plen}': wire.ethernet(ipv6(plen, 4, inner), 0x86DD) for plen in (4, 12, 19)}
        cases.update({f'IPv4 of Total Length {total}': wire.ethernet(ipv4(total, inner, proto=4), 0x0800)
                      for total in (32, 39)})
        for label, frame in cases.items():
            for value in VALUES:
                with self.subTest(case=label, mimic=value), mimic(value):
                    read, caught = extract(pcap(frame, 0))
                    self.assertEqual([item for item in caught if 'framing length' in item], [])
                    self.assertIsInstance(read.payload.payload.payload, Raw)

    def test_a_nested_rebuild_reports_what_its_parse_did(self) -> None:
        from pcapkit.protocols.misc.pcap.frame.protocol import Frame

        for outer, inner in NESTED:
            frame, _ = nested(outer, inner, 'both past')
            for capture, short, cut in CAPTURES:
                data = pcap(frame[:len(frame) - short], cut)
                for value in VALUES:
                    with self.subTest(outer=outer, inner=inner, capture=capture, mimic=value), mimic(value):
                        read, caught = extract(data)
                        with reported() as rebuilt:
                            again = Frame.from_data(read.info, num=read.info.number, header=read.header)
                        self.assertEqual(again.data, data[24:])
                        self.assertCountEqual(
                            [item for item in rebuilt if item.startswith('warned:') and 'framing length' in item],
                            [f'warned: {item}' for item in caught if 'framing length' in item])


class ZeroTotalLengthTests(unittest.TestCase):
    """Behind an IPv4 Total Length of 0, the octets on the wire past its data count as a cut (#3541)."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_a_layer_behind_a_total_length_of_0(self) -> None:
        from pcapkit.protocols.misc.pcap.frame.protocol import Frame

        # tshark 5.0.0 hands a layer of no declared length the octets on the wire, a cut counted, so the
        # one inside it is flagged past those, and not past those the capture cut
        v6 = ipv4(0, ipv6(175, 17, UDP), proto=41)
        v4 = ipv4(0, ipv4(60, UDP), proto=4)
        fits = ipv4(0, ipv6(8, 17, UDP), proto=41)
        cases = {
            'IPv6 behind it, inside IPv4, 20 octets more on the wire': (
                wire.ethernet(ipv4(65535, v6, proto=4), 0x0800), 0, 20,
                [message(108, 65535), message(28, 175, 'IPv6')]),
            'IPv6 behind it, inside IPv4, whole': (
                wire.ethernet(ipv4(65535, v6, proto=4), 0x0800), 0, 0, [message(88, 65535), message(8, 175, 'IPv6')]),
            'IPv4 behind it, inside IPv6, 20 octets more on the wire': (
                wire.ethernet(ipv6(100, 4, v4), 0x86DD), 0, 20, [message(68, 100, 'IPv6'), message(48, 60)]),
            'IPv4 behind it, inside IPv6, whole': (
                wire.ethernet(ipv6(100, 4, v4), 0x86DD), 0, 0, [message(48, 100, 'IPv6'), message(28, 60)]),
            'IPv6 behind it, inside IPv4, cut 4 octets short': (
                wire.ethernet(ipv4(100, v6, proto=4), 0x0800), 4, 4, [message(88, 100), message(8, 175, 'IPv6')]),
            'IPv6 that fits behind it, inside IPv4, cut 3 octets short, 23 more on the wire': (
                wire.ethernet(ipv4(100, fits, proto=4), 0x0800), 3, 23, []),
            'IPv6 that fits behind it, inside IPv4, cut 3 octets short': (
                wire.ethernet(ipv4(100, fits, proto=4), 0x0800), 3, 3, [message(88, 100)]),
            'IPv6 behind it, 20 octets more on the wire': (
                wire.ethernet(v6, 0x0800), 0, 20, [message(28, 175, 'IPv6')]),
        }
        for label, (frame, short, cut, flagged) in cases.items():
            data = pcap(frame[:len(frame) - short], cut)
            for value in VALUES:
                with self.subTest(case=label, mimic=value), mimic(value):
                    read, caught = extract(data)
                    with reported() as rebuilt:
                        again = Frame.from_data(read.info, num=read.info.number, header=read.header)
                    self.assertCountEqual([item for item in caught if 'framing length' in item],
                                          flagged if value == 'wireshark' else [])
                    self.assertEqual(again.data, data[24:])
                    self.assertCountEqual(
                        [item for item in rebuilt if item.startswith('warned:') and 'framing length' in item],
                        [f'warned: {item}' for item in caught if 'framing length' in item])


class OnItsOwnTests(unittest.TestCase):
    """Parsed on its own, the data's end is a cut (#2880); behind a link layer, the frame's end."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_parsed_and_rebuilt_on_its_own(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                with reported() as messages:
                    read = IPv4(ISSUE)
                    again = IPv4.from_data(read.info)
                self.assertEqual(messages, [])
                self.assertEqual(again.data, ISSUE)

    def test_behind_ethernet(self) -> None:
        # no record lengths, so the frame's octets are those on the wire
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        frame = wire.ethernet(ISSUE, 0x0800)
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                with reported() as parsed:
                    read = Ethernet(frame)
                with reported() as rebuilt:
                    again = Ethernet.from_data(read.info)
                self.assertEqual([item for item in parsed if item.startswith('warned:')],
                                 [f'warned: {item}' for item in expected(value, 28)])
                self.assertEqual(rebuilt, parsed)
                self.assertEqual(again.data, frame)

    def test_behind_ipv4_on_its_own(self) -> None:
        # the outer layer is parsed on its own, but bounds the inner one, as inside a frame
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        for total, framing in ((20 + len(ISSUE), 28), (20 + len(ISSUE) + 12, None)):
            packet = ipv4(total, ISSUE, proto=4)
            for value in VALUES:
                with self.subTest(total=total, mimic=value), mimic(value):
                    with reported() as parsed:
                        read = IPv4(packet)
                    with reported() as rebuilt:
                        again = IPv4.from_data(read.info)
                    self.assertEqual([item for item in parsed if item.startswith('warned:')],
                                     [f'warned: {item}' for item in expected(value, framing)])
                    self.assertEqual(rebuilt, parsed)
                    self.assertEqual(again.data, packet)


class ConstructionTests(unittest.TestCase):
    """A fresh construction whose Total Length runs past the octets it builds is refused under ``wireshark``."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def make(self, **fields: 'Any') -> 'Any':
        """``IPv4.from_fields`` as the issue's packet, UDP between its two addresses."""
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        return IPv4.from_fields(ttl=64, protocol=17, src='1.2.3.4', dst='5.6.7.8', **fields)

    def test_the_issues_construction(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for total in (40, 29):
            for value in VALUES:
                with self.subTest(total=total, mimic=value):
                    with mimic(value), reported() as messages:
                        if value == 'wireshark':
                            with self.assertRaises(ProtocolError) as caught:
                                self.make(total_length=total, payload=UDP)
                            self.assertEqual(str(caught.exception), message(28, total))
                        else:
                            self.assertEqual(self.make(total_length=total, payload=UDP).data, ipv4(total, UDP))
                    self.assertEqual([item for item in messages if item.startswith('warned:')], [])

    def test_one_its_octets_hold_builds(self) -> None:
        # the trailer is on the wire, read back as the payload; an equal or computed length is a control
        for total, trailer in ((40, bytes(12)), (28, b''), (None, b'')):
            for value in VALUES:
                with self.subTest(total=total, trailer=trailer, mimic=value):
                    with mimic(value), reported() as messages:
                        made = self.make(total_length=total, payload=UDP, trailer=trailer)
                    self.assertEqual(made.data, ipv4(total or 28, UDP + trailer))
                    self.assertEqual(messages, [])


class SharedHelperTests(unittest.TestCase):
    """``framing_length`` checks nothing where the data's end may be a cut."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_a_header_the_data_ends_inside(self) -> None:
        from pcapkit.corekit.schema.short_read import framing_length
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.utilities.contextvars import frame_depth

        read = IPv4(ISSUE)
        token = frame_depth.set(1)
        try:
            self.assertEqual(framing_length(read, len(read), len(read) + 4), 32)
            read.__header__.__dict__['__short_read__'] = ('src', 2)
            self.assertIsNone(framing_length(read, len(read), len(read) + 4))
            read.__header__.__dict__['__short_read__'] = ('payload', 0)
            self.assertEqual(framing_length(read, len(read), len(read)), 28)
        finally:
            frame_depth.reset(token)

    def test_on_its_own(self) -> None:
        from pcapkit.corekit.schema.short_read import framing_length
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        read = IPv4(ISSUE)
        self.assertIsNone(framing_length(read, len(read), len(read) + 4))

    def test_an_enclosing_layer_carries_its_octets_on_the_wire(self) -> None:
        from pcapkit.corekit.schema.short_read import carry_framing, framing_length
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.utilities.contextvars import frame_depth

        read = IPv4(ISSUE)
        token = frame_depth.set(1)
        try:
            # the octets declared past the data, no more than the enclosing layer had past its own
            with carry_framing(40, 36):
                self.assertEqual(framing_length(read, len(read), len(read) + 12), 32)
                self.assertEqual(framing_length(read, len(read), len(read) + 2), 30)
                with carry_framing(None, 0):
                    self.assertEqual(framing_length(read, len(read), len(read) + 12), 32)
            # all of those where it declares no length, as behind a Total Length of 0 (#3541)
            with carry_framing(40, 36, declared=False):
                self.assertEqual(framing_length(read, len(read), len(read) + 12), 40)
                self.assertEqual(framing_length(read, len(read), len(read) + 2), 32)
            self.assertEqual(framing_length(read, len(read), len(read) + 12), 40)
        finally:
            frame_depth.reset(token)


class TheInstalledEnginesTests(unittest.TestCase):
    """dpkt and Scapy read the issue's packet as UDP silently, and build its Total Length as given."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def ours(self, value: str) -> bytes:
        """The issue's packet, as :mod:`pcapkit` builds it under ``value``."""
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        with mimic(value), reported() as messages:
            made = IPv4.from_fields(total_length=40, ttl=64, protocol=17, src='1.2.3.4', dst='5.6.7.8',
                                    payload=UDP)
        self.assertEqual(messages, [])
        return made.data

    @unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
    def test_scapy(self) -> None:
        from scapy import VERSION
        from scapy.layers.inet import IP as Scapy_IP
        from scapy.layers.inet import UDP as Scapy_UDP
        from scapy.packet import Padding, Raw

        skip_unless_pinned(self, 'scapy', VERSION)
        theirs = bytes(Scapy_IP(len=40, id=0, ttl=64, proto=17, src='1.2.3.4', dst='5.6.7.8') / Raw(UDP))
        self.assertEqual(theirs, self.ours('scapy'))
        with warnings.catch_warnings():
            warnings.simplefilter('error')
            read = Scapy_IP(theirs)
        self.assertEqual(bytes(read[Scapy_UDP]), UDP)
        self.assertFalse(read.haslayer(Padding))

    @unittest.skipUnless(HAS_DPKT, 'dpkt not installed')
    def test_dpkt(self) -> None:
        from dpkt.ip import IP
        from dpkt.udp import UDP as Dpkt_UDP

        # ``IP.__bytes__`` recomputes ``len`` beside a zero ``sum``, so the checksum is given
        theirs = bytes(IP(v_hl=0x45, len=40, ttl=64, p=17, sum=int.from_bytes(ISSUE[10:12], 'big'),
                          src=bytes([1, 2, 3, 4]), dst=bytes([5, 6, 7, 8]), data=UDP))
        self.assertEqual(theirs, self.ours('dpkt'))
        with warnings.catch_warnings():
            warnings.simplefilter('error')
            read = IP(theirs)
        self.assertIsInstance(read.data, Dpkt_UDP)
        self.assertEqual(len(read.data), len(UDP))


if __name__ == '__main__':
    unittest.main()
