# -*- coding: utf-8 -*-
"""SCTP user-message reassembly on the DPKT and Scapy engines (GitHub issue #3188).

:func:`pcapkit.toolkit.dpkt.sctp_reassembly` and :func:`pcapkit.toolkit.scapy.sctp_reassembly`
read each engine's own SCTP chunks, best effort (#1687). Where an engine reads a frame's chunks
as the default engine does, its records are :func:`pcapkit.toolkit.pcap.sctp_reassembly`'s; where
its own decoding stops short, the gap is pinned as the engines page records it. From a capture,
both engines feed SCTP reassembly rather than dropping it.

Every case builds its frames and captures in memory, written to a temporary file for the
engines that open one by name.

"""
from __future__ import annotations

import importlib.util
import io
import os
import struct
import tempfile
import unittest
import warnings
from ipaddress import ip_address
from typing import TYPE_CHECKING

from tests._support import close_extractor, reimport_once_per_class

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): drives third-party engines whose installable releases vary by
#: interpreter.
__tier__ = 'ALL'

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)

#: The association direction the chunks below travel, and its verification tag.
SRC, DST = ip_address('192.0.2.1'), ip_address('198.51.100.1')
SPORT, DPORT, VTAG = 2905, 38412, 0x1234ABCD
#: Capture timestamp of the first frame; each later one is a second on.
EPOCH = 1500000000


def _flags(*, U: bool = False, B: bool = False, E: bool = False) -> int:
    """The ``U``, ``B`` and ``E`` bits of a DATA or I-DATA chunk's flags."""
    return (U << 2) | (B << 1) | E


def data(tsn: int, payload: bytes, *, length: 'Optional[int]' = None, **bits: bool) -> bytes:
    """A DATA chunk (RFC 9260, section 3.3.1) on stream 1 with SSN 7 and PPID 60, padded."""
    chunk = struct.pack('!BBHIHHI', 0, _flags(**bits), 16 + len(payload) if length is None else length,
                        tsn, 1, 7, 60) + payload
    return chunk + bytes(-len(chunk) % 4)


def idata(tsn: int, payload: bytes, *, fsn: int = 0, **bits: bool) -> bytes:
    """An I-DATA chunk (RFC 8260, section 2.1) on stream 2 with MID 9, its PPID 46 on the B fragment."""
    field = 46 if bits.get('B') else fsn
    chunk = struct.pack('!BBHIHHII', 64, _flags(**bits), 20 + len(payload), tsn, 2, 0, 9, field) + payload
    return chunk + bytes(-len(chunk) % 4)


def chunk(kind: int, value: bytes = b'') -> bytes:
    """A chunk of type ``kind`` and value ``value``, padded (RFC 9260, section 3.2)."""
    octets = struct.pack('!BBH', kind, 0, 4 + len(value)) + value
    return octets + bytes(-len(octets) % 4)


def sctp(*chunks: bytes) -> bytes:
    """An SCTP packet along the direction above, its checksum left zero."""
    return struct.pack('!HHII', SPORT, DPORT, VTAG, 0) + b''.join(chunks)


def ipv4(payload: bytes, *, src: bytes = SRC.packed, dst: bytes = DST.packed, protocol: int = 132,
         offset: int = 0, total: 'Optional[int]' = None) -> bytes:
    """An IPv4 datagram with a zero checksum; ``offset`` is the flags and fragment offset word."""
    return struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(payload) if total is None else total, 1, offset, 64,
                       protocol, 0, src, dst) + payload


def ipv6(payload: bytes) -> bytes:
    """An IPv6 datagram carrying SCTP."""
    return struct.pack('!IHBB16s16s', 6 << 28, len(payload), 132, 64, ip_address('2001:db8::1').packed,
                       ip_address('2001:db8::2').packed) + payload


def ether(packet: bytes, ethertype: int = 0x0800) -> bytes:
    return b'\xbb' * 6 + b'\xaa' * 6 + ethertype.to_bytes(2, 'big') + packet


def pcap(frames: 'list[bytes]') -> bytes:
    """A microsecond little-endian Ethernet PCAP holding ``frames``, one second apart."""
    out = struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 0xFFFF, 1)
    for (num, octets) in enumerate(frames):
        out += struct.pack('<IIII', EPOCH + num, 0, len(octets), len(octets)) + octets
    return out


def pcapng(frames: 'list[bytes]') -> bytes:
    """A little-endian PCAP-NG holding ``frames`` on an Ethernet interface, one second apart."""
    def block(kind: int, body: bytes) -> bytes:
        body += bytes(-len(body) % 4)
        return struct.pack('<II', kind, len(body) + 12) + body + struct.pack('<I', len(body) + 12)

    out = block(0x0A0D0D0A, struct.pack('<IHHq', 0x1A2B3C4D, 1, 0, -1)) + block(1, struct.pack('<HHI', 1, 0, 0xFFFF))
    for (num, octets) in enumerate(frames):
        ticks = (EPOCH + num) * 10 ** 6
        out += block(6, struct.pack('<IIIII', 0, ticks >> 32, ticks & 0xFFFFFFFF, len(octets), len(octets)) + octets)
    return out


_CUT = sctp(data(1, b'abcd', B=True), data(2, b'efghijkl'))

#: Each frame, and the TSNs of the records each engine's adapter makes of it, :data:`None`
#: for none; an engine left out makes the default engine's.
FRAMES = {
    'bundle': (ether(ipv4(sctp(data(10, b'abcd', B=True), data(50, b'whole', B=True, E=True),
                               idata(5, b'wxyz', fsn=3, U=True, E=True), chunk(11)))), {'PCAP': [10, 5]}),
    'over IPv6': (ether(ipv6(sctp(data(10, b'abcd', E=True))), 0x86DD), {'PCAP': [10]}),
    'IPv4 in IPv4': (ether(ipv4(ipv4(sctp(data(10, b'abcd', B=True)), src=bytes([10, 0, 0, 1]),
                                     dst=bytes([10, 0, 0, 2])), protocol=4)), {'PCAP': [10]}),
    'a chunk the capture cut': (ether(ipv4(_CUT[:-5], total=20 + len(_CUT))), {'PCAP': [1]}),
    'a first fragment': (ether(ipv4(_CUT[:-6], offset=0x2000)), {'PCAP': [1]}),
    'a later fragment': (ether(ipv4(sctp(data(1, b'abcd', B=True)), offset=185)), {'PCAP': None}),
    'quoted by ICMP': (ether(ipv4(struct.pack('!BBHI', 3, 3, 0, 0) + ipv4(sctp(data(1, b'abcd', B=True))),
                                  src=DST.packed, dst=SRC.packed, protocol=1)), {'PCAP': None}),
    'unfragmented': (ether(ipv4(sctp(data(1, b'whole', B=True, E=True)))), {'PCAP': None}),
    'no DATA chunk': (ether(ipv4(sctp(chunk(11)))), {'PCAP': None}),
    'a Length short of the fields': (ether(ipv4(sctp(data(1, b'abcd', B=True, length=10)))), {'PCAP': None}),
    'not SCTP': (ether(ipv4(sctp(data(1, b'abcd', B=True)), protocol=253)), {'PCAP': None}),
    'not IP': (ether(struct.pack('!HHBBH6s4s6s4s', 1, 0x0800, 6, 4, 1, bytes(6), SRC.packed, bytes(6),
                                 DST.packed), 0x0806), {'PCAP': None}),
    # the gaps: DPKT pads DATA chunks alone, and Scapy stops at a chunk it has no class for
    # or reads at another length than its Length padded
    # DPKT and Scapy skip a fragment with no user data, which the default engine keeps
    # as a record (RFC 9260 section 6.9, #3215); #3214 aligns them
    'no user data': (ether(ipv4(sctp(data(1, b'', B=True)))), {'PCAP': [1], 'DPKT': None, 'Scapy': None}),
    'unaligned I-DATA, then DATA': (ether(ipv4(sctp(idata(5, b'vwxyz', B=True), data(12, b'q', B=True)))),
                                    {'PCAP': [5, 12], 'DPKT': [5]}),
    'unaligned I-DATA, last': (ether(ipv4(sctp(idata(5, b'xyz', B=True)))), {'PCAP': [5], 'DPKT': None}),
    'unaligned PAD, then DATA': (ether(ipv4(sctp(chunk(0x84, bytes(5)), data(3, b'q', B=True)))),
                                 {'PCAP': [3], 'DPKT': None, 'Scapy': None}),
    'unknown chunk type, then DATA': (ether(ipv4(sctp(chunk(0xBF, b'abcd'), data(3, b'q', B=True)))),
                                      {'PCAP': [3], 'Scapy': None}),
}

#: Three frames of a DATA message and an I-DATA message, each split over all three and
#: bundled together, its I-DATA fragments four octets each, so every engine reads them.
CAPTURE = [
    ether(ipv4(sctp(data(10, b'abc', B=True), idata(7, b'wxyz', B=True)))),
    ether(ipv4(sctp(idata(9, b'!!!!', fsn=2, E=True), data(12, b'ghi', E=True)))),
    ether(ipv4(sctp(data(11, b'def'), idata(8, b'uvst', fsn=1)))),
]


def tsns(records: 'Any') -> 'Optional[list[int]]':
    return None if records is None else [record.tsn for record in records]


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class AdapterCase(unittest.TestCase):
    """Each engine's records of :data:`FRAMES`, checked against the default engine's."""

    #: Engine class name, a key of each frame's expectations.
    ENGINE = ''

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def adapt(self, num: int, frame: bytes) -> 'Any':
        """The adapter's records of ``frame``, the ``num``-th of a capture."""
        raise NotImplementedError

    def check_each_frame(self) -> None:
        """Compare the adapter's records of each of :data:`FRAMES` with its expectations."""
        from pcapkit import extract
        from pcapkit.toolkit.pcap import sctp_reassembly

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            extractor = extract(fin=io.BytesIO(pcap([frame for (frame, _) in FRAMES.values()])), store=True)
        self.addCleanup(close_extractor, extractor)
        for (num, ((name, (frame, want)), parsed)) in enumerate(zip(FRAMES.items(), extractor.frame), 1):
            with self.subTest(frame=name):
                default = sctp_reassembly(parsed)
                self.assertEqual(tsns(default), want['PCAP'])
                records = self.adapt(num, frame)
                self.assertEqual(tsns(records), want.get(self.ENGINE, want['PCAP']))
                if self.ENGINE not in want:
                    self.assertEqual(records, default)


@unittest.skipUnless(importlib.util.find_spec('dpkt') is not None, 'dpkt not installed')
class DPKTAdapterTests(AdapterCase):
    """:func:`pcapkit.toolkit.dpkt.sctp_reassembly`, on DPKT's own SCTP layer."""

    ENGINE = 'DPKT'

    def test_each_frame(self) -> None:
        self.check_each_frame()

    def adapt(self, num: int, frame: bytes) -> 'Any':
        import dpkt

        from pcapkit.toolkit.dpkt import sctp_reassembly

        return sctp_reassembly(dpkt.ethernet.Ethernet(frame), float(EPOCH + num - 1), count=num)

    def test_the_fields_after_the_chunk_header_are_read_off_its_value(self) -> None:
        from pcapkit.const.sctp.chunk import Chunk
        from pcapkit.const.sctp.payload_protocol_identifier import PayloadProtocolIdentifier as PPID

        first, later = self.adapt(1, ether(ipv4(sctp(data(10, b'abcd', B=True, U=True),
                                                     idata(5, b'wxyz', fsn=3, E=True)))))
        self.assertEqual((first.bufid, first.src, first.dst, first.num, first.timestamp),
                         ((SPORT, DPORT, VTAG), SRC, DST, 1, float(EPOCH)))
        self.assertEqual((first.chunk, first.tsn, first.stream_id, first.unordered, first.beginning, first.ending,
                          first.ssn, first.mid, first.fsn, first.ppid, first.payload),
                         (Chunk.Payload_Data, 10, 1, True, True, False, 7, None, None, PPID(60), b'abcd'))
        self.assertEqual((later.chunk, later.tsn, later.stream_id, later.unordered, later.beginning, later.ending,
                          later.ssn, later.mid, later.fsn, later.ppid, later.payload),
                         (Chunk.Payload_Data_supporting_Interleaving, 5, 2, False, False, True, None, 9, 3, None,
                          b'wxyz'))
        (start,) = self.adapt(1, ether(ipv4(sctp(idata(5, b'wxyz', B=True)))))
        self.assertEqual((start.fsn, start.ppid), (0, PPID(46)))

    def test_a_packet_built_by_hand_is_read_with_no_walk_to_fall_out_of(self) -> None:
        import dpkt

        from pcapkit.toolkit.dpkt import sctp_reassembly

        unaligned = dpkt.sctp.Chunk(type=64, flags=2, len=25, data=struct.pack('!IHHII', 5, 2, 0, 9, 46) + b'vwxyz')
        following = dpkt.sctp.Chunk(type=0, flags=2, len=17, data=struct.pack('!IHHI', 12, 1, 7, 60) + b'q')
        layer = dpkt.sctp.SCTP(sport=SPORT, dport=DPORT, vtag=VTAG)
        # NOTE: bound after construction, which would measure the chunks, needing their padding.
        packet = dpkt.ip.IP(src=SRC.packed, dst=DST.packed, p=132)
        packet.data = layer
        self.assertIsNone(sctp_reassembly(packet, 1.5))
        layer.chunks = [unaligned, following]
        self.assertEqual(tsns(sctp_reassembly(packet, 1.5)), [5, 12])


@unittest.skipUnless(importlib.util.find_spec('scapy') is not None, 'scapy not installed')
class ScapyAdapterTests(AdapterCase):
    """:func:`pcapkit.toolkit.scapy.sctp_reassembly`, on Scapy's own SCTP chunk layers."""

    ENGINE = 'Scapy'

    def test_each_frame(self) -> None:
        self.check_each_frame()

    def adapt(self, num: int, frame: bytes) -> 'Any':
        # NOTE: importing the layers binds them to Ethernet and IP, as the engine's ``scapy.all`` does.
        import scapy.layers.inet  # pylint: disable=unused-import
        import scapy.layers.inet6  # pylint: disable=unused-import
        import scapy.layers.sctp  # pylint: disable=unused-import
        from scapy.layers.l2 import Ether

        from pcapkit.toolkit.scapy import sctp_reassembly

        packet = Ether(frame)
        packet.time = EPOCH + num - 1
        return sctp_reassembly(packet, count=num)

    def test_a_chunk_built_by_hand_or_changed_is_read_as_built(self) -> None:
        import scapy.layers.inet  # pylint: disable=unused-import
        from scapy.layers.inet import IP
        from scapy.layers.sctp import SCTP, SCTPChunkData, SCTPChunkIData

        from pcapkit.toolkit.scapy import sctp_reassembly

        packet = (IP(src=str(SRC), dst=str(DST)) / SCTP(sport=SPORT, dport=DPORT, tag=VTAG)
                  / SCTPChunkData(tsn=4, data=b'abc', beginning=1)
                  / SCTPChunkIData(tsn=5, data=b'x', ending=1, message_id=8, ppid_fsn=2))
        packet.time = 1.5
        first, later = sctp_reassembly(packet)
        self.assertEqual((first.tsn, first.stream_id, first.ssn, first.ppid, first.payload), (4, 0, 0, 0, b'abc'))
        self.assertEqual((later.tsn, later.mid, later.fsn, later.ppid, later.payload), (5, 8, 2, None, b'x'))

        dissected = IP(bytes(packet))
        dissected[SCTPChunkData].tsn = 40
        self.assertEqual(tsns(sctp_reassembly(dissected)), [40, 5])

    def test_an_sctp_layer_with_no_ip_layer_above_it_is_not_read(self) -> None:
        import scapy.layers.sctp  # pylint: disable=unused-import
        from scapy.layers.sctp import SCTP

        from pcapkit.toolkit.scapy import sctp_reassembly

        self.assertIsNone(sctp_reassembly(SCTP(sctp(data(1, b'abcd', B=True)))))


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class ExtractorTests(unittest.TestCase):
    """``Extractor(fin, engine=..., reassembly=['sctp'])`` reassembles as the default engine does."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def capture(self, octets: bytes, suffix: str) -> str:
        """Write ``octets`` to a temporary file that outlives the test's extractors."""
        handle = tempfile.NamedTemporaryFile(suffix=suffix, delete=False)  # pylint: disable=consider-using-with
        with handle:
            handle.write(octets)
        self.addCleanup(os.unlink, handle.name)
        return handle.name

    def messages(self, path: str, engine: str) -> 'tuple[list[tuple[Any, ...]], list[str]]':
        from pcapkit.foundation.extraction import Extractor

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            extractor = Extractor(path, engine=engine, reassembly=['sctp'])
        self.addCleanup(close_extractor, extractor)
        if engine != 'default':
            self.assertEqual(type(extractor.engine).__engine_module__, engine)
        return ([(message.completed, message.id, message.index, message.chunk, message.stream_id, message.unordered,
                  message.ssn, message.mid, message.tsn, message.ppid, message.payload)
                 for message in extractor.reassembly.sctp], [str(warning.message) for warning in caught])

    def test_both_chunk_kinds_are_reassembled_from_a_capture(self) -> None:
        engines = [name for name in ('dpkt', 'scapy') if importlib.util.find_spec(name) is not None]
        if not engines:
            self.skipTest('neither dpkt nor scapy installed')
        for (suffix, write) in (('.pcap', pcap), ('.pcapng', pcapng)):
            path = self.capture(write(CAPTURE), suffix)
            want, _ = self.messages(path, 'default')
            self.assertEqual([(message[-1], message[2]) for message in want],
                             [(b'abcdefghi', (1, 2, 3)), (b'wxyzuvst!!!!', (1, 2, 3))])
            for engine in engines:
                with self.subTest(engine=engine, capture=suffix):
                    got, warned = self.messages(path, engine)
                    self.assertEqual(got, want)
                    self.assertFalse([text for text in warned if "'sctp' will be ignored" in text], warned)


if __name__ == '__main__':
    unittest.main()
