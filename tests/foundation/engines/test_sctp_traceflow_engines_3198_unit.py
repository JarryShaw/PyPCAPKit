# -*- coding: utf-8 -*-
"""Every engine with an SCTP flow tracing adapter traces the same associations (#3198).

The default engine's ``sctp_traceflow`` adapters are required, and the third-party ones
are best effort (#1687); PyPCAP, pcap-ct and PyPCAPFile decode no SCTP, so have none. Each
engine traces one capture, built in memory, of an association set up, carrying a message
in two fragments, one to the server's other address, and shut down, then a stale
association's DATA answered by an ABORT reflecting its tag (RFC 9260 s8.4), with a UDP
datagram between, which no SCTP flow takes. An engine whose library is missing or unusable
here is skipped.

"""
from __future__ import annotations

import importlib.util
import os
import shutil
import struct
import tempfile
import unittest
import warnings
from ipaddress import ip_address
from typing import TYPE_CHECKING

from tests._support import close_extractor, reimport_once_per_class

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): drives third-party engines whose installable releases vary by
#: interpreter.
__tier__ = 'ALL'

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)

CLIENT, SERVER, ALTERNATE = (ip_address(host).packed for host in ('192.0.2.10', '198.51.100.20',
                                                                   '198.51.100.21'))
CPORT, SPORT = 49152, 7777
CTAG, STAG, STALE = 0x1A2B3C4D, 0x5E6F7081, 0x0BADCAFE


def chunk(kind: int, value: bytes = b'', *, flags: int = 0) -> bytes:
    """A chunk of type ``kind`` and value ``value``, padded (RFC 9260 s3.2)."""
    octets = struct.pack('!BBH', kind, flags, 4 + len(value)) + value
    return octets + bytes(-len(octets) % 4)


def init(kind: int, tag: int, tsn: int, *params: bytes) -> bytes:
    """An INIT (``kind`` 1) or INIT ACK (2) chunk naming ``tag`` (RFC 9260 s3.3.2, s3.3.3)."""
    return chunk(kind, struct.pack('!IIHHI', tag, 65535, 2, 2, tsn) + b''.join(params))


def data(tsn: int, payload: bytes, *, B: bool = True, E: bool = True) -> bytes:
    """A DATA chunk (RFC 9260 s3.3.1) on stream 1 with SSN 0 and PPID 0."""
    return chunk(0, struct.pack('!IHHI', tsn, 1, 0, 0) + payload, flags=(B << 1) | E)


def frame(src: bytes, dst: bytes, vtag: int, *chunks: bytes) -> bytes:
    """An Ethernet frame carrying an SCTP packet in IPv4, its checksums left zero."""
    out = src == CLIENT
    packet = struct.pack('!HHII', CPORT if out else SPORT, SPORT if out else CPORT, vtag, 0) + b''.join(chunks)
    header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(packet), 1, 0x4000, 64, 132, 0, src, dst)
    return b'\xbb' * 6 + b'\xaa' * 6 + b'\x08\x00' + header + packet


def frames() -> 'list[bytes]':
    """The capture's frames, numbered from 1 in :data:`FLOWS`."""
    cookie = struct.pack('!HH', 7, 12) + b'cookie!!'
    udp = struct.pack('!HHHH', 40000, 53, 12, 0) + b'udp!'
    return [
        frame(CLIENT, SERVER, 0, init(1, CTAG, 100)),
        frame(SERVER, CLIENT, CTAG, init(2, STAG, 900, cookie)),
        frame(CLIENT, SERVER, STAG, chunk(10, b'cookie!!')),
        frame(SERVER, CLIENT, CTAG, chunk(11)),
        frame(CLIENT, ALTERNATE, STAG, data(100, b'first half, ', E=False)),
        frame(CLIENT, SERVER, STAG, data(101, b'second half', B=False)),
        frame(ALTERNATE, CLIENT, CTAG, chunk(3, struct.pack('!IIHH', 101, 65535, 0, 0))),
        b'\xbb' * 6 + b'\xaa' * 6 + b'\x08\x00' + struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(udp), 2, 0x4000,
                                                              64, 17, 0, CLIENT, SERVER) + udp,
        frame(CLIENT, SERVER, STAG, chunk(7, struct.pack('!I', 900))),
        frame(SERVER, CLIENT, CTAG, chunk(8)),
        frame(CLIENT, SERVER, STAG, chunk(14)),
        frame(CLIENT, SERVER, STALE, data(300, b'stale')),
        frame(SERVER, CLIENT, STALE, chunk(6, flags=1)),
    ]


#: The flows every engine finds, as ``(label, index, forward, reverse)``.
FLOWS = [
    ('192.0.2.10_49152-198.51.100.20_7777-1.0', (1, 2, 3, 4, 5, 6, 7, 9, 10, 11), (1, 3, 5, 6, 9, 11),
     (2, 4, 7, 10)),
    ('192.0.2.10_49152-198.51.100.20_7777-12.0', (12, 13), (12,), (13,)),
]
#: Tracing each direction apart, as ``(label, index)``, in the order the flows end.
UNIDIRECTIONAL = [
    ('192.0.2.10_49152-198.51.100.20_7777-1.0', (1, 3, 5, 6, 9, 11)),
    ('198.51.100.20_7777-192.0.2.10_49152-2.0', (2, 4, 7, 10)),
    ('198.51.100.20_7777-192.0.2.10_49152-13.0', (13,)),
    ('192.0.2.10_49152-198.51.100.20_7777-12.0', (12,)),
]


def pcap(records: 'list[bytes]') -> bytes:
    """A microsecond little-endian Ethernet PCAP holding ``records``, one second apart from 1."""
    out = struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 0xFFFF, 1)
    for (second, octets) in enumerate(records, 1):
        out += struct.pack('<IIII', second, 0, len(octets), len(octets)) + octets
    return out


def pcapng(records: 'list[bytes]') -> bytes:
    """A little-endian PCAP-NG holding ``records`` on an Ethernet interface, one second apart from 1."""
    def block(kind: int, body: bytes) -> bytes:
        body += bytes(-len(body) % 4)
        return struct.pack('<II', kind, len(body) + 12) + body + struct.pack('<I', len(body) + 12)

    out = block(0x0A0D0D0A, struct.pack('<IHHq', 0x1A2B3C4D, 1, 0, -1)) + block(1, struct.pack('<HHI', 1, 0, 0xFFFF))
    for (second, octets) in enumerate(records, 1):
        ticks = second * 10 ** 6
        out += block(6, struct.pack('<IIIII', 0, ticks >> 32, ticks & 0xFFFFFFFF, len(octets), len(octets)) + octets)
    return out


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class EngineTests(unittest.TestCase):
    """Each runnable engine finds :data:`FLOWS`."""

    def setUp(self) -> None:
        # Extracting resolves the descriptors in Extractor.__traceflow__ in place; a private
        # import, put back on restore, keeps the shared ones lazy.
        reimport_once_per_class(self, restore=True)
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        self.captures = {}  # type: dict[str, str]
        for (suffix, write) in (('.pcap', pcap), ('.pcapng', pcapng)):
            path = self.captures[suffix] = os.path.join(self.root, f'capture{suffix}')
            with open(path, 'wb') as file:
                file.write(write(frames()))

    def runnable(self) -> 'list[tuple[str, str]]':
        """``(engine key, capture suffix)`` for each engine with an adapter that runs here."""
        from pcapkit.foundation.engines.pyshark import PyShark

        found = [('default', '.pcap'), ('default', '.pcapng')]
        if importlib.util.find_spec('dpkt') is not None:
            found += [('dpkt', '.pcap'), ('dpkt', '.pcapng')]
        if importlib.util.find_spec('scapy') is not None:
            found += [('scapy', '.pcap'), ('scapy', '.pcapng')]
        if importlib.util.find_spec('pyshark') is not None and PyShark.unsupported_reason() is None:
            found += [('pyshark', '.pcap'), ('pyshark', '.pcapng')]
        return found

    def extract(self, engine: str, suffix: str, **options: 'Any') -> 'tuple[Any, list[str]]':
        from pcapkit.foundation.extraction import Extractor
        from pcapkit.foundation.options import TraceFlowOptions

        fout = tempfile.mkdtemp(dir=self.root)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            extractor = Extractor(self.captures[suffix], engine=engine, store=False,  # type: ignore[arg-type]
                                  traceflow=TraceFlowOptions(protocols=['sctp'], fout=fout, format='json',
                                                             **options))
        self.addCleanup(close_extractor, extractor)
        if engine != 'default':
            self.assertEqual(type(extractor.engine).__engine_module__, engine)
        return extractor, [str(warning.message) for warning in caught]

    def test_each_engine_finds_the_associations(self) -> None:
        for (engine, suffix) in self.runnable():
            with self.subTest(engine=engine, capture=suffix):
                extractor, warned = self.extract(engine, suffix)
                self.assertFalse([text for text in warned if "'sctp' will be ignored" in text], warned)
                self.assertEqual([(flow.label, flow.index, flow.forward, flow.reverse)
                                  for flow in extractor.traceflow.sctp], FLOWS)
                self.assertEqual([flow.packet for flow in extractor.traceflow.sctp], [None, None])

    def test_each_engine_traces_each_direction_apart_on_request(self) -> None:
        for (engine, suffix) in self.runnable():
            with self.subTest(engine=engine, capture=suffix):
                extractor, _ = self.extract(engine, suffix, bidirectional=False)
                self.assertEqual([(flow.label, flow.index) for flow in extractor.traceflow.sctp], UNIDIRECTIONAL)

    def test_analyze_reassembles_the_same_messages_on_each_engine(self) -> None:
        for (engine, suffix) in self.runnable():
            if engine == 'pyshark':  # reports fields, not octets, so refuses analyze
                continue
            with self.subTest(engine=engine, capture=suffix):
                extractor, _ = self.extract(engine, suffix, analyze=True)
                self.assertEqual([[(message.index, message.payload) for message in flow.packet]
                                  for flow in extractor.traceflow.sctp],
                                 [[((5, 6), b'first half, second half')], [((12,), b'stale')]])


if __name__ == '__main__':
    unittest.main()
