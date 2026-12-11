# -*- coding: utf-8 -*-
"""The SCTP flow tracing adapters read the tags an association is traced by (#3198).

Each engine's ``sctp_traceflow`` reports an SCTP packet's ports and Verification Tag, the
types of the chunks it bundles up to one whose type stops the processing of the packet
(RFC 9260 s3.2), the Initiate Tag of an INIT or INIT ACK whose Length covers its fixed
fields (s3.3.2, s3.3.3), whether an ABORT or SHUTDOWN COMPLETE has its T bit set (s3.3.7,
s3.3.13), and its DATA chunks as SCTP reassembly takes them, whole messages included. The
default engine's adapters are required, and are read on frames parsed in memory; the
third-party ones are best effort (#1687), read on their own packet objects or stand-ins for
them, and checked against the default engine's records. An engine whose library is missing
is skipped.

"""
from __future__ import annotations

import importlib.util
import io
import struct
import types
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

SRC, DST = ip_address('192.0.2.10'), ip_address('198.51.100.20')
CPORT, SPORT = 49152, 7777
CTAG, STAG = 0x1A2B3C4D, 0x5E6F7081
#: Capture timestamp of the first frame; each later one is a second on.
EPOCH = 1500000000


def chunk(kind: int, value: bytes = b'', *, flags: int = 0, length: 'Optional[int]' = None) -> bytes:
    """A chunk of type ``kind`` and value ``value``, padded (RFC 9260 s3.2)."""
    octets = struct.pack('!BBH', kind, flags, 4 + len(value) if length is None else length) + value
    return octets + bytes(-len(octets) % 4)


def init(kind: int, tag: int, *params: bytes) -> bytes:
    """An INIT (``kind`` 1) or INIT ACK (2) chunk naming ``tag`` (RFC 9260 s3.3.2, s3.3.3)."""
    return chunk(kind, struct.pack('!IIHHI', tag, 65535, 2, 2, 100) + b''.join(params))


#: A State Cookie parameter, which an INIT ACK carries (RFC 9260 s3.3.3.1).
COOKIE = struct.pack('!HH', 7, 12) + b'cookie!!'


def data(tsn: int, payload: bytes, *, B: bool = True, E: bool = True) -> bytes:
    """A DATA chunk (RFC 9260 s3.3.1) on stream 1 with SSN 0 and PPID 0."""
    return chunk(0, struct.pack('!IHHI', tsn, 1, 0, 0) + payload, flags=(B << 1) | E)


def sctp(vtag: int, *chunks: bytes) -> bytes:
    """An SCTP packet from the client's port to the server's, its checksum left zero."""
    return struct.pack('!HHII', CPORT, SPORT, vtag, 0) + b''.join(chunks)


def ipv4(payload: bytes, *, src: bytes = SRC.packed, dst: bytes = DST.packed, protocol: int = 132) -> bytes:
    """An IPv4 datagram with a zero checksum."""
    return struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(payload), 1, 0x4000, 64, protocol, 0, src, dst) + payload


def ipv6(payload: bytes) -> bytes:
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


#: Each frame, and the ``(vtag, chunk types, Initiate Tag, T bit, TSNs)`` of its record,
#: :data:`None` for none.
FRAMES = {
    'INIT': (ether(ipv4(sctp(0, init(1, CTAG)))), (0, (1,), CTAG, False, ())),
    'INIT ACK': (ether(ipv4(sctp(CTAG, init(2, STAG, COOKIE)))), (CTAG, (2,), STAG, False, ())),
    'COOKIE ECHO bundling DATA': (ether(ipv4(sctp(STAG, chunk(10, b'cookie!!'), data(100, b'whole')))),
                                  (STAG, (10, 0), None, False, (100,))),
    'a first fragment': (ether(ipv4(sctp(STAG, data(101, b'first', E=False)))), (STAG, (0,), None, False, (101,))),
    'ABORT, T bit set': (ether(ipv4(sctp(STAG, chunk(6, flags=1)))), (STAG, (6,), None, True, ())),
    'ABORT, T bit clear': (ether(ipv4(sctp(STAG, chunk(6)))), (STAG, (6,), None, False, ())),
    'SHUTDOWN COMPLETE, T bit set': (ether(ipv4(sctp(STAG, chunk(14, flags=1)))), (STAG, (14,), None, True, ())),
    # a Length ending inside the fixed fields leaves the Initiate Tag unread
    'an INIT too short for its Initiate Tag': (ether(ipv4(sctp(0, chunk(1, struct.pack('!I', CTAG), length=8)))),
                                               (0, (1,), None, False, ())),
    # a reserved 00 type stops the processing of the packet, discarding the ABORT after it (s3.2)
    'a reserved type, then ABORT': (ether(ipv4(sctp(STAG, data(102, b'q'), chunk(0x3F), chunk(6, flags=1)))),
                                    (STAG, (0,), None, False, (102,))),
    'over IPv6': (ether(ipv6(sctp(STAG, data(103, b'v6'))), 0x86DD), (STAG, (0,), None, False, (103,))),
    'IPv4 in IPv4': (ether(ipv4(ipv4(sctp(STAG, chunk(11)), src=bytes([10, 0, 0, 1]), dst=bytes([10, 0, 0, 2])),
                                protocol=4)), (STAG, (11,), None, False, ())),
    'not SCTP': (ether(ipv4(sctp(STAG, chunk(11)), protocol=253)), None),
    # an INIT is never bundled (s6.10); where one is, the first chunk's Initiate Tag is read
    'an INIT bundled with an INIT ACK': (ether(ipv4(sctp(0, init(1, CTAG), init(2, STAG)))),
                                         (0, (1, 2), CTAG, False, ())),
    'shorter than the SCTP common header': (ether(ipv4(bytes(8))), None),
}


def summary(record: 'Any') -> 'Any':
    """What :data:`FRAMES` pins of a record."""
    if record is None:
        return None
    return (record.vtag, tuple(int(kind) for kind in record.chunks), record.init_tag, record.reflected,
            tuple(item.tsn for item in record.user_data))


def fields(record: 'Any') -> 'Any':
    """A record but its frame, which each engine reports its own way."""
    return None if record is None else {key: value for (key, value) in record.items() if key != 'frame'}


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class AdapterCase(unittest.TestCase):
    """Each engine's records of :data:`FRAMES`."""

    def setUp(self) -> None:
        # Extracting resolves the descriptors in Extractor.__traceflow__ in place; a private
        # import, put back on restore, keeps the shared ones lazy.
        reimport_once_per_class(self, restore=True)

    def default(self, frames: 'list[bytes]') -> 'list[Any]':
        """The default engine's records of each of ``frames``."""
        from pcapkit import extract
        from pcapkit.const.reg.linktype import LinkType
        from pcapkit.toolkit.pcap import sctp_traceflow

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            extractor = extract(fin=io.BytesIO(pcap(frames)), store=True)
        self.addCleanup(close_extractor, extractor)
        return [sctp_traceflow(frame, data_link=LinkType.ETHERNET) for frame in extractor.frame]


class DefaultEngineTests(AdapterCase):
    """:mod:`pcapkit.toolkit.pcap` and :mod:`pcapkit.toolkit.pcapng`, on the frames they parsed."""

    def test_each_frame(self) -> None:
        from pcapkit.const.reg.linktype import LinkType

        records = self.default([frame for (frame, _) in FRAMES.values()])
        for (num, ((name, (_, want)), record)) in enumerate(zip(FRAMES.items(), records), 1):
            with self.subTest(frame=name):
                self.assertEqual(summary(record), want)
                if record is None:
                    continue
                self.assertEqual((record.index, record.timestamp, record.protocol, record.srcport,
                                  record.dstport), (num, float(EPOCH + num - 1), LinkType.ETHERNET, CPORT, SPORT))
                for item in record.user_data:
                    self.assertEqual((item.bufid, item.num), ((CPORT, SPORT, record.vtag), num))

    def test_the_ip_layer_nearest_above_keys_the_record(self) -> None:
        records = self.default([FRAMES['INIT'][0], FRAMES['over IPv6'][0], FRAMES['IPv4 in IPv4'][0]])
        self.assertEqual([(str(record.src), str(record.dst)) for record in records],
                         [(str(SRC), str(DST)), ('2001:db8::1', '2001:db8::2'), ('10.0.0.1', '10.0.0.2')])

    def test_pcapng_reads_as_pcap_does(self) -> None:
        from pcapkit import extract
        from pcapkit.toolkit.pcapng import sctp_traceflow

        frames = [frame for (frame, _) in FRAMES.values()]
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            extractor = extract(fin=io.BytesIO(pcapng(frames)), store=True)
        self.addCleanup(close_extractor, extractor)
        blocks = extractor.frame[-len(frames):]
        for ((name, block), want) in zip(zip(FRAMES, blocks), self.default(frames)):
            with self.subTest(frame=name):
                self.assertEqual(fields(sctp_traceflow(block)), fields(want))


@unittest.skipUnless(importlib.util.find_spec('dpkt') is not None, 'dpkt not installed')
class DPKTTests(AdapterCase):
    """:mod:`pcapkit.toolkit.dpkt`, which decodes a chunk's header alone."""

    def adapt(self, num: int, frame: bytes) -> 'Any':
        import dpkt

        from pcapkit.const.reg.linktype import LinkType
        from pcapkit.toolkit.dpkt import attach_buffer, sctp_traceflow

        packet = dpkt.ethernet.Ethernet(frame)
        attach_buffer(packet, frame)
        return sctp_traceflow(packet, float(EPOCH + num - 1), data_link=LinkType.ETHERNET, count=num)

    def test_each_frame(self) -> None:
        frames = [frame for (frame, _) in FRAMES.values()]
        for (num, ((name, frame), want)) in enumerate(zip(zip(FRAMES, frames), self.default(frames)), 1):
            with self.subTest(frame=name):
                self.assertEqual(fields(self.adapt(num, frame)), fields(want))

    def test_an_initiate_tag_the_capture_cut_is_unread(self) -> None:
        # the Length covers the fixed fields, but the capture ends inside them
        frame = ether(ipv4(sctp(0, init(1, CTAG))))[:-8]
        self.assertIsNone(self.adapt(1, frame).init_tag)


@unittest.skipUnless(importlib.util.find_spec('scapy') is not None, 'scapy not installed')
class ScapyTests(AdapterCase):
    """:mod:`pcapkit.toolkit.scapy`, on Scapy's own SCTP chunk layers."""

    def dissect(self, num: int, frame: bytes) -> 'Any':
        # NOTE: importing the layers binds them to Ethernet and IP, as the engine's ``scapy.all`` does.
        import scapy.layers.inet  # pylint: disable=unused-import
        import scapy.layers.inet6  # pylint: disable=unused-import
        import scapy.layers.sctp  # pylint: disable=unused-import
        from scapy.layers.l2 import Ether

        from pcapkit.const.reg.linktype import LinkType
        from pcapkit.toolkit.scapy import attach_linktype

        packet = Ether(frame)
        packet.time = EPOCH + num - 1
        attach_linktype(packet, int(LinkType.ETHERNET))
        return packet

    #: Where Scapy's records differ from the default engine's, as :data:`FRAMES` pins them.
    #: Scapy dissects a chunk too short for its class's fields as raw data, so reports no
    #: chunk, and the tracer knows the packet by its Verification Tag, as it would the INIT.
    GAPS = {'an INIT too short for its Initiate Tag': (0, (), None, False, ())}

    def test_each_frame(self) -> None:
        from pcapkit.toolkit.scapy import sctp_traceflow

        frames = [frame for (frame, _) in FRAMES.values()]
        for (num, ((name, frame), want)) in enumerate(zip(zip(FRAMES, frames), self.default(frames)), 1):
            with self.subTest(frame=name):
                record = sctp_traceflow(self.dissect(num, frame), count=num)
                if name in self.GAPS:
                    self.assertEqual(summary(record), self.GAPS[name])
                else:
                    self.assertEqual(fields(record), fields(want))

    def test_a_packet_built_by_hand_is_read_as_built(self) -> None:
        import scapy.layers.inet  # pylint: disable=unused-import
        from scapy.layers.inet import IP
        from scapy.layers.sctp import (SCTP, SCTPChunkAbort, SCTPChunkData, SCTPChunkInit, SCTPChunkInitAck,
                                       SCTPChunkShutdownComplete)

        from pcapkit.const.reg.linktype import LinkType
        from pcapkit.toolkit.scapy import attach_linktype, sctp_traceflow

        cases = (
            (SCTPChunkInitAck(init_tag=STAG), (CTAG, (2,), STAG, False, ())),
            (SCTPChunkShutdownComplete(TCB=1), (CTAG, (14,), None, True, ())),
            # a Length ending inside the fixed fields leaves the Initiate Tag unread
            (SCTPChunkInit(init_tag=STAG, len=8), (CTAG, (1,), None, False, ())),
            # a chunk retyped to a reserved 00 type stops the processing of the packet (s3.2)
            (SCTPChunkData(tsn=7, data=b'q') / SCTPChunkAbort(type=0x3F) / SCTPChunkAbort(TCB=1),
             (CTAG, (0,), None, False, (7,))),
        )
        for (built, want) in cases:
            with self.subTest(chunk=type(built).__name__):
                packet = IP(src=str(DST), dst=str(SRC)) / SCTP(sport=SPORT, dport=CPORT, tag=CTAG) / built
                packet.time = 1.5
                attach_linktype(packet, int(LinkType.IPV4))
                record = sctp_traceflow(packet, count=2)
                self.assertEqual(summary(record), want)
                self.assertEqual((record.srcport, record.dstport, record.index, record.protocol),
                                 (SPORT, CPORT, 2, LinkType.IPV4))

    def test_an_sctp_layer_with_no_ip_layer_above_it_is_not_read(self) -> None:
        import scapy.layers.sctp  # pylint: disable=unused-import
        from scapy.layers.sctp import SCTP

        from pcapkit.toolkit.scapy import sctp_traceflow

        self.assertIsNone(sctp_traceflow(SCTP(sctp(0, init(1, CTAG)))))


class Values(types.SimpleNamespace):
    """A stand-in for PyShark's container of a field tshark reports once per chunk."""

    def __init__(self, *values: str) -> None:
        super().__init__(all_fields=[types.SimpleNamespace(get_default_value=lambda value=value: value)
                                     for value in values])


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class PySharkTests(unittest.TestCase):
    """:mod:`pcapkit.toolkit.pyshark`, on stand-ins for its packets, which report fields."""

    @staticmethod
    def layer(name: str, **fields: 'Any') -> 'Any':
        return types.SimpleNamespace(layer_name=name, field_names=tuple(fields), **fields)

    def packet(self, sctp: 'Any', *, ip: 'Any' = None) -> 'Any':
        frame = self.layer('frame', encap_type='1', time_epoch='1.500000000')
        ip = ip or self.layer('ip', src=str(SRC), dst=str(DST))
        return types.SimpleNamespace(number='9', frame_info=frame, layers=[frame, self.layer('eth'), ip, sctp])

    def sctp(self, vtag: str, *types_: str, **fields: 'Any') -> 'Any':
        return self.layer('sctp', srcport=str(CPORT), dstport=str(SPORT), verification_tag=vtag,
                          chunk_type=Values(*types_), **fields)

    def test_each_chunk_is_matched_to_its_own_fields(self) -> None:
        from pcapkit.const.reg.linktype import LinkType
        from pcapkit.toolkit.pyshark import sctp_traceflow

        cases = {
            'INIT': (self.sctp('0x00000000', '1', init_initiate_tag=Values('0x1a2b3c4d')), (0, (1,), CTAG, False)),
            'INIT ACK': (self.sctp('0x1a2b3c4d', '2', initack_initiate_tag='0x5e6f7081'),
                         (CTAG, (2,), STAG, False)),
            # the second ABORT's T bit is the one set
            'two ABORTs': (self.sctp('0x5e6f7081', '6', '6', abort_t_bit=Values('False', 'True')),
                           (STAG, (6, 6), None, True)),
            'SHUTDOWN COMPLETE': (self.sctp('0x5e6f7081', '14', shutdown_complete_t_bit=Values('1')),
                                  (STAG, (14,), None, True)),
            'SACK bundling DATA': (self.sctp('0x5e6f7081', '3', '0'), (STAG, (3, 0), None, False)),
            # never bundled (RFC 9260 s6.10), but where they are, the first one's tag is read
            'an INIT bundled with an INIT ACK': (self.sctp('0x00000000', '1', '2',
                                                           init_initiate_tag=Values('0x1a2b3c4d'),
                                                           initack_initiate_tag=Values('0x5e6f7081')),
                                                 (0, (1, 2), CTAG, False)),
            # tshark reports no Initiate Tag where the Length ends before it
            'a short INIT': (self.sctp('0x00000000', '1'), (0, (1,), None, False)),
            'a reserved type, then ABORT': (self.sctp('0x5e6f7081', '0', '63', '6', abort_t_bit=Values('True')),
                                            (STAG, (0,), None, False)),
        }
        for (name, (layer, want)) in cases.items():
            with self.subTest(packet=name):
                record = sctp_traceflow(self.packet(layer), count=4)
                self.assertEqual((record.vtag, tuple(int(kind) for kind in record.chunks), record.init_tag,
                                  record.reflected), want)
                self.assertEqual((str(record.src), str(record.dst), record.srcport, record.dstport, record.index,
                                  record.timestamp, record.protocol, record.user_data),
                                 (str(SRC), str(DST), CPORT, SPORT, 4, 1.5, LinkType.ETHERNET, ()))

    def test_what_tshark_leaves_out_is_not_traced(self) -> None:
        from pcapkit.toolkit.pyshark import sctp_traceflow

        without_tag = self.layer('sctp', srcport=str(CPORT), dstport=str(SPORT), chunk_type=Values('0'))
        self.assertIsNone(sctp_traceflow(self.packet(without_tag)))
        self.assertIsNone(sctp_traceflow(self.packet(self.sctp('0x0', '0'), ip=self.layer('ip', src=str(SRC)))))
        frame = self.layer('frame', encap_type='1', time_epoch='1.5')
        self.assertIsNone(sctp_traceflow(types.SimpleNamespace(number='1', frame_info=frame,
                                                               layers=[frame, self.layer('ip', src='a', dst='b')])))

    def test_a_t_bit_tshark_spells_otherwise_is_refused(self) -> None:
        from pcapkit.toolkit.pyshark import sctp_traceflow
        from pcapkit.utilities.exceptions import ProtocolError

        with self.assertRaises(ProtocolError):
            sctp_traceflow(self.packet(self.sctp('0x0', '6', abort_t_bit=Values('maybe'))))

    @unittest.skipUnless(importlib.util.find_spec('pyshark') is not None, 'pyshark not installed')
    def test_a_layer_tshark_reports_is_read(self) -> None:
        # as tshark's PDML nests each chunk's fields under one of its own
        import xml.etree.ElementTree as ET

        from pyshark.packet.layers.xml_layer import XmlLayer

        from pcapkit.toolkit.pyshark import sctp_traceflow

        proto = ET.fromstring(
            '<proto name="sctp"><field name="sctp.srcport" show="7777"/><field name="sctp.dstport" show="49152"/>'
            '<field name="sctp.verification_tag" show="0x1a2b3c4d"/>'
            '<field name="" show="INIT_ACK chunk"><field name="sctp.chunk_type" show="2"/>'
            '<field name="sctp.initack_initiate_tag" show="0x5e6f7081"/></field>'
            '<field name="" show="ABORT chunk"><field name="sctp.chunk_type" show="6"/>'
            '<field name="sctp.abort_t_bit" show="False"/></field>'
            '<field name="" show="SHUTDOWN_COMPLETE chunk"><field name="sctp.chunk_type" show="14"/>'
            '<field name="sctp.shutdown_complete_t_bit" show="True"/></field></proto>')
        record = sctp_traceflow(self.packet(XmlLayer(proto)))
        self.assertEqual((record.srcport, record.dstport, record.vtag, tuple(int(kind) for kind in record.chunks),
                          record.init_tag, record.reflected), (SPORT, CPORT, CTAG, (2, 6, 14), STAG, True))


if __name__ == '__main__':
    unittest.main()
