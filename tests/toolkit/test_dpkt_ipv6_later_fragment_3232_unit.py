# -*- coding: utf-8 -*-
"""The dpkt adapters read nothing from a later IPv6 fragment, wherever its Fragment header sits. C.f. #3232.

A later fragment's data is a slice of the datagram's payload, with no extension or
upper-layer header in it (:rfc:`8200#section-4.5`). `dpkt`_ 1.9.8 decodes none
from it only where the Fragment header is the first extension header. Behind a
Hop-by-Hop Options, Routing or Destination Options header it decodes the data by
the Fragment header's Next Header, and the adapters handed on what it decoded: a
TCP segment to TCP reassembly and flow tracing, a UDP datagram to UDP flow
tracing, an SCTP packet to SCTP reassembly, and an IPv4 header in an IPv4-in-IPv6
tunnel to IPv4 reassembly. A first fragment, its offset zero, is read behind the
same headers, and IPv6 reassembly still takes a later one, on the first Fragment
header in its chain rather than one dpkt decodes from the data.

Every capture is built here, so the module is in the unit tier.

.. _dpkt: https://dpkt.readthedocs.io

"""
from __future__ import annotations

import importlib.util
import os
import struct
import tempfile
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import HAS_DPKT, close_extractor, reimport_once_per_class
from tests.foundation import _roundtrip as wire

if TYPE_CHECKING:
    from typing import Any

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)
#: The TCP segment of #3232's reproduction: 20 octets of header, sequence number
#: 100, carrying ``payload!``.
TCP = struct.pack('!HHIIBBHHH', 1, 2, 100, 0, 5 << 4, 0x18, 1024, 0, 0) + b'payload!'
#: A UDP datagram carrying ``payload!``.
UDP = struct.pack('!HHHH', 1, 2, 16, 0) + b'payload!'
#: An SCTP packet bundling one DATA chunk, TSN 1, that begins a user message and
#: does not end it (:rfc:`9260#section-3.3.1`), so is a fragment of one.
SCTP = struct.pack('!HHII', 1, 2, 9, 0) + struct.pack('!BBHIHHI', 0, 0x02, 20, 1, 0, 0, 0) + b'abcd'
#: An IPv4 first fragment, **MF** set, carrying :data:`TCP`.
IPV4_FRAGMENT = wire.ipv4(TCP, proto=6, mf=True)


def options(nxt: int) -> bytes:
    """A Hop-by-Hop or Destination Options header of 8 octets, a PadN option filling it."""
    return bytes([nxt, 0, 1, 4, 0, 0, 0, 0])


def routing(nxt: int) -> bytes:
    """A Routing header of 8 octets, of an experimental type (:rfc:`4727`), no segments left."""
    return bytes([nxt, 0, 253, 0, 0, 0, 0, 0])


def fragment(nxt: int, offset: int, *, more: bool = False, ident: int = 7) -> bytes:
    """An IPv6 Fragment header; ``offset`` is in 8-octet units."""
    return struct.pack('!BBHI', nxt, 0, offset << 3 | more, ident)


def ether(chain: bytes, nxt: int) -> bytes:
    """An Ethernet frame carrying an IPv6 packet, its extension headers and payload ``chain``."""
    return wire.ethernet(wire.ipv6(chain, nxt=nxt), 0x86DD)


#: IPv6 frames carrying :data:`TCP`, each with whether the segment is read, by a
#: name for it.
FRAMES = {
    'later fragment behind hop-by-hop': (False, ether(options(44) + fragment(6, 185) + TCP, 0)),
    'later fragment behind destination options': (False, ether(options(44) + fragment(6, 185) + TCP, 60)),
    'later fragment behind routing': (False, ether(routing(44) + fragment(6, 185) + TCP, 43)),
    'later fragment behind destination options and routing': (
        False, ether(options(43) + routing(44) + fragment(6, 185) + TCP, 60)),
    # dpkt decodes the data as the Destination Options header the Next Header names
    'later fragment naming destination options': (
        False, ether(options(44) + fragment(60, 185) + options(6) + TCP, 0)),
    # ``IP6.extension_hdrs`` keeps the Fragment header dpkt decodes from the data
    'later fragment whose data reads as a first one': (
        False, ether(options(44) + fragment(44, 185) + fragment(6, 0) + TCP, 0)),
    'later fragment behind a first one': (
        False, ether(options(44) + fragment(44, 0, more=True) + fragment(6, 185) + TCP, 0)),
    'later fragment': (False, ether(fragment(6, 185) + TCP, 44)),
    'first fragment behind hop-by-hop': (True, ether(options(44) + fragment(6, 0, more=True) + TCP, 0)),
    'first fragment behind routing': (True, ether(routing(44) + fragment(6, 0, more=True) + TCP, 43)),
    'first fragment naming destination options': (
        True, ether(options(44) + fragment(60, 0, more=True) + options(6) + TCP, 0)),
    'atomic fragment behind hop-by-hop': (True, ether(options(44) + fragment(6, 0) + TCP, 0)),
    'first fragment': (True, ether(fragment(6, 0, more=True) + TCP, 44)),
    'unfragmented behind hop-by-hop': (True, ether(options(6) + TCP, 0)),
}


@unittest.skipUnless(HAS_RUNTIME and HAS_DPKT, 'runtime dependencies or dpkt not installed')
class DPKTLaterIPv6FragmentTests(unittest.TestCase):
    """C.f. #3232."""

    def setUp(self) -> None:
        # Extracting resolves the descriptors in Extractor.__reassembly__ and __traceflow__ in
        # place; a private import, put back on restore, keeps the shared ones lazy.
        reimport_once_per_class(self, restore=True)

    @staticmethod
    def packet(frame: bytes) -> 'Any':
        """``frame`` as dpkt reads it, its record octets attached as the dpkt engine attaches them."""
        import dpkt

        from pcapkit.toolkit import dpkt as toolkit

        packet = dpkt.ethernet.Ethernet(frame)
        toolkit.attach_buffer(packet, frame)
        return packet

    def test_the_reproduction(self) -> None:
        # The frame of #3232, built as it is there: a later fragment behind a
        # Hop-by-Hop Options header, read by dpkt as TCP.
        import dpkt

        from pcapkit.toolkit.dpkt import tcp_reassembly

        frag = struct.pack('!BBHI', 6, 0, (185 << 3), 7)
        hop = struct.pack('!BB', 44, 0) + bytes(6)
        body = hop + frag + TCP
        v6 = struct.pack('!IHBB16s16s', 6 << 28, len(body), 0, 64, bytes(15) + b'\x01', bytes(15) + b'\x02') + body
        packet = dpkt.ethernet.Ethernet(b'\xbb' * 6 + b'\xaa' * 6 + b'\x86\xdd' + v6)
        self.assertEqual(packet.ip6.tcp.seq, 100)
        self.assertIsNone(tcp_reassembly(packet, 0.0))

    def test_tcp_adapters_read_a_segment_in_no_later_fragment(self) -> None:
        from pcapkit.const.reg.linktype import LinkType
        from pcapkit.toolkit import dpkt as toolkit

        for name, (reads, frame) in FRAMES.items():
            with self.subTest(frame=name):
                packet = self.packet(frame)
                records = (toolkit.tcp_reassembly(packet, 1.0, count=1),
                           toolkit.tls_reassembly(packet, 1.0, count=1),
                           toolkit.tcp_traceflow(packet, 1.0, data_link=LinkType.ETHERNET, count=1))
                if not reads:
                    self.assertEqual(records, (None, None, None))
                    continue
                reassembly, _, traceflow = records
                assert reassembly is not None and traceflow is not None
                self.assertEqual((reassembly.dsn, reassembly.header, bytes(reassembly.payload)),
                                 (100, TCP[:20], b'payload!'))
                self.assertEqual((traceflow.seq, traceflow.header, bytes(traceflow.payload)),
                                 (100, TCP[:20], b'payload!'))

    def test_udp_traceflow_reads_a_datagram_in_no_later_fragment(self) -> None:
        from pcapkit.const.reg.linktype import LinkType
        from pcapkit.toolkit import dpkt as toolkit

        later = self.packet(ether(options(44) + fragment(17, 185) + UDP, 0))
        self.assertIsNone(toolkit.udp_traceflow(later, 1.0, data_link=LinkType.ETHERNET))
        first = toolkit.udp_traceflow(self.packet(ether(options(44) + fragment(17, 0, more=True) + UDP, 0)), 1.0,
                                      data_link=LinkType.ETHERNET)
        assert first is not None
        self.assertEqual((first.srcport, first.dstport, first.payload), (1, 2, b'payload!'))

    def test_sctp_reassembly_reads_a_packet_in_no_later_fragment(self) -> None:
        from pcapkit.toolkit import dpkt as toolkit

        later = self.packet(ether(options(44) + fragment(132, 185) + SCTP, 0))
        self.assertIsNone(toolkit.sctp_reassembly(later, 1.0))
        first = toolkit.sctp_reassembly(self.packet(ether(options(44) + fragment(132, 0, more=True) + SCTP, 0)), 1.0)
        assert first is not None
        self.assertEqual([(record.bufid, record.tsn, record.beginning, record.ending, record.payload)
                          for record in first], [((1, 2, 9), 1, True, False, b'abcd')])

    def test_ipv4_reassembly_walks_into_no_later_fragment(self) -> None:
        # an IPv4-in-IPv6 tunnel: the IPv4 header in a later IPv6 fragment is data
        from pcapkit.toolkit import dpkt as toolkit

        later = self.packet(ether(options(44) + fragment(4, 185) + IPV4_FRAGMENT, 0))
        self.assertIsNone(toolkit.ipv4_reassembly(later, 1.0))
        first = toolkit.ipv4_reassembly(self.packet(ether(options(44) + fragment(4, 0, more=True)
                                                          + IPV4_FRAGMENT, 0)), 1.0)
        assert first is not None
        self.assertEqual((first.fo, first.mf, first.header, bytes(first.payload)),
                         (0, True, IPV4_FRAGMENT[:20], TCP))

    def test_ipv6_reassembly_still_reads_a_later_fragment(self) -> None:
        from pcapkit.toolkit import dpkt as toolkit

        _, frame = FRAMES['later fragment behind hop-by-hop']
        data = toolkit.ipv6_reassembly(self.packet(frame), 1.0)
        assert data is not None
        self.assertEqual((data.fo, data.mf, data.ihl, bytes(data.payload)), (185 * 8, False, 48, TCP))

    def test_ipv6_reassembly_reads_the_packets_own_fragment_header(self) -> None:
        # The Fragment header's Next Header names Destination Options (RFC 8200
        # 4.5), so dpkt decodes the later fragment's data as one, then as a
        # Fragment header of offset 0, which ``IP6.extension_hdrs`` keeps.
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.toolkit import dpkt as toolkit

        data = options(44) + fragment(6, 0, more=True, ident=99) + TCP
        frame = ether(options(44) + fragment(60, 185) + data, 0)
        packet = self.packet(frame)
        self.assertEqual(packet.ip6.extension_hdrs[44].frag_off, 0)
        with self.subTest(adapter='ipv6_reassembly'):
            record = toolkit.ipv6_reassembly(packet, 1.0)
            assert record is not None
            self.assertEqual((record.bufid[2], record.bufid[3], record.fo, record.mf, record.ihl, record.header,
                              bytes(record.payload)), (7, TransType.IPv6_Opts, 185 * 8, False, 48, frame[14:62], data))
        with self.subTest(adapter='ipv6_hdr_len'):
            self.assertEqual(toolkit.ipv6_hdr_len(packet.ip6), 48)
        self.assertIsNone(toolkit.tcp_reassembly(packet, 1.0))

    def test_the_dpkt_engine_reassembles_and_traces_no_later_fragment(self) -> None:
        # frame 1 is #3232's later fragment, frame 2 a first fragment on its own ports
        from pcapkit import extract
        from pcapkit.foundation.options import TraceFlowOptions

        first = options(44) + fragment(6, 0, more=True) + struct.pack('!H', 3) + TCP[2:]
        frames = [FRAMES['later fragment behind hop-by-hop'][1], ether(first, 0)]
        with tempfile.TemporaryDirectory() as tmp, warnings.catch_warnings():
            warnings.simplefilter('ignore')
            path = os.path.join(tmp, 'later.pcap')
            with open(path, 'wb') as file:
                file.write(wire.pcap([(1, number, octets) for number, octets in enumerate(frames)]))
            extractor = extract(fin=path, engine='dpkt', reassembly=['tcp'],
                                traceflow=TraceFlowOptions(protocols=['tcp'], fout=os.path.join(tmp, 'trace'),
                                                           format='json'))
            try:
                if extractor._exnam != 'dpkt':  # pylint: disable=protected-access
                    self.skipTest('dpkt did not run')
                datagrams = [(datagram.index, datagram.payload) for datagram in extractor.reassembly.tcp]
                flows = [tuple(flow.index) for flow in extractor.traceflow.tcp]
            finally:
                close_extractor(extractor)
        self.assertEqual(datagrams, [((2,), b'payload!')])
        self.assertEqual(flows, [(2,)])


if __name__ == '__main__':
    unittest.main()
