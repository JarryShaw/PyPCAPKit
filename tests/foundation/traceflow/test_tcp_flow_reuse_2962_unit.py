# -*- coding: utf-8 -*-
"""A SYN opens a new TCP flow where Wireshark opens a new TCP conversation (#2962).

The owner ruled on #2962 to follow Wireshark's ``dissect_tcp``
(``epan/dissectors/packet-tcp.c``). A SYN or a SYN-ACK on an existing flow opens a new
one when its direction has a base sequence number and its own differs from it, or when
the flow has already seen a FIN-ACK or a RST. A direction's base is the sequence number of
the first segment it sends, less one unless that is a SYN, or, if the peer's segment
with ACK set comes first, that segment's acknowledgement number less one.

The tracer reads ACK from the header's flags octet (``header[13] & 0x10``), so
``Packet`` keeps its fields. PyShark's adapter hands over an empty header, and there a
SYN opens a new flow only after a bidirectional flow's teardown, a FIN from each endpoint
or a RST.

Each case builds its own segments, with real headers cut where it says, and reads no
generated capture.

"""
from __future__ import annotations

import importlib.util
import os
import struct
import tempfile
import unittest
import warnings
from ipaddress import ip_address
from typing import TYPE_CHECKING

from tests._support import close_extractor, reimport_once_per_class
from tests.foundation._roundtrip import ethernet, ipv4, pcap, tcp

if TYPE_CHECKING:
    from typing import Any, Iterable

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)

#: The client and the server, as ``(address, port)``.
CLIENT = ('192.0.2.1', 40000)
SERVER = ('198.51.100.2', 80)

#: TCP flag bits by letter, as the flags octet holds them [RFC 9293, section 3.1].
FLAGS = {'F': 0x01, 'S': 0x02, 'R': 0x04, 'P': 0x08, 'A': 0x10}


class ReuseCase(unittest.TestCase):
    """Segments numbered as they are built, and a tracer fed them."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()  # pylint: disable=consider-using-with
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        self.count = 0

    def segment(self, flags: str, seq: int, ack: int = 0, *, reply: bool = False,
                octets: int = 20) -> 'Any':
        """A flow packet of the client's, or the server's if ``reply``.

        ``flags`` spells the flags set, as ``'S'`` for a SYN and ``'SA'`` for a
        SYN-ACK. Its header is a real one cut to ``octets``, so ``0`` gives the
        empty header PyShark's adapter hands over.

        """
        from pcapkit.const.reg.linktype import LinkType
        from pcapkit.foundation.traceflow.tcp.data import Packet

        self.count += 1
        (src, sport), (dst, dport) = (SERVER, CLIENT) if reply else (CLIENT, SERVER)
        bits = sum(FLAGS[flag] for flag in flags)
        header = struct.pack('!HHIIBBHHH', sport, dport, seq, ack, 0x50, bits, 0xFFFF, 0, 0)[:octets]
        return Packet(LinkType.ETHERNET, self.count, {'frame': self.count}, 'S' in flags, 'F' in flags,
                      'R' in flags, ip_address(src), ip_address(dst), sport, dport, float(self.count),
                      seq, ack, header, bytearray())

    def flows(self, segments: 'Iterable[Any]', *, bidirectional: bool = True) -> 'list[tuple[int, ...]]':
        """The frame numbers of each flow ``segments`` trace to, in the order they closed."""
        from pcapkit.foundation.traceflow.tcp.traceflow import TCP

        trace = TCP(fout=self.root, format='json', bidirectional=bidirectional)
        for segment in segments:
            trace.trace(segment)
        trace.finish()
        return [flow.index for flow in trace.index]


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class NewConnectionTests(ReuseCase):
    """A SYN off its direction's base, or after a FIN-ACK or a RST, opens a new flow."""

    def test_issue_reproduction(self) -> None:
        """#2962: a capture that starts mid-connection and sees no teardown, then the endpoints' reuse."""
        segments = [
            self.segment('A', 5000, 9000),               # mid-connection: no handshake captured
            self.segment('A', 9000, 5010, reply=True),
            self.segment('S', 100),                      # a new connection, no teardown seen
            self.segment('SA', 700, 101, reply=True),
            self.segment('A', 101, 701),
        ]
        self.assertEqual(self.flows(segments), [(1, 2), (3, 4, 5)])

    def test_the_peers_reuse_is_told_from_the_base_its_acknowledgement_set(self) -> None:
        """A direction not yet seen takes its base from the peer's acknowledgement number, less one."""
        segments = [
            self.segment('A', 5000, 9000),               # the server's base is 8999 before it speaks
            self.segment('S', 300, reply=True),          # the server opens a connection the other way
        ]
        self.assertEqual(self.flows(segments), [(1,), (2,)])

    def test_a_syn_ack_off_its_base_opens_a_new_flow(self) -> None:
        """A SYN-ACK whose new connection's SYN was not captured opens a flow of its own."""
        segments = [
            self.segment('S', 100),
            self.segment('SA', 700, 101, reply=True),
            self.segment('A', 101, 701),
            self.segment('SA', 900, 301, reply=True),    # its SYN, seq 300, was not captured
            self.segment('A', 301, 901),
        ]
        self.assertEqual(self.flows(segments), [(1, 2, 3), (4, 5)])

    def test_a_syn_after_one_fin_opens_a_new_flow_even_on_its_old_sequence_number(self) -> None:
        """One FIN is enough, and the SYN may repeat the old base (Wireshark issue 18333)."""
        segments = [
            self.segment('S', 100),
            self.segment('SA', 700, 101, reply=True),
            self.segment('A', 101, 701),
            self.segment('FA', 101, 701),                # the client finishes; the server has not
            self.segment('A', 701, 102, reply=True),
            self.segment('S', 100),                      # the same initial sequence number again
        ]
        self.assertEqual(self.flows(segments), [(1, 2, 3, 4, 5), (6,)])

    def test_a_fin_counts_only_with_ack_set(self) -> None:
        """A receiver drops a FIN with ACK clear unread [RFC 9293, section 3.10.7.4], as Wireshark does."""
        segments = [
            self.segment('S', 100),
            self.segment('SA', 700, 101, reply=True),
            self.segment('F', 101),                      # ACK clear: it closes nothing
            self.segment('S', 100),                      # so this is a retransmission
            self.segment('FA', 101, 701),
            self.segment('S', 100),                      # and this a new connection's
        ]
        self.assertEqual(self.flows(segments), [(1, 2, 3, 4, 5), (6,)])

    def test_a_syn_after_a_rst_opens_a_new_flow_in_either_mode(self) -> None:
        """A RST is the other teardown, and a unidirectional flow heeds it too."""
        refused = [self.segment('S', 100), self.segment('RA', 0, 101, reply=True), self.segment('S', 100)]
        self.assertEqual(self.flows(refused), [(1, 2), (3,)])

        self.count = 0
        aborted = [self.segment('S', 100), self.segment('R', 101), self.segment('S', 100)]
        self.assertEqual(self.flows(aborted, bidirectional=False), [(1, 2), (3,)])

    def test_a_unidirectional_flow_is_superseded_by_its_directions_new_syn(self) -> None:
        """Each direction is its own flow, and its own base tells a new connection's SYN."""
        segments = [
            self.segment('A', 5000, 9000),
            self.segment('A', 9000, 5010, reply=True),
            self.segment('S', 100),
        ]
        self.assertEqual(self.flows(segments, bidirectional=False), [(1,), (2,), (3,)])

    def test_a_base_wraps_modulo_two_to_the_thirty_second(self) -> None:
        """One less than sequence number zero is ``2 ** 32 - 1`` [RFC 9293, section 3.4]."""
        from pcapkit.foundation.traceflow.tcp.traceflow import TCP

        trace = TCP(fout=self.root, format='json')
        trace.trace(self.segment('A', 0, 0))
        buffer, = trace._buffer.values()
        self.assertEqual(buffer.base_seq, {(ip_address(CLIENT[0]), CLIENT[1]): 0xFFFFFFFF,
                                           (ip_address(SERVER[0]), SERVER[1]): 0xFFFFFFFF})
        trace.trace(self.segment('S', 0xFFFFFFFF))   # equal to the base: a retransmission
        self.assertEqual(len(trace._buffer), 1)
        self.assertEqual(trace._stream, [])


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class SameConnectionTests(ReuseCase):
    """A SYN on its direction's base, with no FIN or RST seen, stays in the flow."""

    def test_a_retransmitted_syn_stays_and_a_new_one_does_not(self) -> None:
        """A retransmission repeats its sender's initial sequence number [RFC 9293, section 3.4.1]."""
        segments = [
            self.segment('S', 100),
            self.segment('S', 100),                      # retransmitted before any answer
            self.segment('SA', 700, 101, reply=True),
            self.segment('SA', 700, 101, reply=True),    # the server retransmits too
            self.segment('A', 101, 701),
            self.segment('S', 100),                      # a late duplicate, no FIN or RST yet
            self.segment('S', 5000),                     # a new connection's
        ]
        self.assertEqual(self.flows(segments), [(1, 2, 3, 4, 5, 6), (7,)])

    def test_a_simultaneous_open_is_one_flow(self) -> None:
        """Each SYN is the first segment in its direction [RFC 9293, section 3.5, figure 7]."""
        segments = [
            self.segment('S', 100),
            self.segment('S', 300, reply=True),
            self.segment('SA', 100, 301),
            self.segment('SA', 300, 101, reply=True),
            self.segment('A', 101, 301),
            self.segment('S', 900),                      # the endpoints reused: a new flow
        ]
        self.assertEqual(self.flows(segments), [(1, 2, 3, 4, 5), (6,)])

    def test_a_simultaneous_open_whose_first_crossing_syn_was_not_captured(self) -> None:
        """The peer's SYN-ACK sets the base its retransmitted SYN then repeats."""
        segments = [
            self.segment('S', 100),
            self.segment('SA', 100, 301),                # answers a SYN, seq 300, not captured
            self.segment('S', 300, reply=True),          # ... retransmitted
            self.segment('SA', 300, 101, reply=True),
            self.segment('S', 900, reply=True),          # the endpoints reused: a new flow
        ]
        self.assertEqual(self.flows(segments), [(1, 2, 3, 4), (5,)])


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class NoFlagsTests(ReuseCase):
    """A header with no flags octet, as PyShark's, keeps the teardown rule."""

    def reuse(self, *, octets: int) -> 'list[Any]':
        """The issue's capture, with headers of ``octets`` octets."""
        self.count = 0
        return [self.segment('A', 5000, 9000, octets=octets),
                self.segment('A', 9000, 5010, reply=True, octets=octets),
                self.segment('S', 100, octets=octets)]

    def test_only_a_teardown_tells_a_new_connection(self) -> None:
        self.assertEqual(self.flows(self.reuse(octets=20)), [(1, 2), (3,)])
        self.assertEqual(self.flows(self.reuse(octets=0)), [(1, 2, 3)])

        self.count = 0
        closed = [self.segment('S', 100, octets=0),
                  self.segment('SA', 700, 101, reply=True, octets=0),
                  self.segment('FA', 101, 701, octets=0),
                  self.segment('S', 5000, octets=0),                   # one FIN is not a teardown
                  self.segment('FA', 701, 102, reply=True, octets=0),
                  self.segment('S', 100, octets=0)]                    # both are
        self.assertEqual(self.flows(closed), [(1, 2, 3, 4, 5), (6,)])

    def test_no_base_is_kept_and_no_unidirectional_flow_is_superseded(self) -> None:
        from pcapkit.foundation.traceflow.tcp.traceflow import TCP

        trace = TCP(fout=self.root, format='json')
        trace.trace(self.segment('A', 5000, 9000, octets=0))
        buffer, = trace._buffer.values()
        self.assertEqual(buffer.base_seq, {})

        self.assertEqual(self.flows(self.reuse(octets=0), bidirectional=False), [(1, 3), (2,)])

    def test_a_short_header_holds_no_flags_octet(self) -> None:
        """Fourteen octets reach the flags octet [RFC 9293, section 3.1], and thirteen do not."""
        self.assertEqual(self.flows(self.reuse(octets=13)), [(1, 2, 3)])
        self.assertEqual(self.flows(self.reuse(octets=14)), [(1, 2), (3,)])


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class EngineTests(unittest.TestCase):
    """Each engine that hands over the TCP header traces the issue's capture as two flows."""

    def setUp(self) -> None:
        # Extracting resolves the descriptors in Extractor.__traceflow__ in place; a private
        # import, put back on restore, keeps the shared ones lazy.
        reimport_once_per_class(self, restore=True)

    def capture(self) -> bytes:
        """The issue's capture, as a PCAP savefile."""
        def frame(segment: bytes, reply: bool = False) -> bytes:
            return ethernet(ipv4(segment, proto=6, reverse=reply), 0x0800, reverse=reply)

        frames = [
            frame(tcp(b'mid', seq=5000, ack=9000)),
            frame(tcp(b'way', seq=9000, ack=5003, sport=9, dport=40000), reply=True),
            frame(tcp(b'', seq=100, syn=True)),
            frame(tcp(b'', seq=700, ack=101, syn=True, sport=9, dport=40000), reply=True),
        ]
        return pcap([(1_500_000_000 + i, 0, data) for (i, data) in enumerate(frames)])

    def trace(self, engine: str) -> 'list[tuple[int, ...]]':
        from pcapkit import extract
        from pcapkit.foundation.options import TraceFlowOptions

        with warnings.catch_warnings(), tempfile.TemporaryDirectory() as tempdir:
            warnings.simplefilter('ignore')
            # NOTE: on disk, since Scapy opens a savefile by name.
            path = os.path.join(tempdir, 'reuse.pcap')
            with open(path, 'wb') as file:
                file.write(self.capture())
            extractor = extract(fin=path, store=False, engine=engine,  # type: ignore[arg-type]
                                traceflow=TraceFlowOptions(protocols=['tcp'], fout=os.path.join(tempdir, 'flows'),
                                                           format='json'))
            close_extractor(extractor)
            return [flow.index for flow in extractor.traceflow.tcp]

    def test_default_engine(self) -> None:
        self.assertEqual(self.trace('default'), [(1, 2), (3, 4)])

    @unittest.skipUnless(importlib.util.find_spec('dpkt') is not None, 'dpkt not installed')
    def test_dpkt(self) -> None:
        self.assertEqual(self.trace('dpkt'), [(1, 2), (3, 4)])

    @unittest.skipUnless(importlib.util.find_spec('scapy') is not None, 'scapy not installed')
    def test_scapy(self) -> None:
        self.assertEqual(self.trace('scapy'), [(1, 2), (3, 4)])


if __name__ == '__main__':
    unittest.main()
