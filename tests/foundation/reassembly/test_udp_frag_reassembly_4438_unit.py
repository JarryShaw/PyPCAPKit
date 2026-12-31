# -*- coding: utf-8 -*-
"""UDP FRAG reassembly (GitHub issue #4438).

Covers the :class:`~pcapkit.foundation.reassembly.udp.reassembly.UDP` engine fed
fragments directly -- keyed by addresses, ports and Identification, ended by the
terminal fragment's RDOS, abandoned on an overlap (RFC 9868, section 11.4) -- the
parse of the datagram it rebuilds, whose options carry no FRAG (RFC 9868, section
12), and the extraction path, where the default engines feed it through
:func:`pcapkit.toolkit.pcap.udp_reassembly` and its PCAP-NG sibling.

Every case builds its fragments and captures in memory and reads no sample capture.

"""

from __future__ import annotations

import io
import ipaddress
import math
import struct
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import close_extractor, collect_protocol_warnings, mimic, reimport_once_per_class

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): pure-Python reassembly logic, the same on every interpreter.
__tier__ = 'LATEST'

SRC, DST = ipaddress.ip_address('192.0.2.1'), ipaddress.ip_address('198.51.100.1')
SPORT, DPORT, IDENT = 40000, 53, 0x0BADCAFE
BUFID = (SRC, SPORT, DST, DPORT, IDENT)

#: A DNS query, the original datagram's user data.
QUERY = bytes.fromhex('123401000001000000000000076578616d706c6503636f6d0000010001')
#: The original datagram's surplus area: an alignment octet, a zero OCS, and a UEXP
#: (Kind 254) of ExID 0x1234 holding ``'x'``, then EOL.
SURPLUS = b'\x00' + b'\x00\x00' + bytes.fromhex('fe05123478') + b'\x00'
#: The original datagram after its header, and its RDOS.
DATA, RDOS = QUERY + SURPLUS, 8 + len(QUERY)


def _frag(num: int, offset: int, payload: bytes, *, rdos: 'Any' = None, ident: int = IDENT,
          timestamp: float = 0.0) -> 'Any':
    """A fragment record, as the ToolKit builds one."""
    from pcapkit.foundation.reassembly.udp.data import Packet

    return Packet(bufid=(SRC, SPORT, DST, DPORT, ident), num=num, offset=offset, rdos=rdos,
                  payload=payload, timestamp=timestamp)


def _run(packets: 'list[Any]', **kwargs: 'Any') -> 'Any':
    from pcapkit.foundation.reassembly.udp.reassembly import UDP

    engine = UDP(**kwargs)
    for packet in packets:
        engine(packet)
    return engine


def _udp(offset: int, payload: bytes, *, rdos: 'Any' = None, ident: int = IDENT) -> bytes:
    """A UDP fragment, its FRAG holding ``payload`` at ``offset``."""
    from pcapkit.const.udp.option import Option
    from pcapkit.protocols.transport.udp.protocol import UDP

    fields = {'id': ident, 'offset': offset, 'data': payload, **({} if rdos is None else {'rdos': rdos})}
    return bytes(UDP(srcport=SPORT, dstport=DPORT, payload=b'', options=[(Option.Fragmentation, fields)]))


def _frame(udp: bytes) -> bytes:
    """An Ethernet frame of IPv4 carrying ``udp`` from :data:`SRC` to :data:`DST`."""
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(udp), 1, 0x4000, 64, 17, 0, SRC.packed, DST.packed)
    return b'\xbb' * 6 + b'\xaa' * 6 + b'\x08\x00' + ip + udp


def _pcap(frames: 'list[bytes]') -> bytes:
    out = struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 0xFFFF, 1)
    for num, octets in enumerate(frames):
        out += struct.pack('<IIII', 1500000000 + num, 0, len(octets), len(octets)) + octets
    return out


def _block(block_type: int, body: bytes) -> bytes:
    body += b'\x00' * (-len(body) % 4)
    return struct.pack('<II', block_type, len(body) + 12) + body + struct.pack('<I', len(body) + 12)


def _pcapng(frames: 'list[bytes]') -> bytes:
    out = (_block(0x0A0D0D0A, struct.pack('<IHHq', 0x1A2B3C4D, 1, 0, -1))
           + _block(1, struct.pack('<HHI', 1, 0, 0xFFFF)))
    for num, octets in enumerate(frames):
        ticks = (1500000000 + num) * 10 ** 6
        out += _block(6, struct.pack('<IIIII', 0, ticks >> 32, ticks & 0xFFFFFFFF,
                                     len(octets), len(octets)) + octets)
    return out


class EngineTests(unittest.TestCase):
    """The engine fed fragment records."""

    def test_fragments_in_any_order_rebuild_the_datagram(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        for order in ((0, 1, 2), (2, 0, 1), (1, 2, 0)):
            with self.subTest(order=order):
                parts = [_frag(1, 0, DATA[:10]), _frag(2, 10, DATA[10:20]), _frag(3, 20, DATA[20:], rdos=RDOS)]
                engine = _run([parts[index] for index in order])
                datagram, = engine.datagram
                self.assertIs(datagram.completed, Completion.COMPLETE)
                self.assertEqual((datagram.payload, datagram.index), (DATA, (1, 2, 3)))
                self.assertEqual(datagram.header, struct.pack('!HHHH', SPORT, DPORT, RDOS, 0))
                self.assertEqual((datagram.id.src, datagram.id.sport, datagram.id.dst, datagram.id.dport,
                                  datagram.id.id), BUFID)
                self.assertFalse(engine._buffer)

    def test_a_stand_alone_fragment_is_a_datagram_of_its_own(self) -> None:
        datagram, = _run([_frag(1, 0, DATA, rdos=RDOS)]).datagram
        self.assertTrue(datagram.completed)
        self.assertEqual(datagram.payload, DATA)

    def test_identifications_keep_their_datagrams_apart(self) -> None:
        engine = _run([_frag(1, 0, b'ab', ident=1), _frag(2, 0, b'xy', ident=2),
                       _frag(3, 2, b'z', rdos=11, ident=2), _frag(4, 2, b'c', rdos=11, ident=1)])
        self.assertEqual([(dg.id.id, dg.payload) for dg in engine.datagram], [(2, b'xyz'), (1, b'abc')])

    def test_an_exact_duplicate_is_dropped(self) -> None:
        cases = {
            'a non-terminal duplicate': [_frag(1, 0, b'ab'), _frag(2, 0, b'ab'), _frag(3, 2, b'cd', rdos=12)],
            'a terminal duplicate': [_frag(1, 2, b'cd', rdos=12), _frag(2, 2, b'cd', rdos=12), _frag(3, 0, b'ab')],
        }
        for (label, packets) in cases.items():
            with self.subTest(label):
                engine = _run(packets)
                datagram, = engine.datagram
                self.assertEqual((datagram.payload, datagram.index), (b'abcd', (1, 2, 3)))
                self.assertFalse(engine._buffer)

    def test_a_fragment_that_does_not_fit_abandons_the_datagram(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        cases = {
            'overlap': [_frag(1, 0, b'abcd'), _frag(2, 2, b'XYZW', rdos=14)],
            'same offset, other data': [_frag(1, 0, b'ab'), _frag(2, 0, b'AB')],
            'past the end': [_frag(1, 4, b'ef', rdos=14), _frag(2, 6, b'gh')],
            'a second end': [_frag(1, 4, b'ef', rdos=14), _frag(2, 0, b'abcdefgh', rdos=16)],
            'an end before octets held': [_frag(1, 4, b'efgh'), _frag(2, 2, b'cd', rdos=12)],
            'a terminal duplicate of another RDOS': [_frag(1, 2, b'cd', rdos=12), _frag(2, 2, b'cd', rdos=9)],
            'a non-terminal twin after the terminal one': [_frag(1, 2, b'cd', rdos=12), _frag(2, 2, b'cd')],
            'a terminal twin after the non-terminal one': [_frag(1, 2, b'cd'), _frag(2, 2, b'cd', rdos=12)],
            'a second end past the first': [_frag(1, 2, b'cd', rdos=12), _frag(2, 6, b'gh', rdos=16)],
            'an RDOS inside the header': [_frag(1, 0, b'ab'), _frag(2, 2, b'cd', rdos=7)],
            'an RDOS past the end': [_frag(1, 0, b'ab'), _frag(2, 2, b'cd', rdos=13)],
            'an empty second end where the first ended': [_frag(1, 2, b'cd', rdos=12), _frag(2, 4, b'', rdos=12)],
        }
        for (label, packets) in cases.items():
            with self.subTest(label):
                engine = _run([*packets, _frag(9, 0, b'ok', rdos=10)])
                abandoned, fresh = engine.datagram
                self.assertIs(abandoned.completed, Completion.OVERLAP)
                self.assertEqual(abandoned.index, (1,))
                self.assertEqual(abandoned.payload, (packets[0].payload,))
                self.assertEqual((fresh.completed, fresh.payload), (Completion.COMPLETE, b'ok'))

    def test_an_rdos_outside_a_fresh_datagram_drops_the_fragment(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        for rdos in (0, 7, 14, 9999):
            with self.subTest(rdos=rdos):
                engine = _run([_frag(1, 0, b'hello', rdos=rdos)])
                self.assertEqual((engine.datagram, engine._buffer), ((), {}))
        held, = _run([_frag(1, 2, b'cd', rdos=7), _frag(2, 0, b'ab')]).datagram
        self.assertEqual((held.completed, held.index, held.payload), (Completion.PARTIAL, (2,), (b'ab',)))

    def test_an_rdos_may_point_anywhere_in_the_datagram(self) -> None:
        for rdos in (8, 10, 12):
            with self.subTest(rdos=rdos):
                datagram, = _run([_frag(1, 0, b'ab'), _frag(2, 2, b'cd', rdos=rdos)]).datagram
                self.assertTrue(datagram.completed)
                self.assertEqual(datagram.header[4:6], rdos.to_bytes(2, 'big'))

    def test_an_empty_fragment_carries_nothing_in_either_order(self) -> None:
        empty, held, tail = _frag(1, 2, b''), _frag(2, 0, b'abcd'), _frag(3, 4, b'ef', rdos=14)
        for packets in ([empty, held, tail], [held, empty, tail]):
            with self.subTest(first=packets[0].num):
                datagram, = _run(packets).datagram
                self.assertTrue(datagram.completed)
                self.assertEqual(datagram.payload, b'abcdef')

    def test_strict_reports_the_runs_received(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        datagram, = _run([_frag(1, 0, b'ab'), _frag(2, 4, b'ef', rdos=14)]).datagram
        self.assertIs(datagram.completed, Completion.PARTIAL)
        self.assertEqual(datagram.payload, (b'ab', b'ef'))
        self.assertIsNone(datagram.packet)

    def test_not_strict_zero_fills_holes_once_the_end_is_known(self) -> None:
        ended, = _run([_frag(1, 0, b'ab'), _frag(2, 4, b'ef', rdos=14)], strict=False).datagram
        self.assertEqual(ended.payload, b'ab\x00\x00ef')
        self.assertEqual(ended.header[4:6], (14).to_bytes(2, 'big'))
        open_, = _run([_frag(1, 0, b'ab'), _frag(2, 4, b'ef')], strict=False).datagram
        self.assertEqual(open_.payload, b'ab')
        self.assertEqual(open_.header[4:6], (12).to_bytes(2, 'big'))

    def test_a_length_past_16_bits_is_a_jumbograms_zero(self) -> None:
        held, = _run([_frag(1, 0, bytes(65528))], strict=False).datagram
        self.assertEqual(held.header[4:6], b'\x00\x00')

    def test_the_default_timeout_is_two_minutes(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        engine = _run([_frag(1, 0, b'ab', timestamp=0.0)])
        self.assertEqual(engine.timeout, 120.0)
        engine.advance(120.0)
        self.assertEqual((len(engine._buffer), len(engine._dtgram)), (1, 0))
        engine.advance(120.5)
        self.assertFalse(engine._buffer)
        datagram, = engine.datagram
        self.assertIs(datagram.completed, Completion.TIMEOUT)

    def test_mimic_mode_ignores_every_fragment(self) -> None:
        for value in ('wireshark', 'dpkt', 'scapy'):
            with self.subTest(value=value), mimic(value):
                engine = _run([_frag(1, 0, DATA, rdos=RDOS)])
                self.assertEqual((engine.datagram, engine._buffer), ((), {}))
        with mimic('wireshark'):
            self.assertTrue(math.isinf(_run([]).timeout))


class PacketParseTests(unittest.TestCase):
    """The datagram's ``packet``, its options carrying no FRAG."""

    def test_packet_reads_an_unsafe_option_after_reassembly(self) -> None:
        from pcapkit.const.udp.option import Option

        datagram, = _run([_frag(1, 0, DATA[:7]), _frag(2, 7, DATA[7:], rdos=RDOS)]).datagram
        with collect_protocol_warnings() as caught:
            packet = datagram.packet
        self.assertEqual(caught, [])
        self.assertEqual((packet.info.srcport.port, packet.info.dstport.port, packet.info.len), (SPORT, DPORT, RDOS))
        option = packet.info.options[Option.RFC_3692_style_UNSAFE_experiments]
        self.assertEqual((option.exid, option.data), (0x1234, b'x'))
        self.assertEqual(packet.payload.__class__.__name__, 'DNS')

    def test_the_same_octets_outside_reassembly_keep_their_area_whole(self) -> None:
        from pcapkit.protocols.transport.udp.protocol import UDP

        header = struct.pack('!HHHH', SPORT, DPORT, RDOS, 0)
        with collect_protocol_warnings() as caught:
            packet = UDP(header + DATA)
        self.assertNotIn('options', packet.info)
        self.assertEqual(len(caught), 1)
        self.assertIn('UNSAFE option outside a FRAG', caught[0])
        # a datagram the reassembled one carries is read as any other
        with collect_protocol_warnings() as caught:
            outer = UDP.analyze_datagram(struct.pack('!HHHH', SPORT, 4789, 8 + len(header + DATA), 0)
                                         + header + DATA)
        self.assertNotIn('options', outer.info)

    def test_udp_datagram_forwards_the_stops_and_is_none_for_runs(self) -> None:
        from pcapkit.foundation.analysis.udp import udp_datagram

        complete, = _run([_frag(1, 0, DATA, rdos=RDOS)]).datagram
        self.assertEqual(udp_datagram(complete).payload.__class__.__name__, 'DNS')
        self.assertEqual(udp_datagram(complete, layer='transport').payload.__class__.__name__, 'Raw')
        partial, = _run([_frag(1, 0, b'ab'), _frag(2, 4, b'ef')]).datagram
        self.assertIsNone(udp_datagram(partial))

    def test_protocol_type_names_the_parser(self) -> None:
        from pcapkit.foundation.reassembly.udp.reassembly import UDP

        class Recorder:
            @staticmethod
            def analyze_datagram(octets: bytes, **kwargs: 'Any') -> 'Any':
                return ('recorded', octets, kwargs)

        class Custom(UDP):
            __protocol_type__ = Recorder  # type: ignore[assignment]

        engine = Custom()
        engine._parse_keywords = {'layer': 'transport'}
        engine(_frag(1, 0, b'ab', rdos=10))
        self.assertEqual(engine.datagram[0].packet,
                         ('recorded', struct.pack('!HHHH', SPORT, DPORT, 10, 0) + b'ab', {'layer': 'transport'}))


class AdapterTests(unittest.TestCase):
    """:func:`pcapkit.toolkit.pcap.udp_reassembly` and its PCAP-NG sibling."""

    def setUp(self) -> None:
        reimport_once_per_class(self, restore=True)

    def _extract(self, capture: bytes, **kwargs: 'Any') -> 'Any':
        from pcapkit import extract

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            extractor = extract(fin=io.BytesIO(capture), store=True, **kwargs)
        self.addCleanup(close_extractor, extractor)
        return extractor

    def test_a_frame_with_a_frag_makes_a_record(self) -> None:
        from pcapkit.toolkit.pcap import udp_reassembly
        from pcapkit.toolkit.pcapng import udp_reassembly as pcapng_udp_reassembly

        frames = [_frame(_udp(4, b'tail', rdos=16)), _frame(struct.pack('!HHHH', SPORT, DPORT, 10, 0) + b'hi')]
        for (write, adapt) in ((_pcap, udp_reassembly), (_pcapng, pcapng_udp_reassembly)):
            with self.subTest(adapter=adapt.__module__):
                fragment, plain = map(adapt, self._extract(write(frames)).frame)
                self.assertEqual((fragment.bufid, fragment.num, fragment.offset, fragment.rdos, fragment.payload),
                                 (BUFID, 1, 4, 16, b'tail'))
                self.assertIsNone(plain)

    def test_fragments_are_reassembled_from_a_capture(self) -> None:
        frames = [_frame(_udp(20, DATA[20:], rdos=RDOS)), _frame(_udp(0, DATA[:20]))]
        for (container, write) in (('pcap', _pcap), ('pcapng', _pcapng)):
            with self.subTest(container=container):
                extractor = self._extract(write(frames), reassembly=['udp'])
                datagram, = extractor.reassembly.udp
                self.assertTrue(datagram.completed)
                self.assertEqual((datagram.payload, datagram.index), (DATA, (1, 2)))
                self.assertEqual(datagram.packet.payload.__class__.__name__, 'DNS')
                self.assertIsNone(extractor.reassembly.sctp)
        with mimic('wireshark'):
            self.assertEqual(self._extract(_pcap(frames), reassembly=['udp']).reassembly.udp, ())

    def test_the_record_holds_udp_as_a_builtin(self) -> None:
        from pcapkit.foundation.extraction import Extractor
        from pcapkit.foundation.reassembly.data import ReassemblyData
        from pcapkit.foundation.reassembly.udp.reassembly import UDP
        from pcapkit.interface import reassemble
        from pcapkit.protocols.transport.udp.protocol import UDP as UDP_Protocol

        self.assertIsNone(ReassemblyData().udp)
        self.assertIsInstance(Extractor.make_reassembly('udp'), UDP)
        for protocol in ('udp', 'UDP', UDP_Protocol):
            with self.subTest(protocol=protocol):
                self.assertIsInstance(reassemble(protocol), UDP)


if __name__ == '__main__':
    unittest.main()
