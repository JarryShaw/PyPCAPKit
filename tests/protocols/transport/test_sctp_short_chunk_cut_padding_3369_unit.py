# -*- coding: utf-8 -*-
"""GitHub issue #3369: a last SCTP chunk whose Length ends inside its fields, its padding cut.

A chunk's Length counts its fields (RFC 9260 Section 3.2), a SHUTDOWN's 8 of them
(Section 3.3.8). A last chunk whose Length ends inside them, the capture cutting its
padding, has the data end inside those fields too: it is warned of and read on as with
the padding present, and rebuilds as captured, rather than refused as running past the
data. Each case runs under each ``PCAPKIT_MIMIC`` value. The chunk types and Lengths
cut here are hand-picked, and
:mod:`tests.protocols.transport.test_sctp_short_chunk_cut_padding_sweep_3369_unit`
cuts every chunk type the registry holds at each Length. Every octet string is built
here.

"""
from __future__ import annotations

import importlib.util
import struct
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import reimport_once_per_class
from tests.protocols.transport.test_sctp_cut_chunk_padding_3350_unit import ENGINES, HAS_DPKT, WARNED, mimic, sctp

if TYPE_CHECKING:
    from typing import Any, Callable, Iterable, Optional

    # NOTE: A test case to the type checker alone, so that the mixin stays plain.
    _Case = unittest.TestCase
else:
    _Case = object

#: Test tier (#1958): hand-picked chunk types, under each engine; the sweep of every
#: chunk type is ``LATEST``, as the tier rule has it (#1732, #1958).
__tier__ = 'ALL'

#: Whether Scapy is installed, to read the chunks with it.
HAS_SCAPY = importlib.util.find_spec('scapy') is not None

#: Lengths, each leaving padding, that end inside the fixed fields of the chunk types
#: having any: 8 octets of a SHUTDOWN, FORWARD TSN or I-FORWARD-TSN, 16 of a DATA or
#: SACK, 20 of an INIT, INIT ACK or I-DATA (RFC 9260 Sections 3.3.1 to 3.3.4 and 3.3.8,
#: RFC 3758 Section 3.2, RFC 8260 Sections 2.1 and 2.3.1).
LENGTHS = (5, 6, 7, 13, 14, 15, 17, 18, 19)

#: Hand-picked chunk types, each at a Length of :data:`LENGTHS`: the #3369 SHUTDOWN at
#: 6 and a SACK at 13, short of their fixed fields; a DATA and a SACK at 17 and a
#: FORWARD TSN at 13, past theirs; and each type with none at 5. Traced to reach every
#: line and branch the sweep does.
PICKED = ((0, 17), (3, 13), (3, 17), (7, 6), (192, 13), (4, 5), (5, 5), (6, 5), (8, 5), (9, 5), (10, 5),
          (11, 5), (14, 5), (132, 5))

#: A well-formed SHUTDOWN ACK, to lead a packet.
SHUTDOWN_ACK = bytes.fromhex('08000004')


def chunk(code: int, length: int, kept: 'Optional[int]' = None) -> bytes:
    """A chunk of type ``code`` and Length ``length``, its value non-zero, ``kept`` of its padding."""
    padding = -length % 4
    return (struct.pack('!BBH', code, 0, length) + bytes(range(0xa0, 0xa0 + length - 4))
            + bytes(padding if kept is None else kept))


class ShortChunkCutMixin(_Case):
    """The checks on a last chunk whose Length ends inside its fields, cut inside its padding.

    A plain class, so only the test case each tier's module builds on it is
    collected: :class:`ShortChunkCutPaddingTests` here, and the ``LATEST`` sweep's,
    which sets :attr:`sweep`.

    """

    #: Whether to cut every chunk type at each of :data:`LENGTHS` rather than the
    #: :data:`PICKED` ones.
    sweep = False

    def setUp(self) -> None:
        reimport_once_per_class(self)

    @staticmethod
    def parse(raw: bytes) -> 'Any':
        from pcapkit.protocols.transport.sctp.protocol import SCTP
        return SCTP(raw, len(raw))

    def caught(self, call: 'Callable[[], Any]') -> 'tuple[Any, list[str]]':
        """What ``call()`` returns, or the message of its refusal, with the category of each warning it gives.

        Each :exc:`~pcapkit.utilities.warnings.ProtocolWarning` among them is the
        report of a Length disagreeing with the fields.

        """
        from pcapkit.utilities.exceptions import ProtocolError

        with warnings.catch_warnings(record=True) as records:
            warnings.simplefilter('always')
            try:
                value = call()
            except ProtocolError as error:
                value = str(error)
        for record in records:
            if record.category.__name__ == 'ProtocolWarning':
                self.assertIn(WARNED, str(record.message))
        return value, [record.category.__name__ for record in records]

    def outcome(self, raw: bytes) -> 'tuple[Any, list[str]]':
        """``raw`` parsed, with the category of each warning its parse gives.

        The parse rebuilds as ``raw``, from its header, from its data and from the
        ``dict`` of that, each rebuild warning exactly as the parse does; a refusal
        comes back as its message.

        """
        layer, warned = self.caught(lambda: self.parse(raw))
        if isinstance(layer, str):
            return layer, warned
        cls = type(layer)
        for data in (layer.info, layer.info.to_dict()):
            rebuilt, again = self.caught(lambda: cls.from_data(data))  # pylint: disable=cell-var-from-loop
            self.assertEqual(again, warned)
            self.assertEqual(bytes(rebuilt).hex(), raw.hex())
            self.assertEqual(rebuilt.info, layer.info)
        self.assertEqual(self.caught(layer.__header__.pack), (raw, []))
        return layer, warned

    @staticmethod
    def count(layer: 'Any') -> int:
        """How many chunks ``layer`` holds."""
        return len(list(layer.info.chunks.items(multi=True)))

    @staticmethod
    def last(layer: 'Any') -> 'Any':
        """The fields of the last chunk of ``layer``, the octets kept for its rebuild left out."""
        *_, (_, item) = layer.info.chunks.items(multi=True)
        return {key: value for key, value in item.to_dict().items() if key not in ('__declared__', 'padding')}

    def cases(self) -> 'Iterable[tuple[int, int]]':
        """Each chunk type and Length to cut: every type at each of :data:`LENGTHS`, or :data:`PICKED`."""
        if not self.sweep:
            return PICKED
        from pcapkit.protocols.transport.sctp.schema import Chunk

        return [(code, length) for code in sorted({int(code) for code in Chunk.registry}) for length in LENGTHS]

    def test_a_short_chunk_reads_as_with_its_padding(self) -> None:
        # Each chunk type and Length cut: the same chunks, fields and report of its Length
        # as with its padding present, its octets kept as captured, and no other warning, as
        # the cut is its padding's. DPKT and Scapy read it silently; Wireshark refuses a SACK
        # or SHUTDOWN whose fields the cut leaves it short of (packet-sctp.c).
        for code, length in self.cases():
            for engine in ENGINES:
                with mimic(engine):
                    present, expected = self.outcome(sctp(chunk(code, length)))
                for kept in range(-length % 4):
                    for ahead in (b'', SHUTDOWN_ACK):
                        with self.subTest(code=code, length=length, kept=kept, ahead=bool(ahead),
                                          engine=engine), mimic(engine):
                            raw = sctp(ahead, chunk(code, length, kept))
                            layer, warned = self.outcome(raw)
                            if isinstance(present, str):
                                self.assertIsInstance(layer, str)
                                self.assertEqual(warned, [])
                                continue
                            if isinstance(layer, str):
                                self.assertEqual((engine, warned), ('wireshark', []))
                                self.assertIn(code, (3, 7))
                                self.assertIn(WARNED, layer)
                                continue
                            self.assertEqual(warned, expected)
                            self.assertEqual(warned, ['ProtocolWarning'] * bool(warned))
                            if engine in ('dpkt', 'scapy'):
                                self.assertEqual(warned, [])
                            self.assertEqual(self.count(layer), self.count(present) + bool(ahead))
                            self.assertEqual(self.last(layer), self.last(present))
                            if warned:
                                *_, (_, item) = layer.info.chunks.items(multi=True)
                                self.assertEqual(item['__declared__'], raw[12 + len(ahead):])


class ShortChunkCutPaddingTests(ShortChunkCutMixin, unittest.TestCase):
    """A last chunk whose Length ends inside its fields, cut inside its padding."""

    def test_the_issue_cases(self) -> None:
        from pcapkit.const.sctp.chunk import Chunk as Enum_Chunk

        # A SHUTDOWN of Length 6, its TSN 0xabcd0000 with its 2 padding octets, as the
        # last chunk with 0 or 1 of them: warned of once, as with them, and nothing else.
        whole = bytes.fromhex('07000006abcd0000')
        present, expected = self.outcome(sctp(whole))
        self.assertEqual(expected, ['ProtocolWarning'])
        for kept in range(2):
            for ahead in (b'', SHUTDOWN_ACK):
                with self.subTest(kept=kept, ahead=bool(ahead)):
                    raw = sctp(ahead, whole[:6 + kept])
                    layer, warned = self.outcome(raw)
                    self.assertEqual(warned, ['ProtocolWarning'])
                    self.assertEqual(self.count(layer), 1 + bool(ahead))
                    *_, (_, item) = layer.info.chunks.items(multi=True)
                    self.assertEqual((item.type, item.length, item.cum_tsn_ack), (Enum_Chunk.Shutdown, 6, 0xabcd0000))
                    self.assertEqual(item['__declared__'], raw[12 + len(ahead):])
                    self.assertEqual(self.last(layer), self.last(present))

    def test_a_short_chunk_is_warned_of_unset(self) -> None:
        # A SHUTDOWN, FORWARD TSN or I-FORWARD-TSN of Length 5, 6 or 7, a DATA or SACK of
        # Length 13, 14 or 15, and an INIT, INIT ACK or I-DATA of Length 17, 18 or 19: the
        # data ends inside fields the Length ends inside, short of its padding.
        for code, lengths in (((7, 192, 194), (5, 6, 7)), ((0, 3), (13, 14, 15)), ((1, 2, 64), (17, 18, 19))):
            for each in code:
                for length in lengths:
                    for kept in range(-length % 4):
                        with self.subTest(code=each, length=length, kept=kept):
                            raw = sctp(chunk(each, length, kept))
                            layer, warned = self.outcome(raw)
                            self.assertNotIsInstance(layer, str)
                            self.assertEqual(warned, ['ProtocolWarning'])
                            *_, (_, item) = layer.info.chunks.items(multi=True)
                            self.assertEqual(item['__declared__'], raw[12:])

    def test_wireshark_refuses_a_sack_or_shutdown(self) -> None:
        # ``dissect_sctp_chunks`` hands the chunk the octets left, short of the padding;
        # ``dissect_shutdown_chunk`` reads its TSN and ``dissect_sack_chunk`` its fields past
        # them, which throws; with the padding present a SHUTDOWN's TSN fits. An INIT or a
        # DATA is read silently, as their dissectors check the Length first (packet-sctp.c).
        cases = [(bytes.fromhex('07000006abcd') + bytes(kept), kept == 2) for kept in range(3)]
        cases += [(bytes.fromhex('07000005ab') + bytes(kept), kept == 3) for kept in range(4)]
        cases += [(bytes.fromhex('03000006abcd') + bytes(kept), False) for kept in range(2)]
        cases += [(chunk(code, 6, kept), True) for code in (0, 1) for kept in range(2)]
        for raw, reads in cases:
            with self.subTest(chunk=raw.hex()), mimic('wireshark'):
                layer, warned = self.outcome(sctp(raw))
                self.assertEqual(warned, [])
                if reads:
                    self.assertNotIsInstance(layer, str)
                else:
                    self.assertIsInstance(layer, str)
                    self.assertIn(WARNED, layer)

    def test_a_construction_is_refused(self) -> None:
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        def build(raw: bytes) -> 'Any':
            return SCTP.from_fields(srcport=1, dstport=2, vtag=3, chksum=bytes(4), chunks=[raw])

        # A raw SHUTDOWN of Length 6 with 0 or 1 padding octets is refused unset and under
        # Wireshark, as with both of them unset; DPKT and Scapy build it silently.
        for kept in range(2):
            raw = bytes.fromhex('07000006abcd') + bytes(kept)
            for engine in (None, 'wireshark'):
                with self.subTest(kept=kept, engine=engine), mimic(engine):
                    refusal, warned = self.caught(lambda: build(raw))  # pylint: disable=cell-var-from-loop
                    self.assertIsInstance(refusal, str)
                    self.assertIn(WARNED, refusal)
                    self.assertEqual(warned, [])
            for engine in ('dpkt', 'scapy'):
                with self.subTest(kept=kept, engine=engine), mimic(engine):
                    made, warned = self.caught(lambda: bytes(build(raw)))  # pylint: disable=cell-var-from-loop
                    self.assertEqual(warned, [])
                    self.assertEqual(made[12:], raw)
                    layer, warned = self.outcome(made)
                    self.assertEqual(warned, [])
                    *_, (_, item) = layer.info.chunks.items(multi=True)
                    self.assertEqual(item['__declared__'], raw)

    @unittest.skipUnless(HAS_DPKT, 'dpkt not installed')
    def test_dpkt_reads_none_of_the_padding_kept(self) -> None:
        import dpkt

        # ``Chunk.unpack`` takes a SHUTDOWN's Length, and ``SCTP.unpack`` reads the octets after
        # it as the next chunk: none kept reads, some fail; a DATA chunk's padding is its own.
        for kept in range(3):
            with self.subTest(kept=kept):
                raw = sctp(bytes.fromhex('07000006abcd') + bytes(kept))
                if kept:
                    with self.assertRaises(dpkt.NeedData):
                        dpkt.sctp.SCTP(raw)
                    continue
                item, = dpkt.sctp.SCTP(raw).chunks
                self.assertEqual((item.type, item.len, bytes(item.data)), (7, 6, bytes.fromhex('abcd')))
        for kept in range(3):
            with self.subTest(chunk='DATA', kept=kept):
                item, = dpkt.sctp.SCTP(sctp(chunk(0, 6, kept))).chunks
                self.assertEqual((item.type, item.len, bytes(item.padding)), (0, 6, bytes(kept)))

    @unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
    def test_scapy_keeps_the_chunk_as_raw(self) -> None:
        from scapy.layers.sctp import SCTP as Scapy_SCTP
        from scapy.packet import Raw

        # Reading ``SCTPChunkShutdown``'s TSN past the data fails its dissector, which keeps
        # the chunk as ``Raw`` silently; with its padding present the TSN takes it in.
        for kept in range(3):
            with self.subTest(kept=kept):
                raw = sctp(bytes.fromhex('07000006abcd') + bytes(kept))
                layer = Scapy_SCTP(raw).payload
                if kept < 2:
                    self.assertIsInstance(layer, Raw)
                    self.assertEqual(bytes(layer), raw[12:])
                    continue
                self.assertEqual((layer.type, layer.len, layer.cumul_tsn_ack), (7, 6, 0xabcd0000))


if __name__ == '__main__':
    unittest.main()
