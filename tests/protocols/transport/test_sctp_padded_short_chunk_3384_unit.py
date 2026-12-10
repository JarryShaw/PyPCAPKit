# -*- coding: utf-8 -*-
"""GitHub issue #3384: an SCTP chunk whose fields run past its Length, its padding present.

A chunk's Length counts its fields and leaves out its padding (RFC 9260 Section 3.2).
One whose fixed fields run past its Length and the padding that Length gives, with
that padding present, is framed by its Length and warned of once, unset, as the Length
disagrees with its fields: reading those fields past the data is not an overrun to
warn of too. Each case runs under each ``PCAPKIT_MIMIC`` value, and the full list of
warnings it gives is pinned. The chunk types and Lengths read and built here are
hand-picked, and :mod:`tests.protocols.transport.test_sctp_padded_short_chunk_sweep_3384_unit`
takes each Length short of the fields of every chunk type having any. Every octet
string is built here.

"""
from __future__ import annotations

import importlib.util
import struct
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import reimport_once_per_class
from tests.protocols.transport.test_sctp_cut_chunk_padding_3350_unit import ENGINES, HAS_DPKT, WARNED, mimic, sctp
from tests.protocols.transport.test_sctp_short_chunk_cut_padding_3369_unit import SHUTDOWN_ACK, chunk

if TYPE_CHECKING:
    from typing import Any, Callable, Iterable

    # NOTE: A test case to the type checker alone, so that the mixin stays plain.
    _Case = unittest.TestCase
else:
    _Case = object

#: Test tier (#1958): hand-picked chunk types and Lengths, under each engine; the sweep
#: of every chunk type with fixed fields is ``LATEST``, as the tier rule has it (#1732,
#: #1958).
__tier__ = 'ALL'

#: Whether Scapy is installed, to read the chunks with it.
HAS_SCAPY = importlib.util.find_spec('scapy') is not None

#: The chunk types with fixed fields past the chunk header, by type: the octets of those
#: fields, the header included. A DATA or SACK has 16, an INIT, INIT ACK or I-DATA 20, a
#: SHUTDOWN, FORWARD TSN or I-FORWARD-TSN 8 (RFC 9260 Sections 3.3.1 to 3.3.4 and 3.3.8,
#: RFC 3758 Section 3.2, RFC 8260 Sections 2.1 and 2.3.1).
FIXED = {0: 16, 1: 20, 2: 20, 3: 16, 7: 8, 64: 20, 192: 8, 194: 8}

#: Hand-picked chunk types and Lengths: each type of :data:`FIXED` one octet short of
#: its fields, and a SHUTDOWN of its header alone, which Wireshark refuses where it
#: reads one of Length 7. Traced to reach every line and branch the sweep does.
PICKED = ((0, 15), (1, 19), (2, 19), (3, 15), (7, 4), (7, 7), (64, 19), (192, 7), (194, 7))

#: Where the chunk sits in its packet, by name: the octets before it and after it, the
#: last two octets that hold no chunk header, which the list leaves as a trailer.
PLACES = {
    'alone': (b'', b''),
    'last': (SHUTDOWN_ACK, b''),
    'first': (b'', SHUTDOWN_ACK),
    'trailer': (b'', bytes.fromhex('0800')),
}


def refused(engine: 'Any', code: int, length: int) -> bool:
    """Whether ``engine`` refuses the chunk of type ``code`` and Length ``length``, its padding present.

    Wireshark hands a chunk its padded Length. ``dissect_sack_chunk`` reads a SACK's 16
    octets, past a padded Length short of them, and the blocks and TSNs its counts give,
    which the value :func:`chunk` builds makes some from Length 13 on; and
    ``dissect_shutdown_chunk`` a SHUTDOWN's 8. Neither checks the Length first, and each
    other dissector does (packet-sctp.c).

    """
    if engine != 'wireshark':
        return False
    return code == 3 or (code == 7 and length + -length % 4 < 8)


class PaddedShortChunkMixin(_Case):
    """The checks on a chunk whose fixed fields run past its Length, its padding present.

    A plain class, so only the test case each tier's module builds on it is
    collected: :class:`PaddedShortChunkTests` here, and the ``LATEST`` sweep's,
    which sets :attr:`sweep`.

    """

    #: Whether to take each Length short of the fields of every type of :data:`FIXED`
    #: rather than the :data:`PICKED` ones.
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
    def items(layer: 'Any') -> 'list[Any]':
        """The chunks of ``layer``."""
        return [item for _, item in layer.info.chunks.items(multi=True)]

    def cases(self) -> 'Iterable[tuple[int, int]]':
        """Each chunk type and Length: every one short of the type's :data:`FIXED` fields, or :data:`PICKED`."""
        if not self.sweep:
            return PICKED
        return [(code, length) for code, fixed in FIXED.items() for length in range(4, fixed)]

    def test_a_short_chunk_warns_only_of_its_length(self) -> None:
        # Each chunk type with fixed fields, at a Length short of them, wherever it sits:
        # unset, the one report of its Length and nothing else; under an engine, nothing,
        # whether the chunk is read or refused. Read, it is framed by its padded Length.
        for code, length in self.cases():
            own = chunk(code, length)
            for place, (ahead, after) in PLACES.items():
                for engine in ENGINES:
                    with self.subTest(code=code, length=length, place=place, engine=engine), mimic(engine):
                        layer, warned = self.outcome(sctp(ahead, own, after))
                        if refused(engine, code, length):
                            self.assertIsInstance(layer, str)
                            self.assertIn(WARNED, layer)
                            self.assertEqual(warned, [])
                            continue
                        self.assertNotIsInstance(layer, str)
                        self.assertEqual(warned, ['ProtocolWarning'] if engine is None else [])
                        items = self.items(layer)
                        self.assertEqual(len(items), 1 + bool(ahead) + (after == SHUTDOWN_ACK))
                        item = items[bool(ahead)]
                        self.assertEqual((int(item.type), item.length, item['__declared__']),
                                         (code, length, own))

    def test_a_construction_warns_only_of_its_length(self) -> None:
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        def build(raw: bytes) -> 'Any':
            return bytes(SCTP.from_fields(srcport=1, dstport=2, vtag=3, chksum=bytes(4), chunks=[raw]))

        # A raw chunk so made is refused unset, and where Wireshark refuses it, and built
        # silently otherwise, with no other warning first.
        for code, length in self.cases():
            own = chunk(code, length)
            for engine in ENGINES:
                with self.subTest(code=code, length=length, engine=engine), mimic(engine):
                    made, warned = self.caught(lambda: build(own))  # pylint: disable=cell-var-from-loop
                    self.assertEqual(warned, [])
                    if engine is None or refused(engine, code, length):
                        self.assertIsInstance(made, str)
                        self.assertIn(WARNED, made)
                        continue
                    self.assertEqual(made[12:], own)


class PaddedShortChunkTests(PaddedShortChunkMixin, unittest.TestCase):
    """A chunk whose fixed fields run past its Length, its padding present."""

    def test_the_issue_cases(self) -> None:
        from pcapkit.const.sctp.chunk import Chunk as Enum_Chunk

        # A DATA and a SACK of Length 6, its 2 padding octets present: unset warns once that
        # the Length disagrees with the fields, DPKT and Scapy read it silently, and Wireshark
        # reads the DATA silently and refuses the SACK, each with no other warning first.
        for raw, kind, name in ((bytes.fromhex('0003000601020000'), Enum_Chunk.Payload_Data, 'tsn'),
                                (bytes.fromhex('0300000601020000'), Enum_Chunk.Selective_Acknowledgement,
                                 'cum_tsn_ack')):
            for engine in ENGINES:
                with self.subTest(chunk=raw.hex(), engine=engine), mimic(engine):
                    layer, warned = self.outcome(sctp(raw))
                    if engine == 'wireshark' and kind == Enum_Chunk.Selective_Acknowledgement:
                        self.assertIsInstance(layer, str)
                        self.assertIn(WARNED, layer)
                        self.assertEqual(warned, [])
                        continue
                    self.assertEqual(warned, ['ProtocolWarning'] if engine is None else [])
                    item, = self.items(layer)
                    self.assertEqual((item.type, item.length, item[name]), (kind, 6, 0x01020000))
                    self.assertEqual(item['__declared__'], raw)

    def test_another_short_read_still_warns(self) -> None:
        from pcapkit.protocols.transport.sctp.schema import DATAChunk

        # Outside this case, as no chunk list reads it: a last INIT parameter, an IPv4
        # Address of Length 4, whose fields run past it and the list it ends, unset ...
        parameter = bytes.fromhex('00050004')
        raw = sctp(struct.pack('!BBH', 1, 0, 24) + struct.pack('!IIHHI', 1, 2, 3, 4, 5) + parameter)
        with mimic(None):
            layer, warned = self.outcome(raw)
        self.assertNotIsInstance(layer, str)
        self.assertEqual(warned, ['SchemaWarning', 'ProtocolWarning'])

        # ... and a chunk unpacked on its own, as any schema whose fields run past its length.
        item, warned = self.caught(lambda: DATAChunk.unpack(bytes.fromhex('0003000601020000')))
        self.assertEqual((item.tsn, warned), (0x01020000, ['SchemaWarning'] * 4))

    @unittest.skipUnless(HAS_DPKT, 'dpkt not installed')
    def test_dpkt_reads_a_data_chunk(self) -> None:
        import dpkt

        # ``Chunk.unpack`` takes a chunk's Length and keeps its value raw, padding a DATA
        # chunk's alone; another's padding then reads as the next chunk, which runs short.
        item, = dpkt.sctp.SCTP(sctp(bytes.fromhex('0003000601020000'))).chunks
        self.assertEqual((item.type, item.len, bytes(item.data), bytes(item.padding)), (0, 6, b'\x01\x02', bytes(2)))
        with self.assertRaises(dpkt.NeedData):
            dpkt.sctp.SCTP(sctp(bytes.fromhex('0300000601020000')))

    @unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
    def test_scapy_keeps_the_chunk_as_raw(self) -> None:
        from scapy.layers.sctp import SCTP as Scapy_SCTP
        from scapy.packet import Raw

        # Reading the class's fields past the data fails its dissector, which keeps the
        # chunk as ``Raw`` silently.
        for raw in (bytes.fromhex('0003000601020000'), bytes.fromhex('0300000601020000')):
            with self.subTest(chunk=raw.hex()):
                layer = Scapy_SCTP(sctp(raw)).payload
                self.assertIsInstance(layer, Raw)
                self.assertEqual(bytes(layer), raw)


if __name__ == '__main__':
    unittest.main()
