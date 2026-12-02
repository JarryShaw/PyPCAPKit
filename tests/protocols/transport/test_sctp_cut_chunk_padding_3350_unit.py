# -*- coding: utf-8 -*-
"""GitHub issue #3350: an SCTP chunk or item cut inside its padding, its Length disagreeing with its fields.

A chunk's padding, which its Length leaves out (RFC 9260 Section 3.2), may be cut by
the capture. A last chunk whose Length runs past its fields is then reported as with
the padding present, and rebuilds as captured, for any amount of padding kept. A
parameter or error cause whose Length ends inside its own fields breaks RFC 9260
Section 3.2.1 whatever the cut: the data ends inside those fields, so its list is kept
raw, and it is reported as with the padding present. Each case runs under each
``PCAPKIT_MIMIC`` value. Every octet string is built here.

"""
from __future__ import annotations

import contextlib
import importlib.util
import struct
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class
from tests.protocols._rebuild import reported

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): hand-picked chunks and items, under each engine.
__tier__ = 'ALL'

#: What a parse of an item whose Length disagrees with its fields warns.
WARNED = 'has an option whose Length disagrees with its fields: '

#: Each value of ``PCAPKIT_MIMIC``, unset first.
ENGINES = (None, 'wireshark', 'dpkt', 'scapy')

#: Whether DPKT is installed, to read the chunks with it.
HAS_DPKT = importlib.util.find_spec('dpkt') is not None

#: Chunks of fixed fields (RFC 9260 Sections 3.3.4, 3.3.8, 3.3.9, 3.3.12 and 3.3.13),
#: by name: type, and the fields after the header.
FIXED = {
    'SACK': (3, struct.pack('!IIHH', 1, 2, 0, 0)),
    'SHUTDOWN': (7, struct.pack('!I', 9)),
    'SHUTDOWN ACK': (8, b''),
    'COOKIE ACK': (11, b''),
    'SHUTDOWN COMPLETE': (14, b''),
}

#: Octets a Length declares past a chunk's fields, each leaving padding.
EXTRA = (1, 2, 3, 6)

#: A well-formed SHUTDOWN ACK, to lead a packet.
SHUTDOWN_ACK = bytes.fromhex('08000004')

#: An INIT's or INIT ACK's fields after its header (RFC 9260 Section 3.3.2).
INIT = struct.pack('!IIHHI', 1, 2, 3, 4, 5)

#: The chunks carrying a nested list, by name: type, list field and fixed fields.
NESTED = {
    'INIT': (1, 'parameters', INIT),
    'INIT ACK': (2, 'parameters', INIT),
    'HEARTBEAT': (4, 'parameters', b''),
    'HEARTBEAT ACK': (5, 'parameters', b''),
    'ABORT': (6, 'error', b''),
    'ERROR': (9, 'error', b''),
}

#: Items whose Length ends inside their fields, by list field: an IPv4 Address of
#: Length 5, 6 and 7 (8, RFC 9260 Section 3.3.2.1), an IPv6 Address of Length 18 (20)
#: and a Cookie Preservative of Length 6 (8); an Invalid Stream Identifier of Length 5,
#: 6 and 7 (8, Section 3.3.10.1), and a Stale Cookie and a No User Data of Length 6 (8,
#: Sections 3.3.10.3 and 3.3.10.9). Each holds the octets its Length declares.
SHORT = {
    'parameters': [bytes.fromhex('0005000561'), bytes.fromhex('000500066162'),
                   bytes.fromhex('00050007616263'), bytes.fromhex('00060012') + bytes(range(1, 15)),
                   bytes.fromhex('000900060102')],
    'error': [bytes.fromhex('0001000500'), bytes.fromhex('000100060007'), bytes.fromhex('00010007000700'),
              bytes.fromhex('000300060102'), bytes.fromhex('000900060102')],
}

#: Well-formed items to lead a list: an IPv4 Address and an Out of Resource cause.
AHEAD = {
    'parameters': bytes.fromhex('000500080a000001'),
    'error': bytes.fromhex('00040004'),
}


def sctp(*chunks: bytes) -> bytes:
    """An SCTP packet (RFC 9260 Section 3) carrying ``chunks``."""
    return struct.pack('!HHII', 5000, 80, 0x11223344, 0) + b''.join(chunks)


def fixed(name: str, extra: int, kept: 'Optional[int]' = None) -> bytes:
    """The ``name`` chunk of :data:`FIXED`, its Length ``extra`` past its fields, ``kept`` of its padding."""
    code, fields = FIXED[name]
    length = 4 + len(fields) + extra
    padding = -length % 4
    return (struct.pack('!BBH', code, 0, length) + fields + b'\xaa' * extra
            + bytes(padding if kept is None else kept))


def nested(name: str, items: bytes, kept: 'Optional[int]' = None) -> bytes:
    """The ``name`` chunk of :data:`NESTED` holding ``items``, ``kept`` of its padding octets."""
    code, _, fields = NESTED[name]
    length = 4 + len(fields) + len(items)
    padding = -length % 4
    return struct.pack('!BBH', code, 0, length) + fields + items + bytes(padding if kept is None else kept)


@contextlib.contextmanager
def mimic(value: 'Optional[str]') -> 'Iterator[None]':
    """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
    from pcapkit.utilities import config

    with mock.patch.object(config, 'MIMIC', value):
        yield


class CutChunkPaddingTests(unittest.TestCase):
    """A last chunk, or an item ending inside its fields, cut inside the padding."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    @staticmethod
    def parse(raw: bytes) -> 'Any':
        from pcapkit.protocols.transport.sctp.protocol import SCTP
        return SCTP(raw, len(raw))

    def rebuilds(self, raw: bytes) -> 'tuple[Any, list[str]]':
        """``raw`` parsed, with the warnings its parse gives, and rebuilt as ``raw``.

        The rebuild is from the parsed header, from its data and from the ``dict`` of
        that, and its data is that of the parse. A rebuild from data warns as the parse
        does.

        """
        with reported() as messages:
            layer = self.parse(raw)
        warned = [message for message in messages if message.startswith('warned: ')]
        cls = type(layer)
        for data in (layer.info, layer.info.to_dict()):
            with reported() as again:
                rebuilt = cls.from_data(data)
            self.assertEqual([message for message in again if message.startswith('warned: ')], warned)
            self.assertEqual(bytes(rebuilt).hex(), raw.hex())
            self.assertEqual(rebuilt.info, layer.info)
        with reported():
            self.assertEqual(layer.__header__.pack().hex(), raw.hex())
        return layer, warned

    @staticmethod
    def last(layer: 'Any') -> 'Any':
        """The last chunk of ``layer``."""
        *_, (_, chunk) = layer.info.chunks.items(multi=True)
        return chunk

    def test_the_issue_cases(self) -> None:
        from pcapkit.const.sctp.chunk import Chunk as Enum_Chunk

        # (a) A SHUTDOWN of Length 10, its 2 padding octets cut, or 1 of them: warned of
        # once, as with them, and rebuilt to the octets captured, Length 10, not raised.
        for kept in range(2):
            with self.subTest(chunk='SHUTDOWN', kept=kept):
                raw = sctp(fixed('SHUTDOWN', 2, kept))
                self.assertEqual(len(raw), 22 + kept)
                layer, warned = self.rebuilds(raw)
                self.assertEqual([WARNED in message for message in warned], [True])
                self.assertEqual(len(layer.info.chunks), 1)
                chunk = self.last(layer)
                self.assertEqual((chunk.type, chunk.length, chunk.cum_tsn_ack), (Enum_Chunk.Shutdown, 10, 9))
                self.assertEqual(chunk['__declared__'], raw[12:])

        # (a) A COOKIE ACK of Length 5, with 0, 1 or 2 of its 3 padding octets.
        for kept in range(3):
            with self.subTest(chunk='COOKIE ACK', kept=kept):
                raw = sctp(fixed('COOKIE ACK', 1, kept))
                layer, warned = self.rebuilds(raw)
                self.assertEqual([WARNED in message for message in warned], [True])
                self.assertEqual(self.last(layer)['__declared__'], bytes.fromhex('0b000005aa') + bytes(kept))

        # (b) An INIT whose last IPv4 Address, or an ERROR whose Invalid Stream Identifier,
        # has Length 6, its padding cut: warned of once, as with it, its list kept raw.
        for name, item in (('INIT', bytes.fromhex('000500066162')), ('ERROR', bytes.fromhex('000100060007'))):
            _, field, _ = NESTED[name]
            for kept in range(2):
                with self.subTest(chunk=name, kept=kept):
                    layer, warned = self.rebuilds(sctp(nested(name, item, kept)))
                    self.assertEqual(len(warned), 1, warned)
                    self.assertIn(WARNED, warned[0])
                    self.assertIn('fewer than its fields take', warned[0])
                    self.assertEqual(getattr(self.last(layer), field), item)

    def test_a_long_chunk_reports_as_with_its_padding(self) -> None:
        for name in FIXED:
            for extra in EXTRA:
                whole = fixed(name, extra)
                for kept in range(-extra % 4):
                    for ahead in (b'', SHUTDOWN_ACK):
                        for engine in ENGINES:
                            with self.subTest(chunk=name, extra=extra, kept=kept, ahead=bool(ahead), engine=engine), \
                                    mimic(engine):
                                present, expected = self.rebuilds(sctp(ahead, whole))
                                raw = sctp(ahead, fixed(name, extra, kept))
                                layer, warned = self.rebuilds(raw)
                                self.assertEqual([WARNED in message for message in warned],
                                                 [WARNED in message for message in expected])
                                self.assertEqual(len(layer.info.chunks), len(present.info.chunks))
                                self.assertEqual(self.last(layer)['__declared__'], raw[12 + len(ahead):])

    def test_a_list_carrying_its_chunks_padding_agrees_with_its_length(self) -> None:
        # A HEARTBEAT Info of Length 6 pads 2 octets, its chunk's: with 1 of them, the
        # chunk's own Length still agrees with its fields, so only a cut is recorded.
        item = bytes.fromhex('00010006aabb')
        for name in ('INIT', 'HEARTBEAT'):
            for engine in ENGINES:
                with self.subTest(chunk=name, engine=engine), mimic(engine):
                    layer, warned = self.rebuilds(sctp(nested(name, item, 1)))
                    self.assertEqual(warned, [])
                    self.assertNotIn('__declared__', self.last(layer))

    def test_a_length_inside_the_fields_reports_as_with_its_padding(self) -> None:
        for name, (_, field, _) in NESTED.items():
            for item in SHORT[field]:
                for ahead in (b'', AHEAD[field]):
                    whole = nested(name, ahead + item)
                    for kept in range(-len(item) % 4):
                        raw = sctp(nested(name, ahead + item, kept))
                        for engine in ENGINES:
                            with self.subTest(chunk=name, item=item.hex(), ahead=bool(ahead), kept=kept,
                                              engine=engine), mimic(engine):
                                _, expected = self.rebuilds(sctp(whole))
                                layer, warned = self.rebuilds(raw)
                                self.assertEqual([WARNED in message for message in warned],
                                                 [WARNED in message for message in expected])
                                self.assertEqual(getattr(self.last(layer), field), ahead + item)
                                self.assertEqual(self.last(layer).padding, bytes(kept))

    def test_a_length_inside_the_fields_is_warned_of_unset(self) -> None:
        for name, (_, field, _) in NESTED.items():
            for item in SHORT[field]:
                for kept in range(-len(item) % 4):
                    with self.subTest(chunk=name, item=item.hex(), kept=kept):
                        raw = sctp(nested(name, item, kept))
                        layer, warned = self.rebuilds(raw)
                        self.assertEqual(len(warned), 1, warned)
                        self.assertIn(WARNED, warned[0])
                        self.assertEqual(self.last(layer)['__declared__'], raw[12:])

    def test_an_item_past_its_chunks_length_keeps_the_list_raw_quietly(self) -> None:
        # An IPv4 Address of Length 10, 7 or 15 in a HEARTBEAT whose value holds 9, 6 or 13
        # octets runs into the cut padding of its chunk, which is structural (#3221), so the
        # list is kept raw without a warning, its fields read whole or not.
        for item, kept in ((bytes.fromhex('0005000a0a000001aa'), 1), (bytes.fromhex('000500076162'), 1),
                           (bytes.fromhex('0005000f0a000001') + b'\xaa' * 5, 2)):
            for engine in ENGINES:
                with self.subTest(item=item.hex(), engine=engine), mimic(engine):
                    layer, warned = self.rebuilds(sctp(nested('HEARTBEAT', item, kept)))
                    self.assertEqual(warned, [])
                    self.assertEqual(self.last(layer).parameters, item)

    def test_dpkt_reads_a_chunk_by_its_length(self) -> None:
        # DPKT reads no item, so an INIT's IPv4 Address of Length 6 is as unset; a SHUTDOWN of
        # Length 10 or a COOKIE ACK of Length 5 is read silently, with none, some or all of
        # its padding kept, where DPKT itself fails on the padding, which pcapkit does not follow.
        cases = [(fixed(name, extra, kept), 0, None) for name, extra in (('SHUTDOWN', 2), ('COOKIE ACK', 1))
                 for kept in (0, 1, -extra % 4)]
        cases += [(nested('INIT', bytes.fromhex('000500066162'), kept), 1, 'parameters') for kept in (0, 1)]
        for chunk, count, field in cases:
            with self.subTest(chunk=chunk.hex()), mimic('dpkt'):
                raw = sctp(chunk)
                layer, warned = self.rebuilds(raw)
                self.assertEqual([WARNED in message for message in warned], [True] * count)
                self.assertEqual(len(layer.info.chunks), 1)
                self.assertEqual(self.last(layer)['__declared__'], chunk)
                if field is not None:
                    self.assertIsInstance(getattr(self.last(layer), field), bytes)

    @unittest.skipUnless(HAS_DPKT, 'dpkt not installed')
    def test_dpkt_reads_the_padding_kept_as_a_next_chunk(self) -> None:
        import dpkt

        # ``Chunk.unpack`` pads a DATA chunk's Length alone, so ``SCTP.unpack`` reads the
        # octets after a SHUTDOWN's Length as the next chunk: none kept reads, some fail.
        for kept in (0, 1, 2):
            with self.subTest(kept=kept):
                raw = sctp(fixed('SHUTDOWN', 2, kept))
                if kept:
                    with self.assertRaises(dpkt.NeedData):
                        dpkt.sctp.SCTP(raw)
                    continue
                chunk, = dpkt.sctp.SCTP(raw).chunks
                self.assertEqual((chunk.type, chunk.len, bytes(chunk.data)), (7, 10, raw[16:]))

    def test_a_construction_is_refused(self) -> None:
        from pcapkit.protocols.transport.sctp.protocol import SCTP
        from pcapkit.utilities.exceptions import ProtocolError

        # A raw INIT whose IPv4 Address has Length 6 is refused as with its padding.
        item = bytes.fromhex('000500066162')
        for kept in range(3):
            with self.subTest(kept=kept):
                with self.assertRaisesRegex(ProtocolError, WARNED):
                    SCTP.from_fields(srcport=1, dstport=2, vtag=3, chksum=bytes(4),
                                     chunks=[nested('INIT', item, kept)])


if __name__ == '__main__':
    unittest.main()
