# -*- coding: utf-8 -*-
"""GitHub issue #3341: an SCTP parameter or cause cut inside its padding round-trips.

A chunk's last parameter or error cause carries the chunk's padding, which the
chunk's Length leaves out (RFC 9260 Section 3.2), so a capture may cut it. An item
whose Length disagrees with its fields is then read and reported as with the padding
present, and rebuilds as captured; one whose Length agrees keeps its ``padding`` as
captured through a rebuild of its data. Each case runs under each ``PCAPKIT_MIMIC``
value. Every octet string is built here.

"""
from __future__ import annotations

import contextlib
import struct
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class
from tests.protocols._rebuild import reported

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): hand-picked chunks of each nested list, under each engine.
__tier__ = 'ALL'

#: What a parse of an item whose Length disagrees with its fields warns.
WARNED = 'has an option whose Length disagrees with its fields: '

#: Each value of ``PCAPKIT_MIMIC``, unset first.
ENGINES = (None, 'wireshark', 'dpkt', 'scapy')

#: An INIT's or INIT ACK's fields after its header (RFC 9260 Section 3.3.2).
INIT = struct.pack('!IIHHI', 1, 2, 3, 4, 5)

#: The chunks carrying a nested list (RFC 9260 Sections 3.3.2, 3.3.3, 3.3.5, 3.3.6,
#: 3.3.7 and 3.3.10), by name: type, list field and fixed fields after the header.
NESTED = {
    'INIT': (1, 'parameters', INIT),
    'INIT ACK': (2, 'parameters', INIT),
    'HEARTBEAT': (4, 'parameters', b''),
    'HEARTBEAT ACK': (5, 'parameters', b''),
    'ABORT': (6, 'error', b''),
    'ERROR': (9, 'error', b''),
}

#: Items of Length 8 (RFC 9260 Sections 3.3.2.1, 3.3.10.1) declaring 10 and 9, so that
#: their fields, read whole, take fewer octets than the Length: an IPv4 Address
#: parameter, the issue's, and an Invalid Stream Identifier cause.
LONG = {
    'parameters': {10: bytes.fromhex('0005000a0a000001aabb'), 9: bytes.fromhex('000500090a000001aa')},
    'error': {10: bytes.fromhex('0001000a00070000aaaa'), 9: bytes.fromhex('0001000900070000aa')},
}

#: Items whose Length agrees with their fields and leaves padding: a Heartbeat Info
#: parameter of Length 7, the issue's, and an Unresolvable Address cause of Length 5.
AGREES = {
    'parameters': bytes.fromhex('00010007aabbcc'),
    'error': bytes.fromhex('00050005aa'),
}

#: A well-formed IPv4 Address parameter, to lead a list.
ADDRESS = bytes.fromhex('000500080a000001')


def sctp(*chunks: bytes) -> bytes:
    """An SCTP packet (RFC 9260 Section 3) carrying ``chunks``."""
    return struct.pack('!HHII', 5000, 80, 0x11223344, 0) + b''.join(chunks)


def nested(name: str, items: bytes, kept: 'Optional[int]' = None) -> bytes:
    """The ``name`` chunk of :data:`NESTED` holding ``items``, ``kept`` of its padding octets."""
    code, _, fixed = NESTED[name]
    length = 4 + len(fixed) + len(items)
    padding = -length % 4
    return struct.pack('!BBH', code, 0, length) + fixed + items + bytes(padding if kept is None else kept)


@contextlib.contextmanager
def mimic(value: 'Optional[str]') -> 'Iterator[None]':
    """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
    from pcapkit.utilities import config

    with mock.patch.object(config, 'MIMIC', value):
        yield


class CutPaddingTests(unittest.TestCase):
    """A last item cut inside its padding rebuilds, from its data, as captured."""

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
        with reported() as again:
            rebuilt = cls.from_data(layer.info)
        self.assertEqual([message for message in again if message.startswith('warned: ')], warned)
        self.assertEqual(bytes(rebuilt).hex(), raw.hex())
        self.assertEqual(rebuilt.info, layer.info)
        with reported():
            self.assertEqual(layer.__header__.pack().hex(), raw.hex())
            remade = cls.from_data(layer.info.to_dict())
        self.assertEqual(bytes(remade).hex(), raw.hex())
        self.assertEqual(remade.info, layer.info)
        return layer, warned

    @staticmethod
    def last(layer: 'Any') -> 'Any':
        """The last chunk of ``layer``."""
        return list(layer.info.chunks.values())[-1]

    def test_the_issue_cases(self) -> None:
        from pcapkit.const.sctp.parameter import Parameter as Enum_Parameter

        # (a) An INIT of Length 30 whose IPv4 Address declares 10, its 2 padding octets
        # cut: warned of once, as with them, and rebuilt to the 42 octets, Length 30.
        raw = sctp(nested('INIT', LONG['parameters'][10], 0))
        self.assertEqual(len(raw), 42)
        layer, warned = self.rebuilds(raw)
        self.assertEqual(len(warned), 1, warned)
        self.assertIn(WARNED, warned[0])

        init = self.last(layer)
        param, = init.parameters.values()
        self.assertEqual((init.length, param.type, param.length), (30, Enum_Parameter.IPv4_Address, 10))
        self.assertEqual(param['__declared__'], LONG['parameters'][10])
        self.assertEqual(init.padding, b'')

        # (b) A HEARTBEAT Info of Length 7, cut before its padding, keeps it as ``b''``.
        layer, warned = self.rebuilds(sctp(nested('HEARTBEAT', AGREES['parameters'], 0)))
        self.assertEqual(warned, [])
        param, = self.last(layer).parameters.values()
        self.assertEqual((param.length, param.info, param.padding), (7, b'\xaa\xbb\xcc', b''))

    def test_a_long_item_reports_as_with_its_padding(self) -> None:
        for name, (_, field, _) in NESTED.items():
            for declared, item in LONG[field].items():
                whole = sctp(nested(name, item))
                for kept in range(-declared % 4):
                    raw = sctp(nested(name, item, kept))
                    for engine in ENGINES:
                        with self.subTest(chunk=name, length=declared, kept=kept, engine=engine), mimic(engine):
                            present, expected = self.rebuilds(whole)
                            layer, warned = self.rebuilds(raw)
                            self.assertEqual([WARNED in message for message in warned],
                                             [WARNED in message for message in expected])
                            self.assertEqual(isinstance(getattr(self.last(layer), field), bytes),
                                             isinstance(getattr(self.last(present), field), bytes))

    def test_a_long_item_keeps_the_octets_captured(self) -> None:
        for name, (_, field, fixed) in NESTED.items():
            for declared, item in LONG[field].items():
                for kept in range(-declared % 4):
                    for ahead in (b'', ADDRESS) if field == 'parameters' else (b'',):
                        with self.subTest(chunk=name, length=declared, kept=kept, ahead=bool(ahead)):
                            layer, warned = self.rebuilds(sctp(nested(name, ahead + item, kept)))
                            self.assertEqual(len(warned), 1, warned)
                            last = self.last(layer)
                            *_, (_, value) = getattr(last, field).items(multi=True)
                            self.assertEqual((last.length, value.length),
                                             (4 + len(fixed) + len(ahead) + declared, declared))
                            self.assertEqual(value['__declared__'], item + bytes(kept))
                            # NOTE: A list holding an item rebuilt as a schema writes no chunk
                            # padding, so the cut leaves none to record (#3221).
                            self.assertEqual(last.get('padding'), None if ahead else b'')

    def test_an_agreeing_item_keeps_its_padding_as_captured(self) -> None:
        for name, (_, field, _) in NESTED.items():
            item = AGREES[field]
            for kept in range(-len(item) % 4):
                for engine in ENGINES:
                    with self.subTest(chunk=name, kept=kept, engine=engine), mimic(engine):
                        layer, warned = self.rebuilds(sctp(nested(name, item, kept)))
                        self.assertEqual(warned, [])
                        value, = getattr(self.last(layer), field).values()
                        self.assertEqual(value.padding, bytes(kept))

    def test_a_chunk_keeps_its_padding_as_captured(self) -> None:
        # A DATA chunk of Length 17 (RFC 9260 Section 3.3.1) pads 3 octets, which the
        # rebuilt data keeps as captured, as the parsed one does.
        value = struct.pack('!IHHI', 1, 2, 3, 4) + b'x'
        for kept in range(3):
            with self.subTest(kept=kept):
                layer, warned = self.rebuilds(sctp(struct.pack('!BBH', 0, 3, 17) + value + bytes(kept)))
                self.assertEqual(warned, [])
                self.assertEqual(self.last(layer).padding, bytes(kept))

    def test_a_length_inside_the_fields_keeps_the_list_raw(self) -> None:
        # An IPv4 Address of Length 6 reads its address from its padding; with that cut,
        # the data ends inside the address, so the list is kept raw (#3221), and its
        # Length, below the parameter's 8, is warned of all the same (#3350).
        item = bytes.fromhex('000500066162')
        for name in ('INIT', 'HEARTBEAT'):
            for kept in range(2):
                with self.subTest(chunk=name, kept=kept):
                    layer, warned = self.rebuilds(sctp(nested(name, item, kept)))
                    self.assertEqual([WARNED in message for message in warned], [True])
                    self.assertEqual((self.last(layer).parameters, self.last(layer).padding), (item, bytes(kept)))


class RawPaddingLengthTests(unittest.TestCase):
    """:func:`~pcapkit.protocols.transport.sctp.schema.raw_padding_length` on parsed items."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_a_parsed_item_counts_as_its_declared_octets(self) -> None:
        from pcapkit.protocols.transport.sctp.schema import SCTP, raw_padding_length

        # A HEARTBEAT pads its Length to four octets (RFC 9260 Section 3.2), less those its
        # list's declared octets hold past it, and none where an item carries the padding.
        padding = raw_padding_length('parameters', base=4)
        for items, kept, expected in ((LONG['parameters'][10], 0, 2), (LONG['parameters'][10], 1, 1),
                                      (LONG['parameters'][10], 2, 0), (AGREES['parameters'], 0, 0),
                                      (AGREES['parameters'], 1, 0)):
            raw = sctp(nested('HEARTBEAT', items, kept))
            with self.subTest(items=items.hex(), kept=kept):
                with reported():
                    chunk, = SCTP.unpack(raw).chunks
                self.assertEqual(padding(dict(chunk.__dict__)), expected)


if __name__ == '__main__':
    unittest.main()
