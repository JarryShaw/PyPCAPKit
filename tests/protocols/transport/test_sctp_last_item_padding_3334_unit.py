# -*- coding: utf-8 -*-
"""GitHub issue #3334: an SCTP item whose Length disagrees with its fields, last in its chunk, rebuilds byte-exact.

A chunk carrying parameters or error causes leaves its padding out of its Length
(RFC 9260 Section 3.2), and its last item carries that padding on a parse. Where that
item's Length disagrees with its fields, its data keeps the octets the Length declares,
padding included (#3259), so a rebuild writes no chunk padding after them. Each case
checks the parse against the RFC's lengths, and its rebuild from data and from
``dict`` under each ``PCAPKIT_MIMIC`` value. Every octet string is built here.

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

#: IPv4 Address parameters, of Length 8 (RFC 9260 Section 3.3.2.1), declaring 6 and 10,
#: as the issue has them.
PARAM_6 = bytes.fromhex('000500066162')
PARAM_10 = bytes.fromhex('0005000a616263646566')

#: Invalid Stream Identifier causes, of Length 8 (RFC 9260 Section 3.3.10.1), declaring 6 and 10.
CAUSE_6 = bytes.fromhex('000100060007')
CAUSE_10 = bytes.fromhex('0001000a00070000aaaa')

#: A COOKIE ACK chunk (RFC 9260 Section 3.3.12), to follow another.
COOKIE_ACK = bytes.fromhex('0b000004')


def sctp(*chunks: bytes) -> bytes:
    """An SCTP packet (RFC 9260 Section 3) carrying ``chunks``."""
    return struct.pack('!HHII', 5000, 80, 0x11223344, 0) + b''.join(chunks)


def chunk(kind: int, value: bytes, padding: bytes = bytes(2)) -> bytes:
    """A chunk of type ``kind`` whose Length counts ``value`` and leaves out ``padding``."""
    return struct.pack('!BBH', kind, 0, 4 + len(value)) + value + padding


@contextlib.contextmanager
def mimic(value: 'Optional[str]') -> 'Iterator[None]':
    """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
    from pcapkit.utilities import config

    with mock.patch.object(config, 'MIMIC', value):
        yield


#: Chunks whose last item's Length disagrees with its fields, by name: an INIT and an
#: INIT ACK (RFC 9260 Sections 3.3.2, 3.3.3), a HEARTBEAT and a HEARTBEAT ACK (Sections
#: 3.3.5, 3.3.6), whose list reads any registered parameter, and an ABORT and an ERROR
#: (Sections 3.3.7, 3.3.10).
CASES = {
    'INIT, Length 6 of 26': chunk(1, INIT + PARAM_6),
    'INIT, Length 10 of 30': chunk(1, INIT + PARAM_10),
    'INIT ACK, Length 6 of 26': chunk(2, INIT + PARAM_6),
    'INIT ACK, Length 10 of 30': chunk(2, INIT + PARAM_10),
    'HEARTBEAT, Length 6': chunk(4, PARAM_6),
    'HEARTBEAT, Length 10': chunk(4, PARAM_10),
    'HEARTBEAT ACK, Length 6': chunk(5, PARAM_6),
    'HEARTBEAT ACK, Length 10': chunk(5, PARAM_10),
    'ABORT, Length 6': chunk(6, CAUSE_6),
    'ABORT, Length 10': chunk(6, CAUSE_10),
    'ERROR, Length 6': chunk(9, CAUSE_6),
    'ERROR, Length 10': chunk(9, CAUSE_10),
    'ERROR, Length 6, then a COOKIE ACK': chunk(9, CAUSE_6) + COOKIE_ACK,
    'HEARTBEAT, Length 10, then a COOKIE ACK': chunk(4, PARAM_10) + COOKIE_ACK,
    'INIT, two items of Length 6': chunk(1, INIT + PARAM_6 + bytes(2) + PARAM_6),
    'INIT, a well-formed item and one of Length 6': chunk(1, INIT + bytes.fromhex('000500080a000001') + PARAM_6),
    'INIT, non-zero padding': chunk(1, INIT + PARAM_10, b'\xff\xff'),
}


class LastItemPaddingTests(unittest.TestCase):
    """A chunk whose last item's Length disagrees with its fields rebuilds as captured."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    @staticmethod
    def parse(raw: bytes) -> 'Any':
        from pcapkit.protocols.transport.sctp.protocol import SCTP
        return SCTP(raw, len(raw))

    def rebuilds(self, raw: bytes) -> 'Any':
        """``raw`` parsed, rebuilt as ``raw`` from its data and from the ``dict`` of it."""
        layer = self.parse(raw)
        cls = type(layer)
        rebuilt = cls.from_data(layer.info)
        self.assertEqual(bytes(rebuilt).hex(), raw.hex())
        self.assertEqual(rebuilt.info, layer.info)
        self.assertEqual(bytes(cls.from_data(layer.info.to_dict())).hex(), raw.hex())
        return layer

    def test_the_issue_cases(self) -> None:
        from pcapkit.const.sctp.parameter import Parameter as Enum_Parameter

        # The chunk's Length counts the parameter's header and its value but not the
        # padding after them, which the parameter's declared octets end with (RFC 9260
        # Section 3.2), so the chunk rebuilds to its Length padded to four, no further.
        for value, declared in ((PARAM_6, 26), (PARAM_10, 30)):
            raw = sctp(chunk(1, INIT + value))
            with self.subTest(length=value[3]):
                with reported() as messages:
                    init, = self.parse(raw).info.chunks.values()
                warned = [message for message in messages if message.startswith('warned: ')]
                self.assertEqual(len(warned), 1, messages)
                self.assertIn(WARNED, warned[0])

                param, = init.parameters.values()
                self.assertEqual((init.length, param.type, param.length),
                                 (declared, Enum_Parameter.IPv4_Address, value[3]))
                self.assertEqual(param['__declared__'], value + bytes(2))
                with reported():
                    self.rebuilds(raw)

    def test_each_chunk_under_each_engine(self) -> None:
        for name, chunks in CASES.items():
            for engine in ENGINES:
                with self.subTest(chunk=name, engine=engine), mimic(engine), reported():
                    self.rebuilds(sctp(chunks))

    def test_a_list_kept_raw_keeps_its_padding(self) -> None:
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        # A Length of 2 delimits nothing, so the list is kept raw (#3259), and its chunk's
        # padding follows it on a rebuild, as it does after raw octets on a construction.
        raw = sctp(chunk(9, bytes.fromhex('000100020007')))
        with reported():
            error, = self.rebuilds(raw).info.chunks.values()
        self.assertEqual(error.error, bytes.fromhex('000100020007'))

        made = SCTP.from_fields(srcport=5000, dstport=80, vtag=0x11223344, chksum=bytes(4),
                                chunks=[(4, {'parameters': [bytes.fromhex('00010005ab')]})])
        self.assertEqual(bytes(made)[12:].hex(), '0400000900010005ab000000')


class RawPaddingLengthTests(unittest.TestCase):
    """:func:`~pcapkit.protocols.transport.sctp.schema.raw_padding_length` on its own."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_the_octets_past_the_length_are_its_padding(self) -> None:
        from pcapkit.protocols.transport.sctp.schema import raw_padding_length

        # An INIT of Length 26 pads 2 octets (RFC 9260 Section 3.2), less those its list
        # holds past the Length, and no more than a short capture kept.
        padding = raw_padding_length('parameters', base=20)
        self.assertEqual(padding({'length': 26, 'parameters': [bytes(6)]}), 2)
        self.assertEqual(padding({'length': 26, 'parameters': bytes(6)}), 2)
        self.assertEqual(padding({'length': 26, 'parameters': [bytes(4), bytes(3)]}), 1)
        self.assertEqual(padding({'length': 26, 'parameters': [bytes(8)]}), 0)
        self.assertEqual(padding({'length': 26, 'parameters': [bytes(6)], '__padding__': 1}), 1)
        self.assertEqual(padding({'length': 18, 'parameters': [b'']}), 2)


if __name__ == '__main__':
    unittest.main()
